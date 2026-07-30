#!/usr/bin/env python3
"""Tool-agnostic scorer for the CBOM benchmark.

Implements spec/METHODOLOGY.md. Reads ground truth plus one or more tool outputs
and emits per-surface, per-field scores. There is deliberately no composite
score — see the methodology for why.

    python3 harness/score.py \
        --ground-truth corpus/ground_truth.yaml \
        --tool cipherm=results/runs/cipherm.cbom.json \
        --tool cbomkit=results/runs/cbomkit.cbom.json \
        --json results/scores.json

Adding a tool means adding an adapter below, not changing the scorer. Any tool
emitting CycloneDX 1.6 is already supported.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("pyyaml required: pip install pyyaml")

# Line tolerance for locality matching on source surfaces. Absorbs off-by-one
# conventions and multi-line statements; see METHODOLOGY.md "Matching".
LINE_TOLERANCE = 2

SOURCE_SURFACES = {"source-literal", "source-resolved"}
FILE_SURFACES = {"manifest", "config"}

TIER1 = ["algorithm", "purpose", "location"]
TIER2 = ["key_size", "mode"]
SCORED_FIELDS = TIER1 + TIER2


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class GroundTruth:
    id: str
    file: str
    lines: tuple[int, int]
    surface: str
    algorithm: str
    primitive: str | None = None
    key_size: str | None = None
    mode: str | None = None
    purpose: str | None = None
    provenance: str = "constructed"
    notes: str = ""

    @property
    def applicable_fields(self) -> list[str]:
        """Fields that can be correct for this asset.

        `mode` is excluded where no mode exists — a signature has no block
        cipher mode, and scoring tools against an inapplicable field would
        manufacture a failure. Same logic keeps key_size out for assets that
        genuinely have none.
        """
        out = ["algorithm", "purpose", "location"]
        if self.key_size is not None:
            out.append("key_size")
        if self.mode is not None:
            out.append("mode")
        return out


@dataclass
class Finding:
    """One reported cryptographic asset, normalised across tools."""
    tool: str
    file: str
    line: int | None
    algorithm: str | None
    key_size: str | None = None
    mode: str | None = None
    purpose: str | None = None
    derived_purpose: bool = False   # see the derived-constant rule
    derived_key_size: bool = False
    raw: dict = field(default_factory=dict)


# --------------------------------------------------------------------------
# Alias resolution
# --------------------------------------------------------------------------

class Aliases:
    """Algorithm-name normalisation. Data, not code — see spec/aliases.yaml.

    Disagreement about an alias should be a pull request against that file,
    not an argument about the scorer.
    """

    def __init__(self, mapping: dict[str, list[str]]):
        self._to_canonical: dict[str, str] = {}
        for canonical, variants in mapping.items():
            self._to_canonical[self._norm(canonical)] = canonical
            for v in variants:
                self._to_canonical[self._norm(v)] = canonical

    @staticmethod
    def _norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]", "", (s or "").lower())

    def canonical(self, name: str | None) -> str | None:
        if not name:
            return None
        n = self._norm(name)
        if n in self._to_canonical:
            return self._to_canonical[n]
        # Substring fallback: tools emit composite and prose names like
        # "PBKDF2-SHA256" or "RSA key generation (Python cryptography)".
        #
        # Two tiebreaks, in order:
        #   1. Longest alias wins, so "ML-DSA" beats "DSA". Getting that
        #      backwards scores a post-quantum signature as a quantum-vulnerable
        #      one, which is the exact defect this benchmark exists to catch.
        #   2. On EQUAL length, earliest position wins, because a composite
        #      name leads with its primary algorithm. "PBKDF2-SHA256" contains
        #      "pbkdf2" and "sha256" at the same length; the KDF is the asset
        #      and the hash is its parameter. Without this tiebreak the winner
        #      was decided by dict ordering, and CBOMkit's correctly-detected
        #      PBKDF2 was scored as a miss.
        #
        # Genuinely ambiguous composites ("SHA256withRSA", where the signing
        # algorithm leads on neither length nor position) get an explicit entry
        # in aliases.yaml rather than relying on this heuristic.
        best = None   # (length, -position, canonical)
        for alias, canon in self._to_canonical.items():
            if not alias:
                continue
            pos = n.find(alias)
            if pos < 0:
                continue
            key = (len(alias), -pos)
            if best is None or key > best[0]:
                best = (key, canon)
        return best[1] if best else None


# --------------------------------------------------------------------------
# Adapters — tool output -> [Finding]
# --------------------------------------------------------------------------

def adapt_cyclonedx(doc: dict, tool: str, aliases: Aliases) -> list[Finding]:
    """CycloneDX 1.5/1.6 CBOM. Covers CipherM, CBOMkit, cryptobom-forge.

    Reads only spec-standard locations. Vendor extensions in `properties` are
    read solely to decide whether a value was *derived* rather than observed —
    never to give a tool credit the standard fields do not.
    """
    out: list[Finding] = []
    for c in doc.get("components", []):
        if c.get("type") != "cryptographic-asset":
            continue
        crypto = c.get("cryptoProperties") or {}
        # Skip key material, IVs and certificates. CycloneDX models these as
        # cryptographic assets, and reporting them is a real capability — but
        # this benchmark's ground truth is a list of ALGORITHMS in use, so
        # scoring "iv@e427ba7d" against it would manufacture false positives
        # for the tools that do the most work. Counted separately below.
        if crypto.get("assetType") in ("related-crypto-material", "certificate"):
            continue
        algo_props = crypto.get("algorithmProperties") or {}
        props = {p.get("name"): p.get("value")
                 for p in (c.get("properties") or []) if isinstance(p, dict)}

        # Algorithm identity comes from the component name, which is where every
        # tool observed so far actually puts it.
        #
        # Deliberately NOT parameterSetIdentifier: CycloneDX intends that field
        # for a parameter set ("ML-KEM-768"), but tools also use it for a bare
        # key size, and reading "256" as an algorithm name silently drops the
        # asset. An earlier revision of this adapter did exactly that and scored
        # a correctly-detected AES key generation as a miss.
        algorithm = c.get("name") or crypto.get("oid")

        key_size = _extract_key_size(algo_props, c.get("name"), props)
        mode = algo_props.get("mode")
        purpose, derived = _extract_purpose(algo_props, props)

        occurrences = (c.get("evidence") or {}).get("occurrences") or []
        if not occurrences:
            out.append(Finding(tool, "", None, algorithm, key_size, mode,
                               purpose, derived, raw=c))
            continue
        for occ in occurrences:
            out.append(Finding(
                tool=tool,
                file=_normalise_path(occ.get("location") or ""),
                line=occ.get("line"),
                algorithm=algorithm,
                key_size=key_size,
                mode=mode,
                purpose=purpose,
                derived_purpose=derived,
                raw=c,
            ))
    return out


_RE_KEYBITS = re.compile(r"\b(1024|2048|3072|4096|7680|15360|128|192|256|512)\b")
_RE_CURVE = re.compile(r"\b(P-?(?:224|256|384|521)|secp\d+[kr]1|Curve25519|Ed25519|X25519|brainpoolP\d+r1)\b", re.I)


def _extract_key_size(algo_props: dict, name: str | None, props: dict) -> str | None:
    """Key length or parameter set.

    `classicalSecurityLevel` is deliberately NOT accepted. Security-strength
    bits are a property of the algorithm choice, not an observation of the key
    — RSA-2048 has 112 security bits, and reporting 112 does not tell an
    assessor the key is 2048 bits. The methodology scores it as absent.
    """
    if psi := algo_props.get("parameterSetIdentifier"):
        return str(psi)
    if curve := algo_props.get("curve"):
        return str(curve)
    if name:
        if m := _RE_CURVE.search(name):
            return m.group(1)
        if m := _RE_KEYBITS.search(name):
            return m.group(1)
    return None


# Purposes that are a pure function of the algorithm family carry no
# information beyond the algorithm field itself. See the derived-constant rule.
_GENERIC_PURPOSES = {"other", "unknown", "", "inventory", "generic"}


def _extract_purpose(algo_props: dict, props: dict) -> tuple[str | None, bool]:
    """Returns (purpose, is_derived_constant).

    A hardcoded family->function map scores as unpopulated. This rule
    disqualifies most of CipherM's own purpose output and is applied
    identically to every tool.
    """
    funcs = algo_props.get("cryptoFunctions") or []
    funcs = [f for f in funcs if str(f).lower() not in _GENERIC_PURPOSES]
    if not funcs:
        return None, False
    # A single function name echoing the primitive is a restatement of the
    # algorithm, not an independent observation of purpose.
    primitive = (algo_props.get("primitive") or "").lower()
    if len(funcs) == 1 and funcs[0].lower() in {primitive, "keygen", "generate"}:
        return funcs[0], True
    return ",".join(funcs), False


def _normalise_path(p: str) -> str:
    p = (p or "").replace("\\", "/").lstrip("./")
    return p


# Tools report locations relative to different roots. CipherM reports paths
# relative to its scan root; CBOMkit indexes by build manifest and reports
# paths relative to the workspace, including the Maven layout the project has
# to sit in to be indexed at all. Comparing raw strings would score an
# architectural convention as a miss.
#
# Basename matching is the pragmatic normaliser, and it is SAFE ONLY while
# every ground-truth basename is unique — which the loader asserts. When the
# corpus grows to the point of collisions this must become an explicit
# per-tool path-alias map rather than a silently weaker comparison.
def _leaf(p: str) -> str:
    return _normalise_path(p).rsplit("/", 1)[-1]


ADAPTERS = {"cyclonedx": adapt_cyclonedx}


def detect_and_adapt(path: Path, tool: str, aliases: Aliases) -> list[Finding]:
    doc = json.loads(path.read_text())
    if doc.get("bomFormat") == "CycloneDX":
        return adapt_cyclonedx(doc, tool, aliases)
    raise SystemExit(
        f"{path}: unrecognised format. Only CycloneDX is supported so far; "
        f"add an adapter in harness/score.py rather than reshaping the output.")


# --------------------------------------------------------------------------
# Matching + scoring
# --------------------------------------------------------------------------

def matches(gt: GroundTruth, f: Finding, aliases: Aliases) -> bool:
    if aliases.canonical(f.algorithm) != aliases.canonical(gt.algorithm):
        return False
    if _leaf(f.file) != _leaf(gt.file):
        return False
    if gt.surface in SOURCE_SURFACES:
        if f.line is None:
            return False
        return (gt.lines[0] - LINE_TOLERANCE) <= f.line <= (gt.lines[1] + LINE_TOLERANCE)
    return True  # manifest/config/binary: file-level locality is enough


def field_correct(gt: GroundTruth, f: Finding, name: str, aliases: Aliases) -> bool:
    if name == "algorithm":
        return aliases.canonical(f.algorithm) == aliases.canonical(gt.algorithm)
    if name == "location":
        if gt.surface in SOURCE_SURFACES:
            return f.line is not None
        return bool(f.file)
    if name == "purpose":
        if f.derived_purpose or not f.purpose:
            return False
        return _loose_eq(f.purpose, gt.purpose)
    if name == "key_size":
        return _loose_eq(f.key_size, gt.key_size)
    if name == "mode":
        return _loose_eq(f.mode, gt.mode)
    return False


def _loose_eq(a, b) -> bool:
    if a is None or b is None:
        return False
    na = re.sub(r"[^a-z0-9]", "", str(a).lower())
    nb = re.sub(r"[^a-z0-9]", "", str(b).lower())
    return bool(na) and (na == nb or na in nb or nb in na)


def score_tool(tool: str, findings: list[Finding], truth: list[GroundTruth],
               guards: list[str], aliases: Aliases) -> dict:
    matched_gt: dict[str, Finding] = {}
    used: set[int] = set()
    duplicates = 0

    for gt in truth:
        for i, f in enumerate(findings):
            if i in used or f.tool != tool:
                continue
            if matches(gt, f, aliases):
                matched_gt[gt.id] = f
                used.add(i)
                break

    # Surplus findings landing on an already-matched item are duplicates, not
    # false positives — a usability defect, reported separately.
    for gt in truth:
        if gt.id not in matched_gt:
            continue
        for i, f in enumerate(findings):
            if i in used or f.tool != tool:
                continue
            if matches(gt, f, aliases):
                duplicates += 1
                used.add(i)

    guard_set = {_leaf(g) for g in guards}
    guard_hits, unmatched = 0, 0
    for i, f in enumerate(findings):
        if f.tool != tool or i in used:
            continue
        if _leaf(f.file) in guard_set:
            guard_hits += 1
        else:
            unmatched += 1

    # Per-surface recall
    by_surface: dict[str, dict] = defaultdict(lambda: {"total": 0, "matched": 0})
    for gt in truth:
        by_surface[gt.surface]["total"] += 1
        if gt.id in matched_gt:
            by_surface[gt.surface]["matched"] += 1

    # Per-family recall. Published alongside overall recall because tools have
    # legitimately different scopes: a post-quantum migration scanner targets
    # quantum-vulnerable asymmetric primitives and is not trying to inventory
    # block ciphers. An overall recall number alone would report that design
    # choice as a quality defect, which is the same unfairness this benchmark
    # refuses to inflict on tools with different detection philosophies.
    #
    # 12.3.3 still asks for the whole inventory, so the overall number stays —
    # but it is never shown without this breakdown.
    by_family: dict[str, dict] = defaultdict(lambda: {"total": 0, "matched": 0})
    for gt in truth:
        fam = _family(gt.primitive)
        by_family[fam]["total"] += 1
        if gt.id in matched_gt:
            by_family[fam]["matched"] += 1

    # Per-field accuracy over matched items only
    fields: dict[str, dict] = {}
    for name in SCORED_FIELDS:
        applicable = [gt for gt in truth if name in gt.applicable_fields]
        scored = [gt for gt in applicable if gt.id in matched_gt]
        correct = sum(1 for gt in scored
                      if field_correct(gt, matched_gt[gt.id], name, aliases))
        fields[name] = {
            "tier": 1 if name in TIER1 else 2,
            "applicable": len(applicable),
            "matched": len(scored),
            "correct": correct,
            "accuracy": round(correct / len(scored), 4) if scored else None,
        }

    n_matched = len(matched_gt)
    return {
        "tool": tool,
        "ground_truth_total": len(truth),
        "matched": n_matched,
        "recall": round(n_matched / len(truth), 4) if truth else None,
        "confirmed_false_positives": guard_hits,
        "precision_vs_guards": (
            round(n_matched / (n_matched + guard_hits), 4)
            if (n_matched + guard_hits) else None),
        "unadjudicated_findings": unmatched,
        "duplicate_findings": duplicates,
        "guard_files": len(guard_set),
        "by_surface": {k: {**v, "recall": round(v["matched"] / v["total"], 4)}
                       for k, v in sorted(by_surface.items())},
        "by_family": {k: {**v, "recall": round(v["matched"] / v["total"], 4)}
                      for k, v in sorted(by_family.items())},
        "fields": fields,
    }


# Primitive -> reporting family. Deliberately coarse: the question is "what
# class of cryptography is this tool built to see", not a taxonomy.
_FAMILY_OF = {
    "pke": "asymmetric", "signature": "asymmetric", "key-agree": "asymmetric",
    "kem": "asymmetric",
    "block-cipher": "symmetric", "stream-cipher": "symmetric", "ae": "symmetric",
    "hash": "hash", "xof": "hash", "mac": "hash",
    "kdf": "kdf", "drbg": "other", "combiner": "other",
}


def _family(primitive: str | None) -> str:
    return _FAMILY_OF.get((primitive or "").lower(), "other")


# --------------------------------------------------------------------------

def render(scores: list[dict]) -> str:
    lines = ["", "CBOM BENCHMARK — RESULTS", "=" * 78, ""]
    lines.append(f"{'tool':<14}{'recall':>9}{'matched':>9}{'conf.FP':>9}"
                 f"{'unadj':>8}{'dupes':>8}")
    lines.append("-" * 78)
    for s in scores:
        r = f"{s['recall']:.1%}" if s["recall"] is not None else "n/a"
        lines.append(f"{s['tool']:<14}{r:>9}{s['matched']:>9}"
                     f"{s['confirmed_false_positives']:>9}"
                     f"{s['unadjudicated_findings']:>8}{s['duplicate_findings']:>8}")

    lines += ["", "FIELD ACCURACY (matched items only)", "-" * 78,
              f"{'tool':<14}" + "".join(f"{f:>13}" for f in SCORED_FIELDS)]
    for s in scores:
        row = f"{s['tool']:<14}"
        for f in SCORED_FIELDS:
            a = s["fields"][f]["accuracy"]
            row += f"{(f'{a:.1%}' if a is not None else 'n/a'):>13}"
        lines.append(row)
    lines.append(f"{'':<14}" + "".join(
        f"{('T1' if f in TIER1 else 'T2'):>13}" for f in SCORED_FIELDS))

    def _grid(title, key):
        out = ["", title, "-" * 78]
        cols = sorted({k for s in scores for k in s[key]})
        out.append(f"{'tool':<14}" + "".join(f"{c[:13]:>16}" for c in cols))
        for s in scores:
            row = f"{s['tool']:<14}"
            for c in cols:
                d = s[key].get(c)
                cell = f"{d['recall']:.0%} ({d['matched']}/{d['total']})" if d else "-"
                row += f"{cell:>16}"
            out.append(row)
        return out

    lines += _grid("RECALL BY DETECTION SURFACE", "by_surface")
    lines += _grid("RECALL BY CRYPTOGRAPHIC FAMILY", "by_family")

    lines += ["",
              "Tier 1 = required by PCI DSS 12.3.3 requirement text.",
              "Tier 2 = guidance-column detail, scored but not 'required'.",
              "",
              "Read the family breakdown before the overall recall. Tools have",
              "legitimately different scopes; a low overall number may be a",
              "narrow scope rather than a weak tool. 12.3.3 asks for the whole",
              "inventory, so overall recall is still reported — but it is not",
              "the whole story and must not be quoted alone.",
              "",
              "'unadj' = findings not matched to ground truth and not yet",
              "adjudicated. These are NOT counted as false positives; they may",
              "be real assets the corpus failed to label. See METHODOLOGY.md.",
              ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ground-truth", required=True, type=Path)
    ap.add_argument("--aliases", type=Path,
                    default=Path(__file__).parent.parent / "spec" / "aliases.yaml")
    ap.add_argument("--tool", action="append", default=[], metavar="NAME=PATH",
                    help="repeatable; e.g. --tool cipherm=run.cbom.json")
    ap.add_argument("--json", type=Path, help="write machine-readable scores here")
    args = ap.parse_args()

    if not args.tool:
        ap.error("at least one --tool is required")

    gt_doc = yaml.safe_load(args.ground_truth.read_text()) or {}
    truth = [GroundTruth(
        id=e["id"], file=e["file"], lines=tuple(e["lines"]), surface=e["surface"],
        algorithm=e["algorithm"], primitive=e.get("primitive"),
        key_size=(str(e["key_size"]) if e.get("key_size") is not None else None),
        mode=e.get("mode"), purpose=e.get("purpose"),
        provenance=e.get("provenance", "constructed"), notes=e.get("notes", ""),
    ) for e in gt_doc.get("assets", [])]
    guards = gt_doc.get("guards", [])

    # Basename matching (see _leaf) is only sound while each DISTINCT file has a
    # distinct basename. Many assets share one file — that is normal, and an
    # earlier version of this check counted entries and wrongly rejected it.
    distinct_files = {e.file for e in truth} | set(guards)
    leaves = [_leaf(f) for f in distinct_files]
    dupes = {x for x in leaves if leaves.count(x) > 1}
    if dupes:
        raise SystemExit(
            f"ground-truth basenames collide: {sorted(dupes)}. Basename matching "
            f"is no longer sound; add an explicit per-tool path-alias map before "
            f"publishing any score computed this way.")

    alias_doc = yaml.safe_load(args.aliases.read_text()) or {}
    aliases = Aliases(alias_doc.get("algorithms", {}))

    findings: list[Finding] = []
    names: list[str] = []
    for spec in args.tool:
        if "=" not in spec:
            ap.error(f"--tool expects NAME=PATH, got {spec!r}")
        name, path = spec.split("=", 1)
        findings += detect_and_adapt(Path(path), name, aliases)
        names.append(name)

    scores = [score_tool(n, findings, truth, guards, aliases) for n in names]
    print(render(scores))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(scores, indent=2))
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
