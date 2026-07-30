# CBOM Benchmark

A public, reproducible benchmark for **cryptographic inventory quality** — how
completely and accurately a tool records the cryptography in a codebase, in the
form a PCI DSS assessor actually needs.

**Status: v0.1, seed corpus, not yet publishable as a result.** The scoring rules
are frozen and the harness runs end to end. The corpus is 10 assets — enough to
prove the machinery, far too small to rank anything. No competitor has been run
yet. See [Honest status](#honest-status).

---

## Why this exists

Every established crypto benchmark measures **misuse detection** — given code with
a cryptographic bug, did the tool find it? CryptoAPI-Bench, ApacheCryptoAPI-Bench
and CamBench are all built this way. We verified this structurally: their ground
truth encodes `Vulnerability Exists? 1/0`, with no field for algorithm, key size,
mode or purpose.

Compliance asks a different question. PCI DSS 12.3.3 — **mandatory since 31 March
2025**, not upcoming — requires a maintained inventory of all cryptographic cipher
suites and protocols in use, *including purpose and where used*. An inventory can
be complete and contain zero vulnerabilities. Finding bugs and producing a record
are different capabilities, and nothing public measures the second one across
tools.

We are not the first to measure inventory quality — **Cryptoscope**
([arXiv:2503.19531](https://arxiv.org/abs/2503.19531), IBM-led, March 2025) built
a 97-asset labelled reference inventory and reported 92% recall / 97% precision.
What doesn't exist is a *public, reproducible, multi-tool* benchmark anyone can
re-run and contest.

---

## Read this first

**[spec/METHODOLOGY.md](spec/METHODOLOGY.md)** — the scoring rules, published
before any tool was run, so results are falsifiable rather than promotional.

The rules that matter most:

- **Fields are scored separately.** No composite score, ever — weights are where
  a benchmark author's thumb goes on the scale.
- **Tier 1** (`algorithm`, `purpose`, `location`) is what 12.3.3's requirement
  text actually demands. **Tier 2** (`key_size`, `mode`) is required by *other*
  PCI requirements — 3.6.1.1, 4.2.1.1, 6.2.4 — and is never described as a 12.3.3
  obligation, because it isn't one.
- **Derived constants score as absent.** A `purpose` that is a fixed function of
  which rule fired restates the algorithm and adds nothing. This rule
  disqualifies most of CipherM's own purpose output, and was written knowing that.
- **Unmatched findings are not automatically false positives.** They may be real
  assets our corpus failed to label. They go to an adjudication queue, and the
  unadjudicated count is always published.
- **Recall is reported per detection surface and per cryptographic family.** A
  manifest-based tool isn't punished for missing call sites; a post-quantum
  scanner isn't punished for not inventorying block ciphers. Overall recall is
  still shown — 12.3.3 wants the whole inventory — but never on its own.
- **Named results for open-source tools only.** Commercial security EULAs commonly
  forbid publishing benchmark results (verbatim clauses from Palo Alto Networks
  and Fortinet are quoted in the methodology). This follows
  [OWASP Benchmark](https://owasp.org/www-project-benchmark/)'s precedent.

---

## Running it

```sh
# Scan the corpus with a tool that emits CycloneDX
python3 -m cipherm_scan.cli corpus/fixtures --format cbom \
        -o results/runs/cipherm.cbom.json

# Score it
python3 harness/score.py \
    --ground-truth corpus/ground_truth.yaml \
    --tool cipherm=results/runs/cipherm.cbom.json \
    --json results/scores.json
```

Any tool emitting CycloneDX 1.5/1.6 works with the existing adapter — that
includes CBOMkit and cryptobom-forge. Other formats need an adapter in
`harness/score.py`; the scorer itself never changes to accommodate a tool.

---

## First result — CipherM against the seed corpus

> ### Read this before the numbers
>
> **The current CipherM score is overfitted to this corpus and must not be
> quoted.** The run below is the *fourth* iteration. The first run scored 30%;
> each subsequent round used the failures to write new CipherM rules, and the
> score reached 100% because the rules were tuned against the very corpus doing
> the measuring.
>
> That is precisely the failure mode [the methodology](spec/METHODOLOGY.md)
> forbids — it requires a held-out set never used for tuning, and no such set
> exists yet. A 100% on 10 assets you wrote and then optimised against measures
> nothing about generalisation.
>
> It is recorded here because deleting the inconvenient history would be worse,
> and because the *trajectory* is the honest finding: the benchmark worked as a
> development instrument even though it is not yet valid as a published result.

### The trajectory

| Run | Overall | asymmetric | hash | kdf | symmetric | mode | key_size |
|---|---|---|---|---|---|---|---|
| 1 — as found | 30% | 75% | 0% | 0% | 0% | n/a | 0% |
| 2 — symmetric + mode rules | 60% | 75% | 0% | 100% | 50% | 100% | 0% |
| 3 — digest + signature rules | 90% | 75% | 100% | 100% | 100% | 100% | 14% |
| 4 — key-size captures | 100% | 100% | 100% | 100% | 100% | 100% | 57% |

**What run 1 genuinely established** — before any tuning, so this part stands:
CipherM was a post-quantum migration scanner being described as a PCI DSS 12.3.3
inventory tool. It scored 75% on asymmetric cryptography and **zero** on
symmetric, hash and KDF, because of its 142 rules exactly one targeted symmetric
cryptography and none detected block-cipher modes. 12.3.3 asks for an inventory
of *all* cipher suites in use. That gap was real, and the benchmark surfaced it.

**What the benchmark found in CipherM along the way**, each since fixed:

- No symmetric, cipher-mode, KDF, Java digest or Java signature-algorithm
  detection at all. 25 new rules; the bundle went from 142 to 167.
- Modes and key sizes were never emitted, because the rule engine had no way to
  report a value *read from source* as distinct from one implied by the rule.
- One rule named itself "AEAD one-shot cipher" without naming AES — unusable as
  an inventory line, and unmatchable by any consumer keying on algorithm.

**And what an independent adversarial pass then found in those new rules** —
worth recording because it is the strongest argument for the review step
existing at all. Six false positives that the hand-written guards had missed:

- Three Python rules tolerated whitespace before the call paren, so
  `ChaCha20Poly1305\s*\(` matched the *English sentence* "Wraps
  ChaCha20Poly1305 (an AEAD construction)". Formatters never emit `Foo (arg)`;
  prose almost always does. Every Python rule now requires the paren adjacent.
- The WebCrypto rule matched any quoted `'AES-GCM'` followed by a comma or
  brace, firing on TypeScript union types, policy objects and allow-list arrays
  — inventorying files that perform no cryptography at all.

Both decoys are now permanent guard fixtures. The reviewer also supplied two
detections the hand-written set had missed: the `AES_256/CTR/NoPadding` JCA
transform form, where the key size sits *inside* the transform string, and the
two-argument `Cipher.getInstance("AES", "SunJCE")`.

**What remains true after tuning, and is not going away:**

- **Purpose: 0%.** Every value CipherM emits is a derived constant (`keygen` for
  an RSA-keygen rule), which the derived-constant rule scores as unpopulated.
  The rule caught its own author's tool first and still does. Fixing this
  properly needs dataflow, not another regex.
- **Key size: 57%.** Captured where literal in source, absent where it is not —
  an AES cipher call does not state its key length, and PBKDF2's `length=32`
  needs a bytes-to-bits conversion nothing performs.
- **2 confirmed false positives**, both from one known defect: `.p12` matching in
  prose. Documented and deliberately unfixed, because the available narrowing
  would drop genuine keystore detections, and a recorded false positive is more
  honest than a silent false negative.

### First real comparison — CipherM vs CBOMkit

CBOMkit (PQCA / Linux Foundation, Apache-2.0, `ghcr.io/cbomkit/cbomkit-action`,
native `linux/arm64`) run against the same corpus, cold — it has never seen this
benchmark and nothing was tuned for it.

| | recall | conf. FP | algorithm | purpose | location | key_size | mode |
|---|---|---|---|---|---|---|---|
| **CipherM** (tuned) | 100% | **2** | 100% | **0%** | 100% | **57%** | 100% |
| **CBOMkit** (cold) | 90% | **0** | 100% | 11% | 100% | **71%** | 100% |

**Read that asymmetry before reading the recall column.** CipherM's 100% took
four rounds of tuning against this exact corpus. CBOMkit scored 90% having never
seen it, produced **zero false positives** where CipherM produced two, and beat
CipherM on both scored Tier-2 fields. On any honest reading CBOMkit is the
stronger tool here, and the only column CipherM leads is the one that is
overfitted.

Notes that belong with the numbers:

- **CBOMkit is project-oriented, CipherM is file-oriented.** CBOMkit indexes by
  build manifest (`pom.xml`, `build.gradle`, `requirements.txt`) and found
  **zero** assets in a directory of loose source files. Given a Maven layout it
  found nine of ten. That is an architectural assumption, not a defect, and the
  corpus had to be restructured into a realistic project layout to test it
  fairly — the original corpus was implicitly shaped for a file-walking scanner.
- **CBOMkit reports key material and IVs as assets** (`iv@…`, `secret-key@…`).
  The scorer filters `related-crypto-material` rather than counting it against
  precision: it is a real capability this benchmark's ground truth does not model.
- **CBOMkit's one miss** is the pyca AEAD one-shot `AESGCM(kek)`.
- **Needs adjudication, not yet resolved:** CBOMkit labels the GCM cipher at
  `PaymentCrypto.java:27` as **AES128** where the key generated in the same class
  is 256-bit. The only literal `128` in scope is the GCM *authentication tag*
  length in `GCMParameterSpec(128, iv)`. If that is what it read, it is a
  key-strength error in a field PCI DSS 3.6.1.1 depends on — but it is also
  possible the tool is modelling the cipher instantiation separately from the
  key, and it does report `AES256` at the KeyGenerator line. Recorded as an
  observation with its evidence, pending review. **It is not scored as a defect
  on the strength of our own guess.**

Two bugs in *this harness* were also found by the comparison and fixed: the
algorithm-alias resolver broke ties by dict ordering, scoring CBOMkit's correct
`PBKDF2-SHA256` as a miss; and the basename-uniqueness guard counted ground-truth
entries instead of distinct files.

### What this needs before it can be published

A held-out corpus drawn from real repositories that no CipherM rule has been
written against. Until that exists the only defensible number here is the run-1
family breakdown, and the only defensible claim is that the tool had a scope gap
it has since closed.

---

## Honest status

What exists: frozen scoring rules, a working tool-agnostic harness, a 10-asset
seed corpus with guards, and one self-score.

What does **not** exist yet, and what any reader should hold us to:

- **The corpus is far too small.** 10 assets across 2 files. A publishable result
  needs hundreds, drawn from real repositories, with a held-out set never used
  for tuning.
- **No competitor has been run.** CBOMkit is the obvious next target and is
  reachable — Apache-2.0, multi-arch `linux/arm64` container, CycloneDX 1.6
  output, so the existing adapter should work unmodified. It has not been run.
- **The human-spreadsheet baseline is unbuilt**, and it is the most persuasive row
  in the design.
- **No QSA has reviewed the field weighting.** The Tier 1/Tier 2 split is a
  careful reading of the standard's text, which is not the same as knowing what
  survives a ROC review.
- **Only one detection surface is exercised** (`source-literal`). Nothing tests
  manifest, config, or binary surfaces yet.

A benchmark that overstated its own maturity would fail its own honesty rules on
page one.

---

## Conflict of interest

CipherM maintains this benchmark and is measured by it. That conflict cannot be
argued away, only constrained: every input, rule and adjudication is public, the
scoring rules were frozen before the first run, and CipherM's failures are
published at the same prominence as anyone else's — including the 248 CycloneDX
schema violations its own output was producing until 2026-07-30, which this
project found and which nothing else had caught.

Full disclosures in [the methodology](spec/METHODOLOGY.md#conflict-of-interest).

---

## Layout

```
spec/METHODOLOGY.md    scoring rules, frozen before first run
spec/aliases.yaml      algorithm-name normalisation (data; PRs welcome)
corpus/ground_truth.yaml
corpus/fixtures/       source fixtures, incl. guards
harness/score.py       tool-agnostic scorer
results/runs/          raw tool output, one file per run
results/scores.json    machine-readable scores
```
