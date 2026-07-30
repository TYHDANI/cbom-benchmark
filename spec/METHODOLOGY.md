# CBOM Benchmark — Methodology

**Status: DRAFT v0.1 — scoring rules frozen before any tool is run.**
Published 2026-07-__ (unreleased). Maintainer: CipherM. Ground truth: this repo.

---

## Why this document exists first

The scoring rules are published **before** the results, and the corpus ships with
them, because a benchmark whose rules are written after the numbers are known is
a marketing asset, not a measurement. Everything here is designed so that a
competitor who disagrees with a result can re-run the harness and show us wrong.

That is the whole point. A benchmark you cannot lose is a benchmark nobody
believes.

**The maintainer of this benchmark also ships one of the tools measured by it.**
That is a real conflict of interest and it cannot be argued away — it can only be
constrained by making every input, rule, and adjudication publicly auditable, and
by publishing our own tool's failures with the same prominence as anyone else's.
See [Conflict of interest](#conflict-of-interest) for the specific commitments.

---

## What this benchmark measures — and what it deliberately does not

The established crypto benchmarks measure **misuse detection**: given code
containing a cryptographic vulnerability, did the tool find the bug?
CryptoAPI-Bench, ApacheCryptoAPI-Bench and CamBench are all shaped this way, and
we verified this structurally rather than taking it on impression — their
ground-truth schemas encode `Vulnerability Exists? 1/0` and `violation:
true/false` alongside file, method and line, and contain no field for algorithm,
key size, mode or purpose. The IEEE TSE paper describing CryptoAPI-Bench and
ApacheCryptoAPI-Bench contains zero occurrences of "inventory", "CBOM" or "PCI".

That is a different question from the one a compliance buyer has.

PCI DSS 12.3.3 does not ask "did you find the bugs." It asks for a maintained
**inventory** of the cryptography in use, with its purpose and where it is used.
An inventory can be complete and contain no vulnerabilities at all. A tool can be
excellent at finding ECB-mode misuse and useless at producing an inventory,
because those are not the same capability.

**This benchmark measures inventory quality, not vulnerability detection.**

### We are not the first to measure inventory quality

An earlier draft of this project claimed nobody had benchmarked cryptographic
inventory. That claim is false and is retracted here rather than quietly dropped.

**Cryptoscope** (IBM-led, [arXiv:2503.19531](https://arxiv.org/abs/2503.19531),
March 2025) built a manually labelled reference inventory of 97 cryptographic
assets across 7 Java projects and reported 92% recall (98% counting partial
matches) and 97% precision on crypto-asset discovery. That is inventory
measurement against hand-labelled ground truth, and it predates this work.

What remains genuinely unoccupied is narrower, and we state only the narrow
version:

- No **public, reproducible, multi-tool** inventory benchmark exists that anyone
  can re-run and contest — Cryptoscope evaluates one approach, not a field.
- No benchmark scores inventory records against **PCI DSS 12.3.3's actual
  reporting obligations**.
- No benchmark publishes a **human-baseline row**.

If that narrower claim is also wrong, tell us and it gets retracted too.

A tool that reports "AES in ECB mode at `crypto.py:41` — this is a misuse"
scores no higher here than a tool that reports "AES-128-ECB, bulk encryption, at
`crypto.py:41`" — and may score lower, if it omits the key size while the other
supplies it. We are scoring the completeness and accuracy of the *record*, which
is the artifact the assessor actually receives.

### Non-goals

- **We do not score vulnerability-finding ability.** Use CryptoAPI-Bench for that;
  it is better at it than we would be.
- **We do not score performance.** Wall-clock time is recorded and published as
  context, never as a ranked dimension.
- **We do not rank tools by a single composite number.** See
  [No composite score](#no-composite-score).

---

## The scored fields

PCI DSS 12.3.3's literal text is the authority for what belongs in an inventory,
not our opinion of what would be useful. The fields below are therefore split into
two tiers by how directly the requirement demands them.

The requirement reads:

> **12.3.3** Cryptographic cipher suites and protocols in use are documented and
> reviewed at least once every 12 months, including at least the following:
> • An up-to-date inventory of all cryptographic cipher suites and protocols in
> use, **including purpose and where used**.
> • Active monitoring of industry trends regarding continued viability of all
> cryptographic cipher suites and protocols in use.
> • A documented strategy to respond to anticipated changes in cryptographic
> vulnerabilities.

Two consequences that shape everything below, and that cut against how this
project was originally scoped:

1. **The requirement mandates exactly three things about each entry**: its
   identity as a cipher suite or protocol, its **purpose**, and **where it is
   used**. Algorithm detail, key size and mode appear in the standard's
   *guidance* column, not in the requirement text. A five-field scoring scheme
   presented as "what 12.3.3 requires" would be an over-reading, so the tiers
   below reflect the actual split.
2. **12.3.3 has been mandatory since 31 March 2025.** It is not future-dated.
   Any material describing it as upcoming is out of date.

### Tier 1 — required by the requirement text

| Field | What counts as correct |
|---|---|
| `algorithm` | The cipher suite or algorithm is identified specifically enough to act on. "RSA" is correct; "asymmetric crypto" is not. |
| `purpose` | What the cryptography is *for* — key establishment, signature, transport confidentiality, data-at-rest, integrity. |
| `location` | Where it is used — resolvable to a file, and to a line where the analysis surface permits one. |

### Tier 2 — required, but by other requirements

Key size and mode appear **nowhere in 12.3.3**. They are still obligations under
PCI DSS — key strength via **3.6.1.1** (service providers, stored data) and
**4.2.1.1**'s guidance, mode via **6.2.4** — which is why they are scored here.
They are simply never described as "required by 12.3.3", because they are not.

| Field | What counts as correct |
|---|---|
| `key_size` | Key length or parameter set (`2048`, `P-256`, `ML-KEM-768`). Security-strength bits are **not** a substitute and score zero. |
| `mode` | Block cipher mode where applicable (`GCM`, `CBC`, `ECB`). Scored only on assets where a mode exists; a signature has no mode and is excluded from the denominator. |

### The scope trap this benchmark walks into

12.3.3 says "**all** cryptographic cipher suites and protocols in use." That
includes symmetric encryption and TLS cipher suites — not just the
quantum-vulnerable asymmetric primitives that post-quantum migration tooling is
built to find.

This matters for how results are read. A PQC-migration scanner and a
general-purpose crypto-inventory tool are answering different questions, and the
former can be excellent at its own job while producing an incomplete 12.3.3
inventory. **The corpus therefore includes symmetric and TLS-cipher-suite assets
in proportion to their real prevalence**, and per-family recall is published, so
a tool with a deliberately narrow scope is visibly narrow rather than silently
penalised.

CipherM is one such tool: of its 142 rules, exactly one carries the `symmetric`
family and none detect block-cipher modes at all. That is disclosed here, in the
methodology, before any result is produced.

**`purpose` is the field to watch.** It is the one Tier-1 field that cannot be
produced by pattern-matching an API name alone, because the same call serves
different purposes in different systems. Our prior is that most tools will emit
either nothing or a hardcoded constant derived from the algorithm family. A
hardcoded family-to-purpose map **scores as unpopulated** — see below, and note
that this rule was written knowing it disqualifies most of CipherM's own
`purpose` output.

### The derived-constant rule

A field scores as populated only if its value is **derived from the analysed
artifact**. A value that is a fixed function of the detection rule that fired is
a restatement of the algorithm, not an independent observation, and it is scored
as absent.

Concretely: emitting `purpose: "keygen"` for every RSA finding because the rule
that matched is an RSA-keygen rule adds no information the `algorithm` field did
not already carry. Emitting `key_size: 2048` because the literal `2048` was read
out of the analysed source *is* an observation.

This rule is applied identically to every tool. It is stated here, in advance,
because it is the single rule most likely to be disputed after results publish.

---

## Ground truth

### Format

Ground truth is keyed on **the cryptographic fact**, never on a tool's rule
identifier. A format keyed on rule IDs is a regression corpus for one scanner —
useful, but structurally unusable as a public benchmark. (CipherM's internal
`expected.yaml` is exactly that, and is *not* the format used here.)

```yaml
- id: GT-0142                      # stable, never reused
  file: fixtures/java/PaymentCrypto.java
  lines: [41, 41]                  # inclusive range; the fact's extent
  surface: source-literal          # see detection surfaces below
  algorithm: AES
  key_size: 256
  mode: GCM
  purpose: data-at-rest
  primitive: block-cipher
  provenance: constructed          # constructed | library-doc | real-repo | adjudicated
  notes: >
    Cipher.getInstance("AES/GCM/NoPadding") with an explicit 256-bit key.
    The mode and key size are both literal in source.
```

### Provenance is recorded per item, and it matters

- `constructed` — written for this benchmark from a library's public
  documentation. The label is known by construction.
- `library-doc` — taken from a library's own usage example.
- `real-repo` — extracted from a real open-source project, hand-labelled.
- `adjudicated` — added after a tool reported something the corpus lacked and
  review confirmed the tool was right. **These are tracked separately and
  reported separately**, because they are the cases where the corpus was wrong.

### The generated-corpus trap

Cases generated from our own rule set would test what we already thought to test.
If the generator and the scanner share assumptions, the scanner scores ~97% and
the benchmark has measured nothing.

Three constraints, all of which are checkable by a third party:

1. **Constructed cases are generated from library documentation, not from any
   tool's rule set.** The input is the library's public API surface.
2. **A held-out real-repo set is never used for tuning.** No CipherM rule may be
   written or modified in response to a held-out failure. Violations of this are
   detectable by anyone diffing rule changes against held-out results.
3. **An adversarial subset is included and reported separately** — reflection,
   runtime algorithm selection from config, indirection through wrappers, the
   same algorithm reached by two library paths in one codebase. These are
   expected to defeat most tools including ours, and are scored in their own
   table so they do not silently dominate the headline.

---

## Detection surfaces — the fairness rail

Tools are built on genuinely different analysis philosophies. Scoring a
manifest-based tool against a call-site fact punishes it for its architecture
rather than measuring its quality.

Every ground-truth item is tagged with the surface on which the fact is visible:

| Surface | The fact is visible… |
|---|---|
| `source-literal` | as a literal token in source |
| `source-resolved` | only after type/symbol resolution (requires a build, or an AST with type info) |
| `manifest` | in a dependency manifest (`pom.xml`, `package.json`, `go.mod`) |
| `config` | in a configuration file (`nginx.conf`, `openssl.cnf`) |
| `binary` | only in a compiled artifact or container image |

**Every tool is scored against every surface, and the per-surface table is
published alongside the overall table.** A tool that only reads manifests is not
penalised in its manifest column for missing call sites. The overall column still
exists — an assessor needs the whole inventory regardless of whose architecture
finds it — but it is never presented without the breakdown.

`source-resolved` is the surface that separates architectures most sharply, and
is called out explicitly because at least one tool in this comparison documents
that it does not build the project before scanning.

---

## Matching: when has a tool "found" a ground-truth item?

Tools report at different granularities, so matching cannot be exact-string.

A reported finding **matches** ground-truth item *G* when both hold:

1. **Algorithm agreement.** The finding names the same algorithm, or a
   recognised alias of it, per `spec/aliases.yaml`. The alias table is data,
   is published, and accepts pull requests. Disagreement about an alias is a
   pull request, not an argument.
2. **Locality agreement**, by surface:
   - `source-literal` / `source-resolved`: the reported line falls within
     *G*'s range ± 2 lines. The tolerance absorbs off-by-one conventions and
     multi-line statements.
   - `manifest` / `config`: same file, line ignored.
   - `binary`: same artifact.

At most one finding matches each ground-truth item; surplus findings on the same
item are **duplicates**, counted and reported but not scored as false positives.
Double-reporting is a real usability defect and is reported as such — it is not
an accuracy defect.

---

## Scoring

Computed per surface and overall. Never merged into one number.

- **Recall** = matched ground-truth items ÷ total ground-truth items.
- **Precision** = matched findings ÷ (matched findings + confirmed false positives).
- **Field accuracy**, per field, over *matched items only*: fraction whose field
  value is both present and correct. Scoring fields only on matched items keeps
  detection quality and record quality from contaminating each other.
- **False-positive rate on guards** = findings on designated
  no-crypto-here files ÷ number of guard files. Guards are plausible code that
  looks like crypto and is not (a variable named `rsa_key`, the word `.p12` in a
  comment, an import of a `hawk` HTTP-auth library).

### Unmatched findings: the adjudication rule

A finding that matches no ground-truth item is **not automatically a false
positive.** It may be a real cryptographic asset our corpus failed to label. A
benchmark that scores every surprise as an error is a benchmark that punishes
tools for being better than its author.

Every unmatched finding enters an adjudication queue and resolves to exactly one:

| Resolution | Effect |
|---|---|
| `confirmed-fp` | Counted against precision. Reasoning recorded. |
| `corpus-gap` | Ground truth was incomplete. A new item is added with `provenance: adjudicated`, and **every tool is re-scored against it**, including tools that also missed it. |
| `out-of-scope` | Real, but not a cryptographic asset under this benchmark's definition. Excluded from both numerator and denominator; the definition it failed is cited. |
| `unadjudicated` | Not yet resolved. Published as its own count. |

**Published results always show the unadjudicated count.** A benchmark reporting
zero unadjudicated findings is either finished or lying, and the reader is
entitled to tell which.

Adjudications are recorded in `results/adjudications/` with reasoning, one file
per decision, and are the first thing to attack if you think a result is wrong.

### No composite score

There is no single "CBOM score" and there will not be one. A weighted composite
is where a benchmark author's thumb goes on the scale — the weights are always
arguable and always chosen after seeing the numbers. Readers who want a ranking
can build one from the published per-field, per-surface tables and will at least
know what they weighted.

---

## The human baseline

The most important row in the results table is not a tool.

One mid-size repository is hand-inventoried the way a security team actually does
it — a person, a spreadsheet, a fixed time budget — and scored by the identical
rules. This is included because the real alternative to a CBOM tool is almost
never a competing CBOM tool. It is "we will spreadsheet it one more cycle."

The human row is reported with its time cost. Methodology for it:

- Fixed, pre-declared time budget, recorded before starting.
- The person has the repository and normal tooling (grep, IDE, dependency lists).
- They do not have any tool in this benchmark, and have not seen the ground truth.
- The resulting spreadsheet is scored by the same harness, unmodified.

Its weaknesses — one person, one repo, not a controlled study — are stated with
the result. It is an illustration with an honest denominator, not a study.

---

## Tool inclusion and the legal constraint

**Named, published results: open-source tools only.**

Commercial security-tool licences frequently prohibit publishing benchmark
results. The term of art is a **"DeWitt clause"** — borrowed from the database
industry, where Oracle's licence terms were used against Professor David DeWitt
for publishing comparative benchmarks in the 1980s. Applying the label to
security software is an analogy, but the clauses are real and verifiable:

> "disclose, publish or otherwise make publicly available any benchmark,
> performance or comparison tests that Customer (or a third-party contracted by
> Customer) runs on the Products, in whole or in part"
> — Palo Alto Networks End User License Agreement, February 2025, restrictions
> item (vi)

> End User "is prohibited, directly or indirectly, from and may not attempt to:
> … (e) disclose the results of any benchmarking or performance measurements from
> use of the Software"
> — Fortinet Product License Agreement, prohibited acts item (e). Note this one
> is absolute, with no consent carve-out.

We have **not** verified such clauses in any specific SAST or CBOM vendor's
agreement — most are not public. The defensible claim, and the only one made
here, is that these clauses are common in commercial security software, not that
any particular vendor uses one.

The precedent for our policy is [OWASP
Benchmark](https://owasp.org/www-project-benchmark/), which reaches the identical
conclusion: "It is likely to be against the terms of a commercial tool's license
to publicly release that tool's score against an OWASP Benchmark." OWASP
publishes scorecards for free and open-source tools only. Academia has already
been forced into the same workaround — Afrose et al. (IEEE TSE 2023) anonymised
their fourth tool as "Tool A", stating: "Tool A has an educational license that
generally does not allow publishing comparison with other tools."

Therefore:

- **Open-source tools** are named, versioned by commit, and published in full.
- **Commercial tools** are either (a) named with written permission from the
  vendor, obtained in advance and cited, or (b) omitted entirely.
  De-identified commercial results ("Vendor A") are **not** published — they
  create an unfalsifiable claim, which is precisely what this benchmark exists
  to avoid.
- **A tool we could not run is reported as "not evaluated", with the reason.**
  It is never reported as a zero. Inability to obtain or run a tool is a gap in
  the benchmark's coverage, not a finding about the tool.

Every tool's exact version, commit hash, invocation command, and configuration is
published in `results/runs/`. Non-default configuration is justified in writing.
Where a tool has a documented "more thorough" mode, it is run in that mode, and
we say so.

---

## Corpus design constraints

The corpus is the benchmark. These constraints exist to keep it honest, and each
is checkable by an outside reviewer:

1. **No fixture may be designed so that a specific tool fails.** Every fixture
   must be defensible as something a real codebase plausibly contains. "Would a
   reviewer recognise this as production code?" is the test.
2. **No fixture may depend on an idiosyncrasy of one tool's engine.** If a case
   is only findable by regex, or only by AST, it is tagged with its surface and
   scored there — not slipped into the general pool.
3. **Guards are first-class.** Roughly half the corpus is code that looks
   cryptographic and is not. Precision without guards is unmeasurable, and a
   false positive is the expensive failure in compliance evidence: it reaches an
   assessor who is not a cryptographer and becomes a finding against their client.
4. **Every fixture is licensed for redistribution** and its origin recorded.

---

## Conflict of interest

CipherM maintains this benchmark and is measured by it. The specific commitments:

1. **CipherM's failures are published in the same table, at the same prominence,
   as every other tool's.** Not in an appendix.
2. **Scoring rules were frozen before any tool was run**, this document is
   version-controlled, and its history is public. Any change after first
   publication is a dated, reasoned amendment — never a silent edit.
3. **Rules may not be tuned against the held-out set.** See above.
4. **Known CipherM defects are disclosed in the results**, including ones the
   benchmark did not catch.

On that last point, entered here in advance rather than extracted later:

- On 2026-07-29 CipherM's own regression corpus surfaced **13 defects in
  CipherM's own detection rules**, two of them blocking. One classified NIST
  post-quantum ML-DSA code as quantum-vulnerable *classical* DSA — an inversion
  of the product's central claim. Another flagged a hardened TLS 1.2
  configuration as TLS 1.0.
- **Two defects remain open**: commented-out code is inventoried as a live asset
  (the regex engine has no comment model), and `.p12` in prose matches the
  PKCS#12 keystore rule. Both are recorded, with the reasoning for why the
  available fix was rejected as worse than the defect.
- On 2026-07-30, running a CycloneDX validator over CipherM's own output for the
  first time produced **248 schema violations** — every cryptographic component
  in the document was invalid. Cause: a null `oid`, an out-of-spec
  `quantumProperties` key, and invented enum values. Fixed same day and now gated
  by a conformance test. It had shipped undetected because nobody had ever run a
  validator over it.

These are stated up front because a reader who discovers them independently is
entitled to conclude we hid them.

---

## Amendment log

| Date | Change | Reason |
|---|---|---|
| 2026-07-30 | v0.1 initial draft | Scoring rules frozen prior to first run. |
