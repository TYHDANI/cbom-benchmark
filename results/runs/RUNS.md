# Run provenance

Every scored run records the exact tool version, invocation and configuration.
A benchmark you cannot re-run is an assertion, not a measurement.

## cipherm

- Version: repo `feat/federal-compliance-2026-07-26` @ 95c66c7, rule bundle 167 rules
- Invocation: `python -m cipherm_scan.cli corpus/fixtures --format cbom -o results/runs/cipherm.cbom.json`
- Config: defaults. No flags, no rule overrides.
- **Caveat: rules were tuned against this corpus over four iterations.** The
  recall figure is overfitted and is not a generalisation estimate.

## cbomkit

- Image: `ghcr.io/cbomkit/cbomkit-action:latest`
  digest `sha256:a4d3bee94503857d9c82a41879051034762c5baee1a901c4ff2238493a48c620`
- Platform: `linux/arm64` (native on Apple Silicon, no emulation)
- Invocation:
  `docker run --rm -e GITHUB_WORKSPACE=/work -v <ws>:/work -v <out>:/cbom \
     ghcr.io/cbomkit/cbomkit-action:latest java -Xmx3g -jar /cbomkit-action/CBOMkit-action.jar`
- **Non-default configuration, disclosed:** heap reduced from the image default
  `-Xmx16g` to `-Xmx3g` to fit an 8 GB VM. The scan completed in ~1s over 154
  lines and never approached the limit, so this is not believed to affect the
  result — but it is a deviation and is recorded as one.
- **Corpus restructuring required.** CBOMkit indexes projects by build manifest.
  Against the flat fixture directory it found 0 projects and 0 findings. It was
  given a realistic layout — `java-app/pom.xml` + `src/main/java/...`,
  `python-app/requirements.txt` — which is how the code would exist in reality.
  Nothing else was changed. Java sources were NOT compiled; CBOMkit documents
  that it does not build the repo before scanning.
- Config otherwise: defaults. No rule tuning, no per-corpus adjustment, and the
  tool had no prior exposure to this benchmark.
