# P102R Novelty review (targeted search, 2026-12-25)

Question: has anyone published a census of OpenTofu Registry provider GPG
trust chains (key coverage + actual SHA256SUMS.sig verification + expiry)?

Verified facts (live-read 2026-12-25):
- Official signing docs: validation skipped when no registry key
  (OPENTOFU_ENFORCE_GPG_VALIDATION=false default), expiry not enforced by
  default (OPENTOFU_ENFORCE_GPG_EXPIRATION=false).
  https://github.com/opentofu/opentofu/blob/main/website/docs/cli/plugins/signing.mdx
- OpenTofu 1.8.0 blog (2024-07-29) asked authors to submit keys; missing-key
  message quoted. https://opentofu.org/blog/opentofu-1-8-0/
- Registry repo src (commit a84bc44, read as text): validate/bump contains no
  signature verification; check-provider-gpg only reports key presence;
  key lookup = namespace + provider dirs, hashicorp->opentofu effective
  namespace mapping.
- Searches 2026-12-25 ("opentofu registry GPG keys coverage census providers
  signed percentage audit"; "opentofu registry provider signing key expired
  unknown issuer") returned: official docs, single-provider key-submission
  issues, vendor supply-chain guides (Scalr), HashiCorp CI incident writeups
  noting OpenTofu re-signs hashicorp providers, and an MCP registry-inspector
  (versions/protocols/platforms, no GPG). No registry-wide GPG coverage /
  verification census found. Targeted search only; absence not proven.
  Official internal dashboards, if any, unverified.

Boundary: no claim of inventing OpenPGP verification or discovering the
skip behaviour (documented since 1.8). Contribution narrowed to: first
found public full-registry measurement splitting silent-skip (Track A),
hard init break (Track B) and expired/revoked-key (Track C) at latest stable
version, with activity strata, plus a pre-init lockfile/single-provider CLI.
Distinct from P095 AurUnsat (AUR dependency satisfiability), P099
SchemaDialect, P101 McpLaunchBreak (MCP package entry points, NO-GO).
