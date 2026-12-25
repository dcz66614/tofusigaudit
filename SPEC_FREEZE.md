# P102R TofuSigAudit SPEC FREEZE (2026-12-25, before pilot results read)

Topic from Gemini ideation (2026-12-25, conversation 10617260e1cf45c4); all numbers
independently re-measured. Registry snapshot: github.com/opentofu/registry commit
a84bc44c357fca78daba3d04367cfad243331912 (2026-12-25T08:21:06Z), shallow clone,
read-only JSON/key parsing; no registry code executed. Expiry evaluated as of
2026-12-25T00:00:00Z.

Frame: providers/{letter}/{namespace}/{name}.json (5,023 provider files). Latest
stable version per provider: strict SemVer core (optional leading v, 1-3 numeric
components padded), prerelease excluded, versions_blacklist.json exact
namespace/name/version excluded. Key presence: keys/{letter}/{namespace}/*.asc
(namespace-level) plus keys/{letter}/{namespace}/{name}/*.asc (provider-level),
matching src/internal/gpg/keycollection.go ListKeys (read as text 2026-12-25).
Effective namespace mapping hashicorp->opentofu for key lookup, per
src/internal/provider/provider.go EffectiveNamespace used by VersionDetails
(read 2026-12-25, before pilot; check-provider-gpg does not apply it).
Registry validate/bump code contains no signature verification (grep of
src/internal/provider, src/cmd/validate, read 2026-12-25); check-provider-gpg
only reports key presence.

Classes (mutually exclusive, closed): no_stable_version;
metadata_missing_sig_urls; fetch_error (non-404 network/5xx/timeout after one
retry; HTTP 429 = hard stop of the whole run, recorded, never silently folded);
eligible_determinable = stable version + sig URLs + SHA256SUMS fetched and
(.sig fetched or .sig deterministically 404):
- verified_valid_key: keys present, GnuPG detached verification succeeds,
  signing key/subkey neither expired nor revoked as of snapshot date.
- silent_skip_no_namespace_key (Track A): no namespace/provider key files;
  record .sig presence, issuer key ID and signature timestamp when present.
- hard_init_break (Track B): keys present but verification hard-fails;
  subcauses unknown_issuer_key / bad_signature / missing_sig_asset_with_key
  (.sig 404) / sums_missing (SHA256SUMS 404 with keys present).
- verified_expired_or_revoked_key (Track C): verification mathematically
  succeeds but signing key/subkey expired or revoked as of snapshot date;
  split signed_after_key_expiry (signature timestamp > key expiry) vs
  expired_since_signing. Revoked counted in Track C, flagged separately.
SHA256SUMS 404 without keys = sums_missing_no_key (separate, not eligible).

Headline: unverified_or_broken_latest_trust = (A+B+C)/eligible_determinable,
always reported split A/B/C, plus conditional defect rate among keyed
providers (B+C)/(valid+B+C), plus activity strata by signature year
(2025-2026 / 2023-2024 / <=2022 / unknown) and hashicorp+opentofu namespaces
split from community. Honest boundary: only the registry keyring vs latest
SHA256SUMS.sig chain; no provider zip downloaded; no claim of malicious code;
default tofu behaviour per official signing docs (read 2026-12-25):
OPENTOFU_ENFORCE_GPG_VALIDATION=false skips validation when no registry key,
OPENTOFU_ENFORCE_GPG_EXPIRATION=false does not enforce key expiry by default.
Track B is the only class that hard-fails default tofu init; A and C are
strict-trust failures that default settings silently tolerate. Wording must
keep this distinction everywhere.

Pilot: stratified by has_key, n=300 (keyed 200 + unkeyed 100), seed 10251,
from frame with stable version. Gates, all required, no post-hoc relaxation:
(1) non-404 fetch failure <=5% of pilot;
(2) design-weighted headline >=15% and >=10% in 2025-2026 signature-year
    subset (weighted);
(3) keyed layer B+C >=5% of keyed eligible, >=10 cases, >=6 namespaces;
(4) dual-path check 20/20: core classification vs independent fresh-GnuPG
    status re-verification script (both use GnuPG math; disclosed).
Any gate failure = NO-GO archive, no main run, no definition change.

Main (only if pilot GO): full census of frame (fetch SHA256SUMS+.sig per
provider, concurrency <=12, one retry, 429 hard stop). Census => no sampling
CI; report namespace-cluster descriptive bootstrap CI + domain LOO (drop
largest namespace, all rows retained). Orthogonal sensitivities:
exclude hashicorp/opentofu; activity strata; expired_since_signing removed
from headline; signed_after_key_expiry only; Manski bounds over fetch_error
and sums_missing_no_key. Audit: 80 true per-case across leaf classes
(20/class target, all if fewer), full SHA256SUMS + sig packet + key expiry
read per case, unique notes, single annotator disclosed, Clopper-Pearson
upper bound on disagreement.
CLI tofu-sig-audit: namespace/name[@version] or --lockfile .terraform.lock.hcl;
exit 0 verified_valid_key, 1 Track A/B (or C with --strict-expired),
2 fetch/parse error. 429 hard stop.

Addendum (2026-12-25, after pilot GO, before main results): census fetch
concurrency raised 12 -> 24 (pilot throughput ~75 providers/min; release-asset
CDN; 429 hard stop unchanged). Pilot gates all passed (see pilot_summary).
Addendum 2 (2026-12-25, census in progress, no main results read): fetch
switched urllib -> requests thread-local sessions (connection reuse through
proxy), concurrency 24 -> 32; same URLs, retry and 429 semantics; cache reused.

Addendum 3 (2026-12-25, R2 after Gemini R1 REVISE): R1 classifier bugs fixed
and pilot+main reclassified offline from cache (scripts/reclassify.py, no
re-fetch): AS_OF_EPOCH was 2025-12-25 not 2026-12-25; VALIDSIG overwrote
EXPKEYSIG; primary fingerprint read from VALIDSIG field 9 not 10; EXPSIG
unhandled; HTTP statuses other than 200/404 (one 451) folded into Track A
instead of fetch_error; CLI audit() returned int 2 on error paths so main()
failed open to exit 0, and CLI expiry used the census epoch not now.
Definitions unchanged; 8/5023 main rows changed class (7 valid->Track C,
1 Track A->fetch_error), pilot rows unchanged, pilot gates still PASS.
Reporting additions: symmetric checksum-404 split, pure-GPG Track B/keyed
rate, extended headline incl. unkeyed checksum-404, hashicorp/opentofu
mirror dedup, Manski bounds over fetch_error only, unknown-signature-year
breakdown. "Only Track B breaks default init" is henceforth qualified to
the eligible set (unkeyed checksum-404s break init too).
