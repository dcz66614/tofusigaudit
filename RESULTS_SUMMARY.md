# P102R TofuSigAudit — Results Summary (2026-12-25, R2)

Frame: 5023 providers, opentofu/registry commit
a84bc44c357fca78daba3d04367cfad243331912 (2026-12-25T08:21Z), parsed
read-only. Latest stable SemVer per provider; 234 no stable version;
4789 candidates, 1161 with at least one registry key file (namespace +
provider level, hashicorp->opentofu effective-namespace mapping).

R2 correction (Gemini R1 REVISE): R1 evaluated expiry as of 2025-12-25
instead of 2026-12-25, let VALIDSIG overwrite EXPKEYSIG, read the primary
fingerprint from the wrong VALIDSIG field, ignored EXPSIG, folded one
HTTP 451 into Track A, and the CLI failed open (exit 0) on metadata
errors. Pilot+main were reclassified offline from cached
SHA256SUMS/.sig/key assets (scripts/reclassify.py, diff in
results/reclassify_diff.json): 8/5023 main rows changed (7 valid->Track C,
1 Track A->fetch_error), pilot rows unchanged. Definitions unchanged.

## Pilot (seed 10251, keyed 200 + unkeyed 100) — all gates PASS

- fetch failure 0.00%; design-weighted headline 77.02%; weighted
  2025-2026 active 55.72% (n=188); keyed Track B+C 9.50% (19 cases,
  19 namespaces); dual-path re-verification 20/20 (both paths GnuPG math,
  disclosed; second path independently checks as-of expiry).

## Census leaf classes (closed, sum = 5023)

| Class | k | % of eligible |
|---|---|---|
| verified_valid_key | 1087 | 23.69% |
| Track A silent_skip_no_namespace_key | 3428 | 74.70% |
| Track B hard_init_break | 58 | 1.26% |
| Track C verified_expired_or_revoked_key | 16 | 0.35% |
| eligible total | 4589 | 100.00% |
| no_stable_version | 234 | — |
| sums_missing_no_key | 199 | — |
| fetch_error | 1 | — |

Headline strict-trust failure **76.31% (3502/4589)**; namespace-cluster
bootstrap 95% CI 72.27-79.82% (3461 clusters, descriptive); dropping
largest namespace opentofu (78 eligible) gives 77.61% (3501/4511).

Subcauses: valid 1087; no_registry_key 3388; sig_asset_missing_no_key 40;
unknown_issuer_key 31; sums_missing (with key) 25;
missing_sig_asset_with_key 2; signed_after_key_expiry 6;
expired_since_signing 10; sums_404 no key 199; http_451_451 1
(justtrackio/keep, fetch_error).

Keyed conditional defect (B+C)/(valid+B+C) = **6.37% (74/1161)**.

Signature-year strata: 2025-2026 54.40% (1112/2044); 2023-2024 86.86%
(886/1020); <=2022 98.56% (1435/1456); unknown 69/69 (sig_asset_missing_no_key
40, sums_missing 25, missing_sig_asset_with_key 2, no_registry_key 2 — the
last two have a saltpack-format and a 1-byte signature file).

hashicorp+opentofu 1.31% (2/153); community 78.90% (3500/4436).

Symmetric checksum-404 accounting: 224 total (25 keyed in Track B, 199
unkeyed non-eligible); dead release assets, not GPG-chain defects, and the
unkeyed ones also break default init. Pure GPG-chain Track B 33/4589;
keyed conditional pure-GPG defect 4.31% (49/1136). Extended headline
counting unkeyed checksum-404 as broken: 77.30% (3701/4788). Mirror dedup
(drop 75 hashicorp copies mirrored under opentofu): 77.56% (3501/4514),
keyed conditional 6.72% (73/1086). Removing expired-since-signing from
headline: 76.10% (3492/4589). Manski bounds over the 1 fetch_error case:
76.30-76.32%.

Manual audit: 80 cases across leaf classes (valid 20, Track A 31,
Track B 20, Track C 9), full SHA256SUMS + signature packet + key expiry
read per case, single annotator LLM-assisted, agree 80/80,
Clopper-Pearson upper 95% disagreement bound 3.68%. R2 additionally
rechecked all 16 Track C cases (results/track_c_audit.json), agree 16/16.

CLI live tests (R1): hashicorp/aws verified_valid_key exit 0;
0username/rabbitmq Track A exit 1; lockfile mode exit 1. R2 CLI fixes
covered by unit tests (exit 0/1/2 incl. nonexistent provider, lockfile
with constraints/comments, strict-expired).

Boundaries: within the eligible set only Track B breaks a default
`tofu init`; the 199 unkeyed checksum-404 providers break it too.
Tracks A and C are strict-trust failures default settings silently
tolerate. Verification is GnuPG-verdict; OpenTofu uses Go
ProtonMail/go-crypto/openpgp and no tofu/Go spot check was run (binaries
unavailable). Provider zip binaries not downloaded. Single-day snapshot,
latest stable only. No malicious-code claim. Novelty search targeted,
not systematic (NOVELTY_REVIEW.md).
