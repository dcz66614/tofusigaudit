# TofuSigAudit

A census of GPG trust chains in the OpenTofu Registry, plus `tofu-sig-audit`,
a CLI that audits one provider or a `.terraform.lock.hcl` before `tofu init`.

OpenTofu verifies provider release checksums against GPG keys submitted to its
registry, but by default it silently skips validation when no key is
registered (`OPENTOFU_ENFORCE_GPG_VALIDATION=false`) and does not enforce key
expiry (`OPENTOFU_ENFORCE_GPG_EXPIRATION=false`).

## Headline result (census 2026-12-25, registry commit a84bc44)

Of 4589 eligible providers (latest stable version), **76.31%** (3502/4589)
cannot pass strict GPG verification:

- **Track A, silent skip:** 74.70% (3428/4589) register no key at all.
- **Track B, hard init break:** 1.26% (58/4589) have a registered key but
  verification hard-fails (unknown issuer 31, missing checksum asset 25,
  missing signature asset 2). Within the eligible set this is the only
  class that breaks a default `tofu init`; a further 199 unkeyed providers
  whose checksum asset 404s break init too.
- **Track C, expired/revoked key:** 0.35% (16/4589) verify only under an
  expired key (signed after key expiry 6, expired since signing 10).
- Verified valid: 23.69% (1087/4589).
- Among providers that register a key, the conditional defect rate is
  **6.37%** (74/1161); excluding dead checksum assets, 4.31% (49/1136).
- 2025-2026 signature-year subset: 54.40% (1112/2044) strict failure.

See `RESULTS_SUMMARY.md` and `paper/paper.pdf`. No claim is made that
unverified providers contain malicious code.

## CLI

```bash
pip install .   # or PYTHONPATH=src python3 -m tofu_sig_audit
tofu-sig-audit hashicorp/aws
tofu-sig-audit --lockfile .terraform.lock.hcl
tofu-sig-audit --strict-expired namespace/name@1.2.3
```

Exit codes: 0 all verified valid; 1 Track A/B present (Track C too with
`--strict-expired`); 2 fetch/parse error. Signing keys are fetched from the
registry download endpoint, exactly as tofu receives them.

## Reproduce

```bash
python3 scripts/collect.py pilot    # stratified pilot + gates
python3 scripts/analyze.py pilot
python3 scripts/dual_check.py       # 20-case dual-path re-verification
python3 scripts/collect.py main     # census (resumable cache)
python3 scripts/reclassify.py       # offline reclassification from cache (R2)
python3 scripts/analyze.py main
python3 scripts/audit_evidence.py   # 80-case audit evidence dump
python3 scripts/build_figures.py && python3 scripts/build_paper.py
python3 -m pytest tests/ -q
python3 scripts/verify_all.py
```

Requires a local clone of `opentofu/registry` at `data/registry` (read-only
parsing; no registry code is executed) and GnuPG.

MIT License.
