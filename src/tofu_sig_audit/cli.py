"""tofu-sig-audit CLI: audit one provider or a .terraform.lock.hcl.

Exit codes: 0 verified valid; 1 Track A/B (Track C too with
--strict-expired); 2 fetch/parse error. audit() always returns
(result_dict, leaf_class_str); error paths return leaf 'fetch_error' or
'no_stable_version' so main() can never fail open to exit 0.
"""
import argparse, json, re, sys, time, urllib.request, urllib.error
from .core import latest_stable, verify_detached, classify

RAW = "https://raw.githubusercontent.com/opentofu/registry/main"
REGISTRY = "https://registry.opentofu.org/v1/providers"
UA = {"User-Agent": "tofu-sig-audit/0.2"}

def fetch(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, b""
    except Exception:
        return "error", b""

def blacklist_for(ns, name):
    """versions_blacklist.json entries for this provider (empty on failure,
    disclosed by caller via the returned flag)."""
    st, data = fetch(f"{RAW}/versions_blacklist.json")
    if st != 200:
        return frozenset(), False
    out = {e["version"] for e in json.loads(data).get("providers", [])
           if e.get("namespace") == ns and e.get("name") == name}
    return frozenset(out), True

def key_blobs(ns, name, version, targets):
    """Signing keys exactly as tofu receives them: registry download endpoint."""
    if not targets:
        raise RuntimeError("no targets in provider metadata")
    t = targets[0]
    url = f"{REGISTRY}/{ns}/{name}/{version}/download/{t['os']}/{t['arch']}"
    st, data = fetch(url)
    if st in (403, 429):
        raise RuntimeError(f"HTTP {st} hard stop")
    if st != 200:
        raise RuntimeError(f"registry download endpoint HTTP {st}")
    keys = (json.loads(data).get("signing_keys") or {}).get("gpg_public_keys") or []
    return [k["ascii_armor"].encode() for k in keys if k.get("ascii_armor")]

def audit(ns, name, version=None, as_of=None):
    ns, name = ns.lower(), name.lower()
    if as_of is None:
        as_of = int(time.time())  # live audit: expiry as of now, not census date
    st, data = fetch(f"{RAW}/providers/{ns[0]}/{ns}/{name}.json")
    if st != 200:
        return {"provider": f"{ns}/{name}", "leaf": "fetch_error",
                "subcause": f"metadata_{st}"}, "fetch_error"
    versions = json.loads(data).get("versions") or []
    blacklist, bl_ok = blacklist_for(ns, name)
    if version:
        v = next((x for x in versions if x["version"] == version), None)
        if v is None:
            return {"provider": f"{ns}/{name}", "leaf": "fetch_error",
                    "subcause": "version_not_found"}, "fetch_error"
        if version in blacklist:
            return {"provider": f"{ns}/{name}", "version": version,
                    "leaf": "fetch_error", "subcause": "blacklisted_version"}, "fetch_error"
    else:
        v = latest_stable(versions, blacklist)
        if v is None:
            return {"provider": f"{ns}/{name}", "leaf": "no_stable_version"}, "no_stable_version"
    if not v.get("shasums_url") or not v.get("shasums_signature_url"):
        return {"provider": f"{ns}/{name}", "version": v["version"],
                "leaf": "fetch_error", "subcause": "metadata_missing_sig_urls"}, "fetch_error"
    blobs = key_blobs(ns, name, v["version"], v.get("targets") or [])
    sums_st, sums = fetch(v["shasums_url"])
    sig_st, sig = fetch(v["shasums_signature_url"])
    if 429 in (sums_st, sig_st):
        raise RuntimeError("HTTP 429 hard stop")
    verify = verify_detached(sums, sig, blobs) if (blobs and sums_st == sig_st == 200) else None
    leaf, sub = classify(bool(blobs), sums_st, sig_st, verify, as_of=as_of)
    out = {"provider": f"{ns}/{name}", "version": v["version"], "leaf": leaf,
           "subcause": sub, "n_key_files": len(blobs), "as_of": as_of,
           "blacklist_checked": bl_ok}
    if verify:
        out["verify"] = {k: verify.get(k) for k in ("status", "signing_fpr", "primary_fpr",
                                                    "sig_created", "issuer_keyid",
                                                    "key_expires", "key_revoked", "sig_expired")}
    return out, leaf

def parse_lockfile(text):
    """[(namespace, name, version)] from .terraform.lock.hcl provider blocks;
    constraints/comments/other attributes may precede version."""
    out = []
    for m in re.finditer(r'provider\s+"(?:registry\.opentofu\.org/|registry\.terraform\.io/)?'
                         r'([^"/]+)/([^"/]+)"\s*\{(.*?)\n\}', text, re.S):
        vm = re.search(r'\bversion\s*=\s*"([^"]+)"', m.group(3))
        if vm:
            out.append((m.group(1), m.group(2), vm.group(1)))
    return out

def main(argv=None):
    ap = argparse.ArgumentParser(prog="tofu-sig-audit")
    ap.add_argument("provider", nargs="?", help="namespace/name[@version]")
    ap.add_argument("--lockfile", help="path to .terraform.lock.hcl")
    ap.add_argument("--strict-expired", action="store_true",
                    help="exit 1 also for expired/revoked-key (Track C)")
    a = ap.parse_args(argv)
    if a.lockfile:
        targets = parse_lockfile(open(a.lockfile).read())
        if not targets:
            print(json.dumps({"error": "no providers parsed from lockfile"})); return 2
    elif a.provider:
        m = re.fullmatch(r"([^/@]+)/([^/@]+)(?:@(.+))?", a.provider)
        if not m:
            print(json.dumps({"error": "expected namespace/name[@version]"})); return 2
        targets = [(m.group(1), m.group(2), m.group(3))]
    else:
        ap.print_help(); return 2
    worst = 0
    for ns, name, ver in targets:
        try:
            out, leaf = audit(ns, name, ver)
        except RuntimeError as e:
            print(json.dumps({"error": str(e)})); return 2
        print(json.dumps(out))
        if leaf in ("silent_skip_no_namespace_key", "hard_init_break"):
            worst = max(worst, 1)
        elif leaf == "verified_expired_or_revoked_key" and a.strict_expired:
            worst = max(worst, 1)
        elif leaf in ("fetch_error", "no_stable_version", "sums_missing_no_key"):
            worst = max(worst, 2)
    return worst

if __name__ == "__main__":
    sys.exit(main())
