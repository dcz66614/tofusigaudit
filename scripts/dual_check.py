"""Independent second-path check: fresh GnuPG homedir, raw --verify exit/status,
compared with core classification on 20 pilot cases across leaf classes.
Both paths use GnuPG math (disclosed); this checks plumbing/classification."""
import json, os, random, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
rows = json.load(open(ROOT / "results/pilot.json"))
rng = random.Random(10253)
picked = []
for leaf in ("verified_valid_key", "hard_init_break",
             "verified_expired_or_revoked_key", "silent_skip_no_namespace_key"):
    pool = [r for r in rows if r["leaf"] == leaf]
    picked += rng.sample(pool, min(5, len(pool)))
# top up to 20 with valid
pool = [r for r in rows if r["leaf"] == "verified_valid_key" and r not in picked]
picked += rng.sample(pool, 20 - len(picked))

def second_path(r):
    if not r["has_key"]:
        return "silent_skip_no_namespace_key"
    cache = ROOT / "data/cache"
    sums = cache / f"{r['namespace']}__{r['name']}__{r['version']}.sums"
    sig = cache / f"{r['namespace']}__{r['name']}__{r['version']}.sig"
    if r["sig_status"] == 404 or r["sums_status"] == 404:
        return "hard_init_break"
    with tempfile.TemporaryDirectory() as td:
        home = os.path.join(td, "g"); os.mkdir(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        for k in r["key_files"]:
            subprocess.run(["gpg", "--batch", "--quiet", "--import",
                            str(ROOT / "data/registry" / k)],
                           capture_output=True, env=env)
        p = subprocess.run(["gpg", "--batch", "--status-fd=1", "--verify",
                            str(sig), str(sums)], capture_output=True, text=True,
                           errors="replace", env=env)
        tags = [ln.split()[1] for ln in p.stdout.splitlines() if ln.startswith("[GNUPG:]")]
        if "EXPKEYSIG" in tags or "REVKEYSIG" in tags: return "verified_expired_or_revoked_key"
        if "VALIDSIG" in tags:
            # independent as-of expiry check from colon listing
            lk = subprocess.run(["gpg", "--batch", "--with-colons", "--list-keys"],
                                capture_output=True, text=True, env=env).stdout
            from tofu_sig_audit.core import AS_OF_EPOCH as as_of
            for ln in lk.splitlines():
                f = ln.split(":")
                if f[0] in ("pub", "sub") and f[6] and int(f[6]) <= as_of:
                    return "verified_expired_or_revoked_key"
                if f[0] in ("pub", "sub") and f[1] == "r":
                    return "verified_expired_or_revoked_key"
            return "verified_valid_key"
        return "hard_init_break"

out, agree = [], 0
for r in picked:
    sp = second_path(r)
    ok = sp == r["leaf"]; agree += ok
    out.append({"provider": f"{r['namespace']}/{r['name']}", "version": r["version"],
                "core_leaf": r["leaf"], "second_path_leaf": sp, "agree": ok})
json.dump({"n": len(out), "agree": agree, "cases": out},
          open(ROOT / "results/dual_check.json", "w"), indent=1)
print(f"dual_check {agree}/{len(out)}")
