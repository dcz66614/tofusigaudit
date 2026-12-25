"""Offline reclassification of pilot+main from cached SHA256SUMS/.sig and
registry key files (R2 fix for Gemini R1 P0s). No network. Writes
results/{pilot,main}.json in place and results/reclassify_diff.json."""
import json, os, sys, tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from tofu_sig_audit.core import verify_detached, classify, parse_list_packets, _gpg
REG = ROOT / "data" / "registry"
CACHE = ROOT / "data" / "cache"

def process(rec):
    rec = dict(rec)
    if rec.get("leaf") in ("no_stable_version", "metadata_missing_sig_urls") or not rec.get("version"):
        return rec
    sums_st, sig_st = rec.get("sums_status"), rec.get("sig_status")
    base = CACHE / f"{rec['namespace']}__{rec['name']}__{rec['version']}"
    sums = Path(str(base)+".sums").read_bytes() if sums_st == 200 else b""
    sig = Path(str(base)+".sig").read_bytes() if sig_st == 200 else b""
    verify = None
    if sig_st == 200 and sums_st == 200:
        blobs = [(REG / k).read_bytes() for k in rec["key_files"]]
        if blobs:
            verify = verify_detached(sums, sig, blobs)
        else:
            with tempfile.TemporaryDirectory() as td:
                home = os.path.join(td, "g"); os.mkdir(home, 0o700)
                sp = os.path.join(td, "s.sig"); open(sp, "wb").write(sig)
                pkt = _gpg(home, ["--list-packets", sp])
                verify = dict(parse_list_packets(pkt.stdout + pkt.stderr), status="no_key")
        rec["verify"] = {k: verify.get(k) for k in
                         ("status", "signing_fpr", "primary_fpr", "sig_created",
                          "issuer_keyid", "issuer_fpr", "key_expires", "key_revoked",
                          "sig_expired", "keys_imported")}
    leaf, sub = classify(rec["has_key"], sums_st, sig_st, verify)
    rec["leaf"], rec["subcause"] = leaf, sub
    return rec

def run(name):
    rows = json.load(open(ROOT / "results" / name))
    with ThreadPoolExecutor(max_workers=16) as ex:
        out = list(ex.map(process, rows))
    out.sort(key=lambda r: (r["namespace"], r["name"]))
    diff = [{"provider": f"{o['namespace']}/{o['name']}", "version": o.get("version"),
             "old_leaf": r["leaf"], "old_subcause": r.get("subcause"),
             "new_leaf": o["leaf"], "new_subcause": o.get("subcause")}
            for r, o in zip(sorted(rows, key=lambda r: (r["namespace"], r["name"])), out)
            if (r["leaf"], r.get("subcause")) != (o["leaf"], o.get("subcause"))]
    json.dump(out, open(ROOT / "results" / name, "w"), indent=1)
    print(name, Counter(r["leaf"] for r in out), "changed", len(diff))
    return diff

if __name__ == "__main__":
    diffs = {n: run(n) for n in ("pilot.json", "main.json")}
    json.dump(diffs, open(ROOT / "results/reclassify_diff.json", "w"), indent=1)
    for d in diffs["main.json"]:
        print(d)
