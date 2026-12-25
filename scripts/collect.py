"""Frame build + pilot/main fetch & classify. Resumable cache in data/cache/."""
import json, os, random, sys, threading, time
import requests
from concurrent.futures import ThreadPoolExecutor
_local = threading.local()
def _session():
    if not hasattr(_local, "s"):
        _local.s = requests.Session()
    return _local.s
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from tofu_sig_audit.core import latest_stable, verify_detached, classify, parse_list_packets, _gpg
import tempfile

REG = ROOT / "data" / "registry"
CACHE = ROOT / "data" / "cache"; CACHE.mkdir(parents=True, exist_ok=True)
UA = {"User-Agent": "tofu-sig-audit/0.1 (research census; contact via github dcz66614)"}
COMMIT = "a84bc44c357fca78daba3d04367cfad243331912"

def key_files(ns, name):
    eff = "opentofu" if ns == "hashicorp" else ns  # EffectiveNamespace()
    base = REG / "keys" / eff[0].lower() / eff
    out = []
    for d in (base, base / name):
        if d.is_dir():
            out += sorted(p for p in d.iterdir() if p.is_file())
    return out

def build_frame():
    bl = {}
    for e in json.load(open(REG / "versions_blacklist.json")).get("providers", []):
        bl.setdefault((e["namespace"], e["name"]), set()).add(e["version"])
    frame = []
    for p in sorted(REG.glob("providers/*/*/*.json")):
        ns, name = p.parent.name, p.stem
        d = json.load(open(p))
        v = latest_stable(d.get("versions") or [], bl.get((ns, name), frozenset()))
        kf = key_files(ns, name)
        rec = {"namespace": ns, "name": name, "has_key": bool(kf),
               "n_key_files": len(kf),
               "key_files": [str(k.relative_to(REG)) for k in kf]}
        if v is None:
            rec.update(version=None, leaf="no_stable_version")
        else:
            rec.update(version=v["version"], shasums_url=v.get("shasums_url"),
                       sig_url=v.get("shasums_signature_url"))
            if not rec["shasums_url"] or not rec["sig_url"]:
                rec["leaf"] = "metadata_missing_sig_urls"
        frame.append(rec)
    return frame

def fetch(url):
    """Return (status, bytes). status int or 'error'. 429 raises. Non-200/404
    statuses are preserved verbatim; core.classify maps them to fetch_error."""
    for attempt in range(2):
        try:
            r = _session().get(url, headers=UA, timeout=30)
            if r.status_code == 429:
                raise RuntimeError("HTTP 429 hard stop: " + url)
            if r.status_code < 500 or attempt == 1:
                return r.status_code, r.content if r.status_code == 200 else b""
        except RuntimeError:
            raise
        except Exception:
            if attempt == 1:
                return "error", b""
        time.sleep(1.0)
    return "error", b""

def cached_fetch(rec, kind, url):
    fn = CACHE / f"{rec['namespace']}__{rec['name']}__{rec['version']}.{kind}"
    meta_fn = fn.with_suffix(fn.suffix + ".json")
    if meta_fn.exists():
        st = json.load(open(meta_fn))["status"]
        return st, fn.read_bytes() if fn.exists() else b""
    st, data = fetch(url)
    if st == 200:
        fn.write_bytes(data)
    json.dump({"status": st, "url": url, "bytes": len(data)}, open(meta_fn, "w"))
    return st, data

def process(rec):
    rec = dict(rec)
    if rec.get("leaf"):
        return rec
    sums_st, sums = cached_fetch(rec, "sums", rec["shasums_url"])
    sig_st, sig = cached_fetch(rec, "sig", rec["sig_url"])
    rec["sums_status"], rec["sig_status"] = sums_st, sig_st
    rec["sums_bytes"], rec["sig_bytes"] = len(sums), len(sig)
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
                          "keys_imported")}
    leaf, sub = classify(rec["has_key"], sums_st, sig_st, verify)
    rec["leaf"], rec["subcause"] = leaf, sub
    return rec

def run(records, out_name):
    todo = [r for r in records]
    results, done = [], 0
    with ThreadPoolExecutor(max_workers=32) as ex:
        for rec in ex.map(process, todo):
            results.append(rec); done += 1
            if done % 200 == 0:
                print(done, "/", len(todo), flush=True)
    results.sort(key=lambda r: (r["namespace"], r["name"]))
    json.dump(results, open(ROOT / "results" / out_name, "w"), indent=1)
    from collections import Counter
    print(out_name, Counter(r["leaf"] for r in results))
    return results

if __name__ == "__main__":
    mode = sys.argv[1]
    frame = build_frame()
    json.dump(frame, open(ROOT / "data" / "frame.json", "w"), indent=1)
    from collections import Counter
    print("frame", len(frame), "has_key", sum(r["has_key"] for r in frame),
          Counter(r.get("leaf", "candidate") for r in frame))
    cand = [r for r in frame if not r.get("leaf")]
    if mode == "pilot":
        rng = random.Random(10251)
        keyed = sorted([r for r in cand if r["has_key"]], key=lambda r: (r["namespace"], r["name"]))
        unkeyed = sorted([r for r in cand if not r["has_key"]], key=lambda r: (r["namespace"], r["name"]))
        sample = rng.sample(keyed, 200) + rng.sample(unkeyed, 100)
        json.dump({"seed": 10251, "keyed_frame": len(keyed), "unkeyed_frame": len(unkeyed),
                   "sample": [f"{r['namespace']}/{r['name']}" for r in sample]},
                  open(ROOT / "data" / "pilot_sample.json", "w"), indent=1)
        run(sample, "pilot.json")
    elif mode == "main":
        run(frame, "main.json")
