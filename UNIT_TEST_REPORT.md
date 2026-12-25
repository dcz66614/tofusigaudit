# Unit Test Report — P102R TofuSigAudit (2026-12-25, R2)

## pytest
```
................                                                         [100%]
16 passed in 0.78s
```

## verify_all
```
PASS frame closed
PASS leaf recount
PASS headline k/n
PASS headline rate
PASS track_a
PASS track_b
PASS track_c
PASS valid
PASS tracks sum to headline
PASS audit 80
PASS audit notes unique
PASS dual 20/20
PASS track C audit all
PASS manski fetch-only
PASS checksum404 symmetric
PASS unknown year breakdown
PASS README.md no R1 headline
PASS RESULTS_SUMMARY.md no R1 headline
PASS paper/paper.tex no R1 headline
PASS README.md headline pct
PASS README.md no stale pilot headline as main
PASS RESULTS_SUMMARY.md headline pct
PASS RESULTS_SUMMARY.md no stale pilot headline as main
PASS paper/paper.tex headline pct
PASS paper/paper.tex no stale pilot headline as main
PASS cites closed
ALL PASS
```

## CLI live tests
```
hashicorp/aws -> verified_valid_key exit 0 (key 0C0AF313E5FD9F80, R2 rerun)
nope-nonexistent-xyz/missing -> fetch_error/metadata_404 exit 2 (R2; R1 failed open to 0)
0username/rabbitmq -> silent_skip_no_namespace_key exit 1 (R1)
--lockfile (both) -> exit 1 (R1)
```

## tests/test_core.py
```python
import os, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from tofu_sig_audit.core import (parse_semver, semver_key, is_stable, latest_stable,
                                 classify, verify_detached, parse_list_packets)

class TestSemver(unittest.TestCase):
    def test_order(self):
        self.assertGreater(semver_key("1.0.0"), semver_key("1.0.0-rc.1"))
        self.assertGreater(semver_key("1.0.0-rc.2"), semver_key("1.0.0-rc.1"))
        self.assertGreater(semver_key("1.0.1"), semver_key("1.0.0"))
        self.assertGreater(semver_key("2.0.0"), semver_key("1.999.999"))
        self.assertEqual(semver_key("v1.2"), semver_key("1.2.0"))
        self.assertGreater(semver_key("1.0.0-alpha.beta"), semver_key("1.0.0-alpha.1"))
        self.assertGreater(semver_key("1.0.0-alpha.1"), semver_key("1.0.0-alpha"))
    def test_stable_and_latest(self):
        self.assertTrue(is_stable("1.2.3")); self.assertFalse(is_stable("1.2.3-beta"))
        self.assertIsNone(parse_semver("not-a-version"))
        vs = [{"version": v} for v in ("1.0.0", "2.0.0-rc1", "1.5.0", "1.5.1")]
        self.assertEqual(latest_stable(vs)["version"], "1.5.1")
        self.assertEqual(latest_stable(vs, {"1.5.1"})["version"], "1.5.0")
        self.assertIsNone(latest_stable([{"version": "1.0.0-rc1"}]))

class TestClassify(unittest.TestCase):
    def test_branches(self):
        self.assertEqual(classify(False, 200, 200)[0], "silent_skip_no_namespace_key")
        self.assertEqual(classify(False, 200, 404)[1], "sig_asset_missing_no_key")
        self.assertEqual(classify(True, 200, 404), ("hard_init_break", "missing_sig_asset_with_key"))
        self.assertEqual(classify(True, 404, 200), ("hard_init_break", "sums_missing"))
        self.assertEqual(classify(False, 404, 404)[0], "sums_missing_no_key")
        self.assertEqual(classify(True, "error", 200)[0], "fetch_error")
        self.assertEqual(classify(True, 200, 200, {"status": "unknown_issuer"})[1], "unknown_issuer_key")
        self.assertEqual(classify(True, 200, 200, {"status": "bad_signature"})[1], "bad_signature")
    def test_expiry_split(self):
        v = {"status": "expired_or_revoked", "key_expires": 1700000000,
             "sig_created": 1600000000, "key_revoked": False}
        self.assertEqual(classify(True, 200, 200, v)[1], "expired_since_signing")
        v["sig_created"] = 1800000000
        self.assertEqual(classify(True, 200, 200, v)[1], "signed_after_key_expiry")
        v2 = {"status": "valid", "key_expires": 1900000000, "sig_created": 1760000000,
              "key_revoked": False}
        self.assertEqual(classify(True, 200, 200, v2)[0], "verified_valid_key")
        v2["key_revoked"] = True
        self.assertEqual(classify(True, 200, 200, v2)[1], "revoked_key")
    def test_packet_parse(self):
        txt = (":signature packet: algo 1, keyid 0C0AF313E5FD9F80\n"
               "\tversion 4, created 1796330713, md5len 0, sigclass 0x00\n"
               "\thashed subpkt 33 len 21 (issuer fpr v4 E3E6E43D84CB852EADB0051D0C0AF313E5FD9F80)\n"
               "\tsubpkt 16 len 8 (issuer key ID 0C0AF313E5FD9F80)\n")
        m = parse_list_packets(txt)
        self.assertEqual(m["sig_created"], 1796330713)
        self.assertEqual(m["issuer_keyid"], "0C0AF313E5FD9F80")

def _gen_key(home, name, extra=()):
    env = dict(os.environ, GNUPGHOME=home)
    subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                    "--quick-generate-key", name, "ed25519", "sign", "never"],
                   check=True, capture_output=True, env=env)
    pub = subprocess.run(["gpg", "--batch", "--export", "--armor", name],
                         check=True, capture_output=True, env=env).stdout
    return pub

class TestGpgRoundtrip(unittest.TestCase):
    def test_valid_bad_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "g"); os.mkdir(home, 0o700)
            pub = _gen_key(home, "Test <t@example.com>")
            pub2 = _gen_key(home, "Other <o@example.com>")
            sums = b"abc123  provider.zip\n"
            sp = os.path.join(td, "SHA256SUMS"); open(sp, "wb").write(sums)
            env = dict(os.environ, GNUPGHOME=home)
            subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                            "-u", "Test <t@example.com>", "--detach-sign", "--armor",
                            "-o", sp + ".sig", sp], check=True, capture_output=True, env=env)
            sig = open(sp + ".sig", "rb").read()
            v = verify_detached(sums, sig, [pub])
            self.assertEqual(v["status"], "valid", v)
            self.assertEqual(classify(True, 200, 200, v)[0], "verified_valid_key")
            v_bad = verify_detached(b"tampered\n", sig, [pub])
            self.assertEqual(v_bad["status"], "bad_signature", v_bad)
            v_unk = verify_detached(sums, sig, [pub2])
            self.assertEqual(v_unk["status"], "unknown_issuer", v_unk)

if __name__ == "__main__":
    unittest.main()

from tofu_sig_audit.core import parse_status_lines, AS_OF_EPOCH
import calendar
from tofu_sig_audit import cli as cli_mod

class TestStatusParse(unittest.TestCase):
    FPR = "A" * 40; PFPR = "B" * 40
    def validsig(self):
        return f"VALIDSIG {self.FPR} 2024-06-01 1717200000 0 4 0 22 10 00 {self.PFPR}"
    def test_as_of_epoch(self):
        self.assertEqual(AS_OF_EPOCH, calendar.timegm((2026, 12, 25, 0, 0, 0)))
    def test_expkeysig_not_overwritten_by_validsig(self):
        out = parse_status_lines([f"EXPKEYSIG {self.FPR[-16:]} Exp <e@example.com>",
                                  self.validsig()])
        self.assertEqual(out["status"], "expired_or_revoked")
        self.assertEqual(out["primary_fpr"], self.PFPR)
        self.assertEqual(out["sig_created"], 1717200000)
    def test_revkeysig_and_expsig(self):
        out = parse_status_lines([f"REVKEYSIG {self.FPR[-16:]} Rev <r@example.com>",
                                  self.validsig(), "KEYREVOKED"])
        self.assertEqual(out["status"], "expired_or_revoked"); self.assertTrue(out["key_revoked"])
        out = parse_status_lines(["EXPSIG " + self.FPR[-16:] + " X <x@example.com>",
                                  self.validsig()])
        self.assertEqual(out["status"], "expired_or_revoked"); self.assertTrue(out["sig_expired"])
        leaf, sub = classify(True, 200, 200, dict(out, key_expires=None, key_revoked=False))
        self.assertEqual((leaf, sub), ("verified_expired_or_revoked_key", "signature_expired"))
    def test_http_non404_is_fetch_error(self):
        for st in (403, 410, 451, 500, 503, "error"):
            self.assertEqual(classify(False, st, st)[0], "fetch_error", st)
            self.assertEqual(classify(True, 200, st)[0], "fetch_error", st)

def _gpg(home, *args, faked=None):
    env = dict(os.environ, GNUPGHOME=home)
    cmd = ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
    if faked: cmd += ["--faked-system-time", str(faked)]
    return subprocess.run(cmd + list(args), check=True, capture_output=True, env=env)

class TestExpiredRevokedE2E(unittest.TestCase):
    def test_expired_key_signed_before_expiry(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "g"); os.mkdir(home, 0o700)
            _gpg(home, "--quick-generate-key", "Exp <e@example.com>", "ed25519", "sign", "1y",
                 faked=1704067200)  # 2024-01-01, expires 2025-01-01
            sums = b"abc123  provider.zip\n"
            sp = os.path.join(td, "SHA256SUMS"); open(sp, "wb").write(sums)
            _gpg(home, "-u", "Exp <e@example.com>", "--detach-sign", "--armor",
                 "-o", sp + ".sig", sp, faked=1717200000)  # signed 2024-06-01
            pub = _gpg(home, "--export", "--armor", "Exp <e@example.com>").stdout
            v = verify_detached(sums, open(sp + ".sig", "rb").read(), [pub])
            self.assertEqual(v["status"], "expired_or_revoked", v)
            self.assertEqual(classify(True, 200, 200, v),
                             ("verified_expired_or_revoked_key", "expired_since_signing"))
    def test_primary_expired_subkey_signer(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "g"); os.mkdir(home, 0o700)
            _gpg(home, "--quick-generate-key", "Prim <p@example.com>", "ed25519", "cert", "1y",
                 faked=1704067200)
            env = dict(os.environ, GNUPGHOME=home)
            fpr = [l.split(":")[9] for l in subprocess.run(
                ["gpg", "--batch", "--with-colons", "--list-keys"],
                capture_output=True, text=True, env=env).stdout.splitlines()
                if l.startswith("fpr")][0]
            _gpg(home, "--quick-add-key", fpr, "ed25519", "sign", "never", faked=1704067200)
            sums = b"abc123  provider.zip\n"
            sp = os.path.join(td, "SHA256SUMS"); open(sp, "wb").write(sums)
            _gpg(home, "-u", "Prim <p@example.com>", "--detach-sign", "--armor",
                 "-o", sp + ".sig", sp, faked=1717200000)
            pub = _gpg(home, "--export", "--armor", "Prim <p@example.com>").stdout
            v = verify_detached(sums, open(sp + ".sig", "rb").read(), [pub])
            self.assertEqual(v["primary_fpr"], fpr, v)
            self.assertNotEqual(v["signing_fpr"], v["primary_fpr"])
            self.assertEqual(classify(True, 200, 200, v)[0],
                             "verified_expired_or_revoked_key")
    def test_revoked_key(self):
        with tempfile.TemporaryDirectory() as td:
            home = os.path.join(td, "g"); os.mkdir(home, 0o700)
            pub = _gen_key(home, "Rev <r@example.com>")
            sums = b"abc123  provider.zip\n"
            sp = os.path.join(td, "SHA256SUMS"); open(sp, "wb").write(sums)
            _gpg(home, "-u", "Rev <r@example.com>", "--detach-sign", "--armor",
                 "-o", sp + ".sig", sp)
            rev = os.path.join(home, "openpgp-revocs.d")
            cert = open(os.path.join(rev, os.listdir(rev)[0])).read()
            rp = os.path.join(td, "revoke.asc")
            open(rp, "w").write("\n".join(l[1:] if l.startswith(":") else l
                                          for l in cert.splitlines()))
            _gpg(home, "--import", rp)
            pub = _gpg(home, "--export", "--armor", "Rev <r@example.com>").stdout
            v = verify_detached(sums, open(sp + ".sig", "rb").read(), [pub])
            self.assertEqual(v["status"], "expired_or_revoked", v)
            self.assertEqual(classify(True, 200, 200, v),
                             ("verified_expired_or_revoked_key", "revoked_key"))

class TestCli(unittest.TestCase):
    def test_lockfile_constraints_and_comments(self):
        text = ('# comment\nprovider "registry.opentofu.org/hashicorp/aws" {\n'
                '  constraints = "~> 5.0"\n  version = "5.1.0"\n  hashes = []\n}\n'
                'provider "SAP/btp" {\n  version = "1.0.0"\n}\n')
        self.assertEqual(cli_mod.parse_lockfile(text),
                         [("hashicorp", "aws", "5.1.0"), ("SAP", "btp", "1.0.0")])
    def test_audit_error_leaf_is_str_and_main_exits_2(self):
        orig = cli_mod.fetch
        cli_mod.fetch = lambda url: (404, b"")
        try:
            out, leaf = cli_mod.audit("Nope", "Missing")
            self.assertEqual(leaf, "fetch_error")
            self.assertEqual(cli_mod.main(["nope/missing"]), 2)
        finally:
            cli_mod.fetch = orig
    def test_main_exit_codes(self):
        orig = cli_mod.audit
        try:
            for leaf, strict, want in [("verified_valid_key", False, 0),
                                       ("silent_skip_no_namespace_key", False, 1),
                                       ("hard_init_break", False, 1),
                                       ("verified_expired_or_revoked_key", False, 0),
                                       ("verified_expired_or_revoked_key", True, 1),
                                       ("fetch_error", False, 2),
                                       ("no_stable_version", False, 2)]:
                cli_mod.audit = lambda ns, n, v=None, leaf=leaf: ({"leaf": leaf}, leaf)
                argv = (["--strict-expired"] if strict else []) + ["a/b"]
                self.assertEqual(cli_mod.main(argv), want, (leaf, strict))
        finally:
            cli_mod.audit = orig
```

## scripts/collect.py
```python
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
```

## scripts/analyze.py
```python
"""Pilot gate evaluation + census statistics. Single source: results/*.json."""
import json, math, random, sys
from collections import Counter, defaultdict
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from tofu_sig_audit.core import ELIGIBLE, BROKEN

def wilson(k, n, z=1.959964):
    if n == 0: return (None, None)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))

def sig_year(r):
    ts = (r.get("verify") or {}).get("sig_created")
    if not ts: return "unknown"
    import datetime
    y = datetime.datetime.utcfromtimestamp(ts).year
    return "2025-2026" if y >= 2025 else ("2023-2024" if y >= 2023 else "<=2022")

def pilot():
    rows = json.load(open(ROOT / "results/pilot.json"))
    sample = json.load(open(ROOT / "data/pilot_sample.json"))
    frame = json.load(open(ROOT / "data/frame.json"))
    cand = [r for r in frame if not r.get("leaf")]
    Nk = sum(r["has_key"] for r in cand); Nu = len(cand) - Nk
    w = {True: Nk / 200, False: Nu / 100}
    elig = [r for r in rows if r["leaf"] in ELIGIBLE]
    def wratio(sub):
        num = sum(w[r["has_key"]] for r in sub if r["leaf"] in BROKEN)
        den = sum(w[r["has_key"]] for r in sub if r["leaf"] in ELIGIBLE)
        return num / den if den else None
    keyed = [r for r in rows if r["has_key"] and r["leaf"] in ELIGIBLE]
    bc = [r for r in keyed if r["leaf"] in ("hard_init_break", "verified_expired_or_revoked_key")]
    active = [r for r in rows if sig_year(r) == "2025-2026"]
    fetch_fail = sum(r["leaf"] == "fetch_error" for r in rows)
    gates = {
        "fetch_failure_rate": fetch_fail / len(rows),
        "weighted_headline": wratio(rows),
        "weighted_active_2025_2026": wratio(active),
        "active_n": len(active),
        "keyed_bc_rate": len(bc) / len(keyed) if keyed else None,
        "keyed_bc_cases": len(bc),
        "keyed_bc_namespaces": len({r["namespace"] for r in bc}),
        "eligible": len(elig),
    }
    gates["pass"] = (gates["fetch_failure_rate"] <= 0.05
                     and (gates["weighted_headline"] or 0) >= 0.15
                     and (gates["weighted_active_2025_2026"] or 0) >= 0.10
                     and (gates["keyed_bc_rate"] or 0) >= 0.05
                     and gates["keyed_bc_cases"] >= 10
                     and gates["keyed_bc_namespaces"] >= 6)
    out = {"frame_candidates": len(cand), "keyed_frame": Nk, "unkeyed_frame": Nu,
           "pilot_n": len(rows), "leaf": dict(Counter(r["leaf"] for r in rows)),
           "subcause": dict(Counter(r.get("subcause") for r in rows)), "gates": gates}
    json.dump(out, open(ROOT / "results/pilot_summary.json", "w"), indent=1)
    print(json.dumps(out, indent=1))
    return out

def rate(rows, pred=lambda r: r["leaf"] in BROKEN, den=lambda r: r["leaf"] in ELIGIBLE):
    k = sum(pred(r) for r in rows); n = sum(den(r) for r in rows)
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": k / n if n else None, "wilson95": [lo, hi]}

def cluster_boot(rows, reps=2000, seed=10252):
    """Namespace-cluster bootstrap of headline (descriptive, census)."""
    by = defaultdict(list)
    for r in rows:
        if r["leaf"] in ELIGIBLE: by[r["namespace"]].append(r)
    nss = sorted(by); rng = random.Random(seed); vals = []
    for _ in range(reps):
        k = n = 0
        for _ in nss:
            for r in by[rng.choice(nss)]:
                n += 1; k += r["leaf"] in BROKEN
        vals.append(k / n)
    vals.sort()
    return {"clusters": len(nss), "ci95": [vals[int(.025 * reps)], vals[int(.975 * reps) - 1]]}

def main_stats():
    rows = json.load(open(ROOT / "results/main.json"))
    elig = [r for r in rows if r["leaf"] in ELIGIBLE]
    out = {"frame": len(rows), "leaf": dict(Counter(r["leaf"] for r in rows)),
           "subcause": dict(Counter(r.get("subcause") for r in rows)),
           "headline": rate(rows),
           "track_a": rate(rows, lambda r: r["leaf"] == "silent_skip_no_namespace_key"),
           "track_b": rate(rows, lambda r: r["leaf"] == "hard_init_break"),
           "track_c": rate(rows, lambda r: r["leaf"] == "verified_expired_or_revoked_key"),
           "valid": rate(rows, lambda r: r["leaf"] == "verified_valid_key"),
           "keyed_conditional_bc": rate([r for r in rows if r["has_key"]],
               lambda r: r["leaf"] in ("hard_init_break", "verified_expired_or_revoked_key")),
           "cluster_bootstrap": cluster_boot(rows)}
    # domain LOO: drop largest namespace, all other rows retained
    ns_counts = Counter(r["namespace"] for r in elig)
    big = ns_counts.most_common(1)[0]
    out["loo_largest_namespace"] = {"namespace": big[0], "eligible_n": big[1],
        **rate([r for r in rows if r["namespace"] != big[0]])}
    out["by_sig_year"] = {y: rate([r for r in rows if sig_year(r) == y])
                          for y in ("2025-2026", "2023-2024", "<=2022", "unknown")}
    out["hashicorp_opentofu"] = rate([r for r in rows if r["namespace"] in ("hashicorp", "opentofu")])
    out["community"] = rate([r for r in rows if r["namespace"] not in ("hashicorp", "opentofu")])
    out["keyed"] = rate([r for r in rows if r["has_key"]])
    out["unkeyed"] = rate([r for r in rows if not r["has_key"]])
    # sensitivities (R2: the two R1 expired-since-signing sensitivities were
    # algebraically identical at revoked=0; keep one, add the missing ones)
    out["sens_no_expired_since_signing"] = rate(rows, lambda r: r["leaf"] in BROKEN
        and r.get("subcause") != "expired_since_signing")
    # Symmetric checksum-asset-404 accounting: dead release assets are not a
    # GPG-chain defect, and the unkeyed 404s break default init too.
    sums404_keyed = sum(r.get("subcause") == "sums_missing" for r in rows)
    sums404_unkeyed = sum(r["leaf"] == "sums_missing_no_key" for r in rows)
    out["checksum_asset_404"] = {"keyed": sums404_keyed, "unkeyed": sums404_unkeyed,
                                 "total": sums404_keyed + sums404_unkeyed}
    out["track_b_pure_gpg"] = rate(rows, lambda r: r["leaf"] == "hard_init_break"
                                   and r.get("subcause") != "sums_missing")
    out["keyed_conditional_pure_gpg"] = rate(
        [r for r in rows if r["has_key"] and r.get("subcause") != "sums_missing"],
        lambda r: r["leaf"] in ("hard_init_break", "verified_expired_or_revoked_key"))
    # Extended denominator: count unkeyed checksum-404 as broken (they are
    # known no-key, so this is a definition change, not a Manski bound).
    ext = [r for r in rows if r["leaf"] in ELIGIBLE or r["leaf"] == "sums_missing_no_key"]
    out["headline_extended_incl_unkeyed_sums404"] = rate(
        ext, lambda r: r["leaf"] in BROKEN or r["leaf"] == "sums_missing_no_key",
        lambda r: True)
    # Mirror dedup: every hashicorp/<name> also exists as opentofu/<name>
    # (rebuilt/re-signed); drop the hashicorp copy, keep opentofu.
    ot_names = {r["name"] for r in rows if r["namespace"] == "opentofu"}
    dedup = [r for r in rows if not (r["namespace"] == "hashicorp" and r["name"] in ot_names)]
    out["mirror_dedup"] = {"dropped": len(rows) - len(dedup), **rate(dedup)}
    out["mirror_dedup_keyed_conditional"] = rate(
        [r for r in dedup if r["has_key"]],
        lambda r: r["leaf"] in ("hard_init_break", "verified_expired_or_revoked_key"))
    out["loo_hashicorp_opentofu"] = rate(
        [r for r in rows if r["namespace"] not in ("hashicorp", "opentofu")])
    # Manski bounds over genuinely unknown outcomes only (fetch_error).
    # sums_missing_no_key are known no-key: they could never pass strict
    # verification, so R1's bound over them was logically wrong.
    unk = sum(r["leaf"] == "fetch_error" for r in rows)
    k, n = out["headline"]["k"], out["headline"]["n"]
    out["manski_fetch"] = {"unknown": unk, "low": k / (n + unk), "high": (k + unk) / (n + unk)}
    out["unknown_sig_year_breakdown"] = dict(Counter(
        r.get("subcause") for r in rows if r["leaf"] in ELIGIBLE and sig_year(r) == "unknown"))
    out["namespaces"] = len({r["namespace"] for r in rows})
    out["eligible_namespaces"] = len({r["namespace"] for r in elig})
    pilot_s = json.load(open(ROOT / "results/pilot_summary.json"))
    out["pilot"] = pilot_s
    json.dump(out, open(ROOT / "results/summary.json", "w"), indent=1)
    json.dump(out, open(ROOT / "summary.json", "w"), indent=1)
    print(json.dumps({k: out[k] for k in ("leaf", "headline", "track_a", "track_b",
          "track_c", "keyed_conditional_bc", "cluster_bootstrap",
          "loo_largest_namespace", "by_sig_year", "manski_fetch")}, indent=1))
    return out

if __name__ == "__main__":
    pilot() if sys.argv[1] == "pilot" else main_stats()
```

## scripts/reclassify.py
```python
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
```

## scripts/dual_check.py
```python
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
```

## scripts/verify_all.py
```python
"""Verify summary.json against results/main.json and text artefacts."""
import json, re, sys
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from tofu_sig_audit.core import ELIGIBLE, BROKEN
rows = json.load(open(ROOT / "results/main.json"))
s = json.load(open(ROOT / "results/summary.json"))
fails = []
def chk(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)
chk("frame closed", sum(s["leaf"].values()) == len(rows) == s["frame"])
chk("leaf recount", dict(Counter(r["leaf"] for r in rows)) == s["leaf"])
elig = [r for r in rows if r["leaf"] in ELIGIBLE]
k = sum(r["leaf"] in BROKEN for r in elig)
chk("headline k/n", (k, len(elig)) == (s["headline"]["k"], s["headline"]["n"]))
chk("headline rate", abs(k / len(elig) - s["headline"]["rate"]) < 1e-12)
for t, leaf in (("track_a", "silent_skip_no_namespace_key"), ("track_b", "hard_init_break"),
                ("track_c", "verified_expired_or_revoked_key"), ("valid", "verified_valid_key")):
    chk(t, s[t]["k"] == sum(r["leaf"] == leaf for r in rows))
chk("tracks sum to headline", s["track_a"]["k"] + s["track_b"]["k"] + s["track_c"]["k"] == k)
audit = json.load(open(ROOT / "results/manual_audit.json"))
chk("audit 80", len(audit["cases"]) == 80)
chk("audit notes unique", len({c["note"] for c in audit["cases"]}) == 80)
dual = json.load(open(ROOT / "results/dual_check.json"))
chk("dual 20/20", dual["agree"] == dual["n"] == 20)
tc = json.load(open(ROOT / "results/track_c_audit.json"))
chk("track C audit all", tc["n"] == s["track_c"]["k"] and tc["agree"] == tc["n"])
chk("manski fetch-only", s["manski_fetch"]["unknown"] == s["leaf"].get("fetch_error", 0))
chk("checksum404 symmetric", s["checksum_asset_404"]["total"] ==
    s["checksum_asset_404"]["keyed"] + s["checksum_asset_404"]["unkeyed"])
chk("unknown year breakdown", sum(s["unknown_sig_year_breakdown"].values()) ==
    s["by_sig_year"]["unknown"]["n"])
for fn in ("README.md", "RESULTS_SUMMARY.md", "paper/paper.tex"):
    text = (ROOT / fn).read_text()
    chk(fn + " no R1 headline", "76.17" not in text and "3496/4590" not in text)
for fn in ("README.md", "RESULTS_SUMMARY.md", "paper/paper.tex"):
    text = (ROOT / fn).read_text()
    chk(fn + " headline pct", f"{100*s['headline']['rate']:.2f}" in text or
        f"{100*s['headline']['rate']:.1f}" in text)
    chk(fn + " no stale pilot headline as main", all("design-weighted" in l for l in text.splitlines() if "77.02" in l))
tex = (ROOT / "paper/paper.tex").read_text()
cites = set(re.findall(r"\\cite\{([^}]+)\}", tex))
bibs = set(re.findall(r"\\bibitem\{([^}]+)\}", tex))
chk("cites closed", cites <= bibs and bibs <= cites)
print("ALL PASS" if not fails else f"{len(fails)} FAILURES")
sys.exit(1 if fails else 0)
```
