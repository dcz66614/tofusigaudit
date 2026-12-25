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
