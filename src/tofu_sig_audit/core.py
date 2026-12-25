"""Core classification for OpenTofu Registry provider GPG trust-chain audit.

Single implementation shared by collect/analyze/CLI/tests. Signature math is
delegated to GnuPG (subprocess); packet metadata is parsed from
``gpg --list-packets`` output. No provider code is ever executed.
"""
import calendar, os, re, subprocess, tempfile

# Census snapshot date. Generated, never hand-computed (R1 shipped the
# 2025-12-25 epoch by mistake; caught in Gemini R1 review).
AS_OF_EPOCH = calendar.timegm((2026, 12, 25, 0, 0, 0))  # 2026-12-25T00:00:00Z

_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")

def parse_semver(s):
    """Return (core_tuple, prerelease_tuple_or_None) or None if unparseable."""
    m = _SEMVER.match((s or "").strip())
    if not m:
        return None
    core = tuple(int(x) if x is not None else 0 for x in m.groups()[:3])
    pre = m.group(4)
    if pre is None:
        return core, None
    parts = []
    for p in pre.split("."):
        parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return core, tuple(parts)

def semver_key(s):
    p = parse_semver(s)
    if p is None:
        return None
    core, pre = p
    # release > any prerelease of same core; prerelease compare per SemVer 2.0.0
    return (core, (1,) if pre is None else (0, pre))

def is_stable(s):
    p = parse_semver(s)
    return p is not None and p[1] is None

def latest_stable(versions, blacklist=frozenset()):
    """versions: iterable of dicts with 'version'. blacklist: set of version strings."""
    best = None
    for v in versions:
        s = v.get("version", "")
        if s in blacklist or not is_stable(s):
            continue
        k = semver_key(s)
        if best is None or k > best[0]:
            best = (k, v)
    return best[1] if best else None

def parse_list_packets(text):
    """Extract signature creation time / issuer from gpg --list-packets output."""
    out = {"sig_created": None, "issuer_keyid": None, "issuer_fpr": None}
    for line in text.splitlines():
        line = line.strip()
        m = re.search(r"created (\d+)", line)
        if m and out["sig_created"] is None and ("signature packet" in line or "version" in line):
            out["sig_created"] = int(m.group(1))
        m = re.search(r"issuer key ID ([0-9A-Fa-f]+)", line)
        if m:
            out["issuer_keyid"] = m.group(1).upper()
        m = re.search(r"issuer fpr v\d+ ([0-9A-Fa-f]+)", line)
        if m:
            out["issuer_fpr"] = m.group(1).upper()
        m = re.search(r"hashed subpkt 2 len 4 \(sig created (\d{4}-\d{2}-\d{2})\)", line)
        if m and out["sig_created"] is None:
            import calendar, time
            out["sig_created"] = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%d"))
    return out

def _gpg(home, args, timeout=60):
    env = dict(os.environ, GNUPGHOME=home)
    return subprocess.run(["gpg", "--batch", "--no-tty", "--quiet"] + args,
                          capture_output=True, text=True, errors="replace",
                          timeout=timeout, env=env)

def _key_info(home):
    """Map fingerprint -> {created, expires, revoked, is_sub} from --with-colons."""
    r = _gpg(home, ["--with-colons", "--with-fingerprint", "--list-keys"])
    info, pending = {}, None
    for line in r.stdout.splitlines():
        f = line.split(":")
        if f[0] in ("pub", "sub"):
            pending = {"validity": f[1], "created": int(f[5]) if f[5] else None,
                       "expires": int(f[6]) if f[6] else None,
                       "revoked": f[1] == "r", "expired_flag": f[1] == "e",
                       "is_sub": f[0] == "sub", "keyid": f[4]}
        elif f[0] == "fpr" and pending is not None:
            info[f[9]] = pending
            pending = None
    return info

def verify_detached(sums, sig, key_blobs):
    """Verify sig over sums against key_blobs (list of bytes).

    Returns dict: status in {valid, expired_or_revoked, unknown_issuer,
    bad_signature, error}, signing_fpr, primary_fpr, sig_created,
    issuer_keyid, key_expires, key_revoked, gpg_status lines.
    """
    with tempfile.TemporaryDirectory(prefix="tofu-sig-") as td:
        home = os.path.join(td, "gnupg"); os.mkdir(home, 0o700)
        sums_p, sig_p = os.path.join(td, "SHA256SUMS"), os.path.join(td, "SHA256SUMS.sig")
        open(sums_p, "wb").write(sums); open(sig_p, "wb").write(sig)
        pkt = _gpg(home, ["--list-packets", sig_p])
        meta = parse_list_packets(pkt.stdout + pkt.stderr)
        for i, blob in enumerate(key_blobs):
            kp = os.path.join(td, f"key{i}.asc"); open(kp, "wb").write(blob)
            _gpg(home, ["--import", kp])
        info = _key_info(home)
        r = _gpg(home, ["--status-fd=1", "--verify", sig_p, sums_p])
        status_lines = [ln[9:] for ln in r.stdout.splitlines() if ln.startswith("[GNUPG:] ")]
        res = dict(meta, status="error", signing_fpr=None, primary_fpr=None,
                   key_expires=None, key_revoked=False, sig_expired=False,
                   gpg_status=status_lines, keys_imported=len(info))
        res.update(parse_status_lines(status_lines))
        if res["sig_created"] is None:
            res["sig_created"] = meta["sig_created"]
        # Effective expiry/revocation: earliest expiry among signing (sub)key
        # AND its primary; a subkey with no expiry inherits an expired or
        # revoked primary.
        expiries = []
        for fpr in (res["signing_fpr"], res["primary_fpr"]):
            if fpr and fpr in info:
                if info[fpr]["expires"] is not None:
                    expiries.append(info[fpr]["expires"])
                if info[fpr]["revoked"]:
                    res["key_revoked"] = True
        if expiries:
            res["key_expires"] = min(expiries)
        return res

def parse_status_lines(status_lines):
    """Parse GnuPG --status-fd lines (doc/DETAILS field order).

    Flags are accumulated, never overwritten: GnuPG emits EXPKEYSIG (or
    REVKEYSIG / EXPSIG) *before* VALIDSIG for a mathematically valid
    signature under an expired/revoked key or an expired signature, so a
    last-tag-wins parse silently reclassifies Track C as valid (R1 bug).
    VALIDSIG fields: [1] signing fpr, [2] date, [3] sig timestamp,
    [10] primary-key fpr.
    """
    out = {"status": "error", "signing_fpr": None, "primary_fpr": None,
           "sig_created": None, "key_expires": None, "key_revoked": False,
           "sig_expired": False}
    saw = set()
    for ln in status_lines:
        parts = ln.split()
        tag = parts[0] if parts else ""
        saw.add(tag)
        if tag in ("VALIDSIG", "EXPKEYSIG", "REVKEYSIG") and len(parts) >= 2:
            out["signing_fpr"] = parts[1]
            if len(parts) >= 4 and parts[3].isdigit():
                out["sig_created"] = int(parts[3])
            if len(parts) >= 11 and len(parts[10]) >= 40:
                out["primary_fpr"] = parts[10]
        elif tag == "KEYEXPIRED" and len(parts) > 1 and parts[1].isdigit():
            out["key_expires"] = int(parts[1])
        elif tag == "KEYREVOKED":
            out["key_revoked"] = True
    if "REVKEYSIG" in saw:
        out["key_revoked"] = True
    if "EXPSIG" in saw:
        out["sig_expired"] = True
    if "BADSIG" in saw:
        out["status"] = "bad_signature"
    elif saw & {"EXPKEYSIG", "REVKEYSIG", "EXPSIG"}:
        out["status"] = "expired_or_revoked"
    elif "VALIDSIG" in saw:
        out["status"] = "valid"
    elif saw & {"ERRSIG", "NO_PUBKEY"}:
        out["status"] = "unknown_issuer"
    return out

def classify(has_keys, sums_status, sig_status, verify=None, as_of=AS_OF_EPOCH):
    """Map fetch statuses + verify result to frozen leaf class.

    sums_status/sig_status: HTTP status int, or 'error' for network failure.
    Returns (leaf_class, subcause). Any status other than 200/404 (5xx, 403,
    410, 451, ...) is a fetch_error, never silently folded into Track A."""
    if sums_status not in (200, 404) or sig_status not in (200, 404):
        return "fetch_error", f"http_{sums_status}_{sig_status}"
    if sums_status == 404:
        return ("hard_init_break", "sums_missing") if has_keys else ("sums_missing_no_key", "sums_404")
    if sig_status == 404:
        return ("hard_init_break", "missing_sig_asset_with_key") if has_keys else \
               ("silent_skip_no_namespace_key", "sig_asset_missing_no_key")
    if not has_keys:
        return "silent_skip_no_namespace_key", "no_registry_key"
    st = (verify or {}).get("status", "error")
    if st == "unknown_issuer":
        return "hard_init_break", "unknown_issuer_key"
    if st == "bad_signature":
        return "hard_init_break", "bad_signature"
    if st == "error":
        return "fetch_error", "gpg_error"
    # valid or expired_or_revoked mathematically
    expires, revoked = verify.get("key_expires"), verify.get("key_revoked")
    sig_created = verify.get("sig_created")
    if revoked:
        return "verified_expired_or_revoked_key", "revoked_key"
    if verify.get("sig_expired"):
        return "verified_expired_or_revoked_key", "signature_expired"
    if expires is not None and expires <= as_of:
        if sig_created is not None and sig_created > expires:
            return "verified_expired_or_revoked_key", "signed_after_key_expiry"
        return "verified_expired_or_revoked_key", "expired_since_signing"
    if st == "expired_or_revoked":
        # GnuPG flagged expiry/revocation but colon expiry not <= as_of
        # (e.g. subkey expiry); treat as expired_since_signing unless proven after.
        if sig_created is not None and expires is not None and sig_created > expires:
            return "verified_expired_or_revoked_key", "signed_after_key_expiry"
        return "verified_expired_or_revoked_key", "expired_since_signing"
    return "verified_valid_key", "valid"

ELIGIBLE = {"verified_valid_key", "silent_skip_no_namespace_key",
            "hard_init_break", "verified_expired_or_revoked_key"}
BROKEN = {"silent_skip_no_namespace_key", "hard_init_break",
          "verified_expired_or_revoked_key"}
