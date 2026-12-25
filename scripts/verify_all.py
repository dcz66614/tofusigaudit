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
