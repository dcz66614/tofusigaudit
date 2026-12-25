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
