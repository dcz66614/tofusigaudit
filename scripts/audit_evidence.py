"""Select 80 audit cases across leaf classes; dump full evidence for manual read."""
import json, random, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
rows = json.load(open(ROOT / "results/main.json"))
rng = random.Random(10254)
picked = []
for leaf in ("verified_valid_key", "silent_skip_no_namespace_key",
             "hard_init_break", "verified_expired_or_revoked_key"):
    pool = sorted([r for r in rows if r["leaf"] == leaf],
                  key=lambda r: (r["namespace"], r["name"]))
    picked += rng.sample(pool, min(20, len(pool)))
# top up from largest class if a class is short
if len(picked) < 80:
    pool = [r for r in rows if r["leaf"] == "silent_skip_no_namespace_key" and r not in picked]
    picked += rng.sample(pool, 80 - len(picked))
json.dump([f"{r['namespace']}/{r['name']}" for r in picked],
          open(ROOT / "data/audit_sample.json", "w"), indent=1)
lines = []
for i, r in enumerate(picked):
    cache = ROOT / "data/cache"
    sums = cache / f"{r['namespace']}__{r['name']}__{r['version']}.sums"
    lines.append(f"=== {i} {r['namespace']}/{r['name']} v{r['version']} leaf={r['leaf']} "
                 f"sub={r.get('subcause')} has_key={r['has_key']} keys={r['key_files']}")
    lines.append(f"verify={json.dumps(r.get('verify'))}")
    lines.append(f"sums_status={r.get('sums_status')} sig_status={r.get('sig_status')}")
    if sums.exists():
        lines.append("SHA256SUMS full:\n" + sums.read_text(errors="replace"))
    else:
        lines.append("SHA256SUMS: not fetched/404")
open(ROOT / "results/audit_evidence.txt", "w").write("\n".join(lines))
print(len(picked), "cases; evidence bytes", sum(len(x) for x in lines))
from collections import Counter
print(Counter(r["leaf"] for r in picked))
