import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
s = json.load(open("results/summary.json"))
labels = ["Valid\nkey", "Track A\nsilent skip\n(no key)", "Track B\nhard init\nbreak", "Track C\nexpired/\nrevoked key"]
vals = [100 * s[k]["rate"] for k in ("valid", "track_a", "track_b", "track_c")]
ks = [s[k]["k"] for k in ("valid", "track_a", "track_b", "track_c")]
n = s["headline"]["n"]
fig, ax = plt.subplots(figsize=(7, 3.6))
bars = ax.bar(labels, vals, color=["#2e7d32", "#c62828", "#6a1b9a", "#ef6c00"])
for b, v, k in zip(bars, vals, ks):
    ax.text(b.get_x() + b.get_width() / 2, v + 1, f"{v:.2f}%\n{k}/{n}",
            ha="center", fontsize=9)
ax.set_ylabel("% of eligible providers (latest stable)")
ax.set_ylim(0, max(vals) * 1.22)
ax.set_title("OpenTofu Registry provider GPG trust chain, census 2026-12-25")
fig.tight_layout()
fig.savefig("figures/fig1_tracks.pdf", bbox_inches="tight", pad_inches=0.15)
fig.savefig("figures/fig1_tracks.png", dpi=200, bbox_inches="tight", pad_inches=0.15)
print(vals)
