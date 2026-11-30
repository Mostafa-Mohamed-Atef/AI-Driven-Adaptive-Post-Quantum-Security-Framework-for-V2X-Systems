"""
Figure for the safe-adaptation experiment: the ML threshold, the drift status
and the ML mode over time, for the drift scenarios (results/adaptation/*.json).

    python -m ids.experiments.adaptation_figures
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = Path(__file__).resolve().parent / "results" / "adaptation"
RUNS = [("adaptation_eval_xgb_sim.json", "Clean-sensor model, moderate drift"),
        ("adaptation_eval_robust_severe.json", "Robust model, severe drift")]


def main() -> None:
    fig, axes = plt.subplots(len(RUNS), 1, figsize=(8, 3.2 * len(RUNS)), sharex=True)
    for ax, (name, title) in zip(axes, RUNS):
        r = json.loads((RESULTS / name).read_text(encoding="utf-8"))
        run = r["scenarios"]["drift/adaptive"]
        degrade = r["duration_s"] / 3
        t = [p[0] / 60 for p in run["threshold_trace"]]
        ax.plot(t, [p[1] for p in run["threshold_trace"]], color="#2a6fdb", label="ML threshold")
        drift = [(p[0] / 60, p[1]) for p in run["drift_trace"]]
        for (t0, d), (t1, _) in zip(drift, drift[1:]):
            if d == "drift":
                ax.axvspan(t0, t1, color="#f2b134", alpha=0.25, lw=0)
        fallback = [p[0] / 60 for p in run["drift_trace"] if p[3] is not None and p[3] < 1.0]
        if fallback:
            ax.axvspan(min(fallback), max(fallback) + 0.5, ymin=0, ymax=0.08, color="#c0392b", alpha=0.8, lw=0)
        ax.axvline(degrade / 60, color="k", ls="--", lw=1)
        p2s, p2a = r["scenarios"]["drift/static"]["phase_2"], run["phase_2"]
        ax.set_title(f"{title}: honest vehicles revoked after the change "
                     f"{p2s['benign_revoked']} (static) vs {p2a['benign_revoked']} (adaptive)", fontsize=9)
        ax.set_ylabel("threshold")
        ax.set_ylim(0.5, 1.0)
    axes[-1].set_xlabel("minutes (dashed: sensors degrade; amber: drift detected; red bar: ML fallback)")
    axes[0].legend(loc="lower right", fontsize=8)
    fig.tight_layout()
    out = RESULTS / "adaptation_timeline.png"
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
