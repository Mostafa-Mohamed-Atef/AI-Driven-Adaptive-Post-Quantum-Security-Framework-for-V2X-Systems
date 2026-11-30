#!/usr/bin/env python3
"""
Figures for Paper 2 / progress reports, drawn only from results JSON files.

    python -m ids.experiments.figures
"""

from __future__ import annotations

import json
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = os.path.join(os.path.dirname(__file__), "results")
FIGURES = os.path.join(RESULTS, "figures")

# Validated categorical slots 1-2 (dataviz reference palette, light surface)
SURFACE, INK, INK_2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
RULES, RULES_ML = "#2a78d6", "#eb6834"

# pipeline replay on held-out VeReMi vehicles (evaluate.py; current fusion rules)
RULES_FILE = os.path.join("sustained_fix", "rules_on.json")
ML_FILE = os.path.join("sustained_fix", "xgb_on.json")


def load(name):
    with open(os.path.join(RESULTS, name), encoding="utf-8") as fh:
        return json.load(fh)


def detection_per_attack():
    rules = load(RULES_FILE)["per_scenario"]
    ml = load(ML_FILE)["per_scenario"]
    rows = [(sc, rules[sc]["detection_rate"], ml[sc]["detection_rate"], ml[sc]["attacker_vehicles"])
            for sc in ml if ml[sc]["detection_rate"] is not None]
    rows.sort(key=lambda r: (r[2], r[1]))

    fig, ax = plt.subplots(figsize=(8.5, 6.2), dpi=200)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)
    h = 0.36
    for i, (sc, r, m, n) in enumerate(rows):
        ax.barh(i + h / 2 + 0.02, r * 100, height=h, color=RULES, edgecolor=SURFACE, linewidth=1)
        ax.barh(i - h / 2 - 0.02, m * 100, height=h, color=RULES_ML, edgecolor=SURFACE, linewidth=1)
        if m - r >= 0.05:  # label only where the ML layer changes the outcome
            ax.text(m * 100 + 1.2, i - h / 2 - 0.02, f"+{(m - r) * 100:.0f} pts", va="center",
                    fontsize=8, color=INK_2)
        elif m == 0 and r == 0:
            ax.text(1.0, i, "0% with both — the lie is self-consistent", va="center",
                    fontsize=8, color=INK_2)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([f"{sc} (n={n})" for sc, _, _, n in rows], fontsize=8.5, color=INK)
    ax.set_xlim(0, 112)
    ax.set_xticks(range(0, 101, 20))
    ax.set_xticklabels([f"{x}%" for x in range(0, 101, 20)], fontsize=8.5, color=INK_2)
    ax.set_xlabel("Attacker vehicles detected (held-out test vehicles)", fontsize=9, color=INK_2)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(length=0)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=RULES, label="Rules only (L0+L1)"),
                       Patch(color=RULES_ML, label="Rules + XGBoost (L0+L1+L2)")],
              loc="lower right", frameon=False, fontsize=8.5, labelcolor=INK)
    o_r = load(RULES_FILE)["overall"]
    o_m = load(ML_FILE)["overall"]

    def non_sybil(per):
        a = sum(v["attacker_vehicles"] for k, v in per.items() if k != "trafficCongestionSybil")
        return sum(v["attackers_detected"] for k, v in per.items() if k != "trafficCongestionSybil") / a

    ax.set_title("Detection per attack type — VeReMi NextGen, vehicle-level", fontsize=11,
                 color=INK, loc="left", pad=22)
    ax.text(0, 1.012, f"Attackers detected (excl. Sybil ghosts): {non_sybil(rules):.1%} → {non_sybil(ml):.1%};  "
                      f"benign vehicles falsely alerted: {o_r['false_alarm_rate']:.1%} → {o_m['false_alarm_rate']:.1%}",
            transform=ax.transAxes, fontsize=8.5, color=INK_2)
    fig.tight_layout()
    path = os.path.join(FIGURES, "detection_per_attack.png")
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
    return path


def main():
    os.makedirs(FIGURES, exist_ok=True)
    print("wrote", detection_per_attack())


if __name__ == "__main__":
    main()
