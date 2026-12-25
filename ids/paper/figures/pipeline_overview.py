"""Full-pipeline overview figure for Paper 2 (figure*, full text width).

From a vehicle entering the RSU's range to the revocation of its certificate,
plus the offline training that produces the deployed model.

    .\\myenv\\Scripts\\python.exe ids\\paper\\figures\\pipeline_overview.py

writes pipeline_overview.pdf (vector, for the paper) and pipeline_overview.png
(preview) next to this script.
"""

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyBboxPatch

OUT = Path(__file__).resolve().parent / "pipeline_overview"

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 5.6,
})

C_SCMS, C_EDGE_SCMS = "#e8f4ea", "#3c8a4e"
C_IDS, C_EDGE_IDS = "#e6eefa", "#2f5d9e"
C_MA, C_EDGE_MA = "#fdebd3", "#b4661a"
C_ADAPT, C_EDGE_ADAPT = "#fff4cc", "#b08900"
C_OFF, C_EDGE_OFF = "#f1f1f1", "#6b6b6b"
ARROW = "#333333"

X0, X1, Y0, Y1 = -0.45, 23.3, -5.75, 4.25
W_IN = 7.16                                    # IEEE two-column text width
fig = plt.figure(figsize=(W_IN, W_IN * (Y1 - Y0) / (X1 - X0)))
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(X0, X1)
ax.set_ylim(Y0, Y1)
ax.set_aspect("equal")
ax.axis("off")

boxes = {}


def box(name, cx, cy, w, h, text, face, edge, bold_first=True, size=None, lw=0.8):
    ax.add_patch(FancyBboxPatch((cx - w / 2, cy - h / 2), w, h,
                                boxstyle="round,pad=0,rounding_size=0.18",
                                fc=face, ec=edge, lw=lw, zorder=2))
    lines = text.split("\n")
    size = size or plt.rcParams["font.size"]
    line_h = size * 1.28 / 72 * (X1 - X0) / W_IN          # points -> data units
    top = cy + (len(lines) - 1) / 2 * line_h
    for i, line in enumerate(lines):
        ax.text(cx, top - i * line_h, line, ha="center", va="center", zorder=3, fontsize=size,
                weight="bold" if (bold_first and i == 0) else "normal")
    boxes[name] = (cx, cy, w, h)


def frame(x0, y0, x1, y1, title, edge, title_xy, ha="left"):
    ax.add_patch(FancyBboxPatch((x0, y0), x1 - x0, y1 - y0,
                                boxstyle="round,pad=0,rounding_size=0.3",
                                fc="none", ec=edge, lw=0.8, ls=(0, (4, 2)), zorder=1))
    ax.text(*title_xy, title, ha=ha, va="center", fontsize=6.8, style="italic",
            color=edge, zorder=3)


def side(name, where, offset=0.0):
    cx, cy, w, h = boxes[name]
    return {"e": (cx + w / 2, cy + offset), "w": (cx - w / 2, cy + offset),
            "n": (cx + offset, cy + h / 2), "s": (cx + offset, cy - h / 2)}[where]


def arrow(points, dashed=False, color=ARROW, lw=0.8):
    ls = (0, (3, 2)) if dashed else "-"
    xs, ys = zip(*points)
    if len(points) > 2:
        ax.plot(xs[:-1], ys[:-1], color=color, lw=lw, ls=ls, zorder=1.5,
                solid_capstyle="butt")
    ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1.6,
                arrowprops=dict(arrowstyle="-|>,head_length=0.35,head_width=0.18",
                                color=color, lw=lw, ls=ls, shrinkA=0, shrinkB=0))


def label(x, y, text, ha="center", va="center", size=5.0, color="#222222", **kw):
    ax.text(x, y, text, ha=ha, va=va, fontsize=size, color=color, zorder=3,
            linespacing=1.15, **kw)


def badge(name, n, corner="nw"):
    cx, cy, w, h = boxes[name]
    x = cx - w / 2 if "w" in corner else cx + w / 2
    y = cy + h / 2 if "n" in corner else cy - h / 2
    x += -0.12 if "w" in corner else 0.12
    y += 0.12 if "n" in corner else -0.12
    ax.add_patch(Circle((x, y), 0.25, fc="#222222", ec="white", lw=0.6, zorder=4))
    ax.text(x, y, str(n), ha="center", va="center", fontsize=5.0, color="white",
            weight="bold", zorder=5)


# ---------------------------------------------------------------- SCMS (Paper 1)
frame(-0.05, 1.3, 2.45, 4.15, "SCMS (Paper 1)", C_EDGE_SCMS, (0.1, 3.92))
box("root", 1.2, 3.05, 2.2, 0.8, "Root/Int. CA\nRA, linkage auth.", C_SCMS, C_EDGE_SCMS, size=4.9)
box("pca", 1.2, 1.95, 2.2, 0.75, "PCA\npseudonym certs", C_SCMS, C_EDGE_SCMS, size=4.9)
arrow([side("root", "s"), side("pca", "n")])

box("veh", 1.2, 0.0, 2.2, 1.3, "Vehicle (OBU)\nenters the\nRSU's range", C_SCMS, C_EDGE_SCMS)
arrow([side("pca", "s"), side("veh", "n")])
label(1.35, 1.0, "cert. + key", ha="left", size=5.0)
badge("veh", 1)

# ------------------------------------------------------------- IDS at the RSU
frame(3.3, -3.0, 19.2, 2.35, "IDS at the road-side unit (Paper 2)", C_EDGE_IDS,
      (19.0, 2.1), ha="right")

box("rx", 4.7, 0.0, 2.2, 1.3, "Receive\ntimestamp, queue,\nparse & units", C_IDS, C_EDGE_IDS)
box("l0", 7.5, 0.0, 2.4, 1.3, "L0: crypto\nPCA cert., signature,\nCRL, Dilithium2", C_IDS, C_EDGE_IDS)
box("feat", 10.4, 0.0, 2.4, 1.45, "Features\n21 / message\n85 / window\n+ road-map prior", C_IDS, C_EDGE_IDS)
box("l1", 13.2, 0.8, 2.2, 0.9, "L1: physics\nplausibility checks", C_IDS, C_EDGE_IDS)
box("l2", 13.2, -0.8, 2.2, 0.9, r"L2: XGBoost" + "\n" + r"score $s \geq \tau$", C_IDS, C_EDGE_IDS)
box("l3", 15.9, 0.0, 2.2, 1.3, "L3: fusion\n10 s per vehicle\n" + r"$S \geq 1$: one alert", C_IDS, C_EDGE_IDS)
box("l4", 18.2, 0.0, 1.4, 1.3, "L4\nreport", C_IDS, C_EDGE_IDS)
box("adapt", 15.9, -2.2, 2.3, 1.0, "Safe adaptation\ndrift, bounded " + r"$\tau$," + "\nfallback, shadow",
    C_ADAPT, C_EDGE_ADAPT, size=4.9)

# broadcast: vehicle -> IDS
arrow([side("veh", "e"), side("rx", "w")])
label(2.95, 0.32, "CAM\n1 Hz", size=4.9)
label(2.95, -0.36, "DENM\n10 s", size=4.9)
badge("rx", 2)

arrow([side("rx", "e"), side("l0", "w")])
arrow([side("l0", "e"), side("feat", "w")])
badge("l0", 3)
badge("feat", 4)
arrow([side("feat", "e", 0.3), (11.85, 0.3), (11.85, 0.8), side("l1", "w")])
arrow([side("feat", "e", -0.3), (11.85, -0.3), (11.85, -0.8), side("l2", "w")])
badge("l1", 5)
arrow([side("l1", "e"), (14.55, 0.8), (14.55, 0.25), (14.8, 0.25)])
arrow([side("l2", "e"), (14.55, -0.8), (14.55, -0.25), (14.8, -0.25)])
label(14.62, 1.05, "evidence", ha="left", size=4.9, style="italic")
arrow([side("l3", "e"), side("l4", "w")])
badge("l3", 6, corner="ne")

# forged messages
arrow([side("l0", "s"), (7.5, -1.45)], dashed=True)
label(7.5, -1.85, "forged: alerted,\nnever revoked", size=4.9, style="italic")

# adaptation
arrow([side("l3", "s"), side("adapt", "n")], dashed=True)
label(16.05, -1.05, "corroborated\nalerts", ha="left", size=4.8, style="italic")
arrow([side("adapt", "w"), (13.95, -2.2), (13.95, -1.25)])
label(13.88, -1.75, r"$\tau$, weight", ha="right", size=4.8, style="italic")

# ------------------------------------------------------- Misbehavior Authority
box("ma", 21.5, 0.0, 3.2, 2.0,
    "Misbehavior Authority\nrevokes only on independent\nevidence within 120 s:\n2 layers, 2 reporters,\n"
    "3 reports, or revoked\ncertificate still in use", C_MA, C_EDGE_MA, size=4.8)
arrow([side("l4", "e"), side("ma", "w")])
label(19.55, 0.25, "alert", size=4.9, style="italic")
badge("ma", 7)

box("crl", 21.5, 2.0, 1.6, 0.65, "CRL", C_MA, C_EDGE_MA)
arrow([side("ma", "n"), side("crl", "s")])
badge("crl", 8, corner="ne")
arrow([side("crl", "n"), (21.5, 2.95), (7.5, 2.95), side("l0", "n")], dashed=True)
label(14.3, 3.2, "CRL pulled every 10 s: later messages of a revoked certificate are flagged",
      size=5.0, style="italic")

# ------------------------------------------------------------ offline training
frame(3.3, -5.65, 13.95, -3.45, "Offline (Sec. VI)", C_EDGE_OFF, (3.45, -3.7))
box("data", 4.65, -4.7, 2.2, 1.2, "Data\nVeReMi NextGen,\nsimulator traffic", C_OFF, C_EDGE_OFF, size=4.9)
box("proto", 7.4, -4.7, 2.6, 1.2, "Leakage-free protocol\ndedupe, per-message\nlabels, vehicle split",
    C_OFF, C_EDGE_OFF, size=4.9)
box("train", 9.65, -4.7, 1.3, 1.2, "Train\nXGBoost", C_OFF, C_EDGE_OFF, size=4.9)
box("art", 12.1, -4.7, 3.0, 1.2, "Deployed artefact\nmodel, " + r"$\tau$" + " at 1 % vehicle\nFAR, road map, manifest",
    C_OFF, C_EDGE_OFF, size=4.9)
arrow([side("data", "e"), side("proto", "w")])
arrow([side("proto", "e"), side("train", "w")])
arrow([side("train", "e"), side("art", "w")])
arrow([(11.0, -4.1), (11.0, -0.725)])
arrow([(12.9, -4.1), (12.9, -1.25)])
label(11.08, -3.25, "road map", ha="left", size=4.8, style="italic")
label(12.98, -3.25, "model", ha="left", size=4.8, style="italic")

fig.savefig(OUT.with_suffix(".pdf"))
fig.savefig(OUT.with_suffix(".png"), dpi=300)
print("wrote", OUT.with_suffix(".pdf"), "and .png")
