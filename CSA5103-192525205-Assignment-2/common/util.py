import os, sys, csv, time, math, random
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

def outdir(t):
    d = os.path.join(ROOT, t, "outputs"); os.makedirs(d, exist_ok=True); return d
class Log:
    def __init__(self, t):
        self.t = t; self.f = open(os.path.join(outdir(t), "output.txt"), "w")
    def __call__(self, *a):
        s = " ".join(map(str, a)); print(s); self.f.write(s + "\n"); self.f.flush()
def save(fig, t, name):
    fig.savefig(os.path.join(outdir(t), name), dpi=140, bbox_inches="tight"); plt.close(fig)
def table(t, name, title, header, rows, widths=None):
    """Save a table as both a PNG figure and raw CSV."""
    with open(os.path.join(outdir(t), name + ".csv"), "w", newline="") as f:
        csv.writer(f).writerows([header] + rows)
    fig, ax = plt.subplots(figsize=(10, 0.34*len(rows)+1)); ax.axis("off"); ax.set_title(title, fontweight="bold")
    tb = ax.table(cellText=[[str(c) for c in r] for r in rows], colLabels=header, loc="center", cellLoc="center", colWidths=widths)
    tb.auto_set_font_size(False); tb.set_fontsize(8); tb.scale(1, 1.35)
    for j in range(len(header)): tb[0, j].set_facecolor("#cfe0f5")
    save(fig, t, name + ".png")
def sequence(t, name, title, actors, msgs):
    """Message-sequence diagram. msgs: (from_index, to_index, label)."""
    n = len(msgs); fig, ax = plt.subplots(figsize=(10, 0.6*n+1.4)); ax.axis("off"); ax.set_title(title, fontweight="bold")
    X = [i/(len(actors)-1) for i in range(len(actors))]
    for x, a in zip(X, actors):
        ax.plot([x, x], [-0.3, n], color="#999", ls="--", lw=1)
        ax.text(x, n+0.2, a, ha="center", bbox=dict(boxstyle="round", fc="#cfe0f5"))
    for k, (a, b, lab) in enumerate(msgs):
        y = n-1-k+0.2
        if a == b: ax.text(X[a], y, lab, ha="center", fontsize=8.5, bbox=dict(boxstyle="round", fc="#fde7a9"))
        else:
            ax.annotate("", (X[b], y), (X[a], y), arrowprops=dict(arrowstyle="->"))
            ax.text((X[a]+X[b])/2, y+0.12, lab, ha="center", fontsize=8.5)
    ax.set_xlim(-0.15, 1.15); ax.set_ylim(-0.4, n+0.6); save(fig, t, name)
def flow(t, name, title, steps, cols=4):
    rows = math.ceil(len(steps)/cols); fig, ax = plt.subplots(figsize=(10, 1.5*rows+0.5)); ax.axis("off"); ax.set_title(title, fontweight="bold")
    pos = []
    for i, s in enumerate(steps):
        r, c = divmod(i, cols); c = c if r % 2 == 0 else cols-1-c
        pos.append((c, -r)); ax.text(c, -r, s, ha="center", va="center", fontsize=8.5, bbox=dict(boxstyle="round,pad=0.7", fc=["#d8efd3","#cfe0f5","#fde7a9"][i % 3]))
    for (x1, y1), (x2, y2) in zip(pos, pos[1:]):
        dx = 0.36 if x2 > x1 else -0.36 if x2 < x1 else 0; dy = -0.3 if y2 < y1 else 0
        ax.annotate("", (x2-dx, y2-dy), (x1+dx, y1+dy), arrowprops=dict(arrowstyle="->"))
    ax.set_xlim(-0.6, cols-0.4); ax.set_ylim(-rows+0.5, 0.5); save(fig, t, name)
