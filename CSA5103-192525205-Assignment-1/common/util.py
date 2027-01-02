import os, sys, random, math, pydoc_data.topics
from collections import Counter
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from common.ciphers import *

def outdir(task):
    d = os.path.join(ROOT, task, "outputs"); os.makedirs(d, exist_ok=True); return d

class Log:
    def __init__(self, task):
        self.f = open(os.path.join(outdir(task), "output.txt"), "w")
    def __call__(self, *a):
        s = " ".join(str(x) for x in a); print(s); self.f.write(s + "\n")

def save(fig, task, name):
    fig.savefig(os.path.join(outdir(task), name), dpi=150, bbox_inches="tight"); plt.close(fig)

def flow(task, name, title, boxes, arrows, w=10, h=4.5):
    """boxes: {id:(x,y,text,colour)} on a 0-100 grid; arrows: [(from,to,label)]."""
    fig, ax = plt.subplots(figsize=(w, h)); ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis("off")
    ax.set_title(title, fontweight="bold")
    for x, y, t, c in boxes.values():
        ax.add_patch(FancyBboxPatch((x-10, y-8), 20, 16, boxstyle="round,pad=0.8", fc=c, ec="#333", zorder=2))
        ax.text(x, y, t, ha="center", va="center", fontsize=8.5, zorder=3)
    for a, b, lab in arrows:
        x1, y1 = boxes[a][:2]; x2, y2 = boxes[b][:2]
        dx, dy = x2-x1, y2-y1
        s = min(11.5/abs(dx) if dx else 9e9, 9.5/abs(dy) if dy else 9e9)
        ax.annotate("", (x2-dx*s, y2-dy*s), (x1+dx*s, y1+dy*s), arrowprops=dict(arrowstyle="->", lw=1.3))
        if lab: ax.text((x1+x2)/2, (y1+y2)/2+2.5, lab, fontsize=7.5, ha="center", color="#a00")
    save(fig, task, name)

def table_img(task, name, title, header, rows, widths=None, colours=None):
    fig, ax = plt.subplots(figsize=(10, 0.34*len(rows)+1)); ax.axis("off"); ax.set_title(title, fontweight="bold")
    t = ax.table(cellText=rows, colLabels=header, loc="center", cellLoc="center", colWidths=widths)
    t.auto_set_font_size(False); t.set_fontsize(8); t.scale(1, 1.35)
    for j in range(len(header)): t[0, j].set_facecolor("#cfe0f5")
    for (i, j), c in (colours or {}).items(): t[i+1, j].set_facecolor(c)
    save(fig, task, name)

# ---------- test data ----------
def clinical_note(n_letters, seed=1):
    r = random.Random(seed)
    names = ["ARUN", "MEENA", "KARTHIK", "LAKSHMI", "IMRAN", "DIVYA", "JOSEPH", "KAVITHA"]
    cond = ["type two diabetes", "high blood pressure", "viral fever", "a chest infection", "anaemia",
            "asthma", "a fracture of the left wrist", "kidney stones", "thyroid disorder", "dengue"]
    drug = ["amoxicillin", "metformin", "paracetamol", "atorvastatin", "salbutamol", "amlodipine", "ibuprofen"]
    t = ["Patient {n} presented at the rural clinic with symptoms of {c}.",
         "Diagnosis: {c} was confirmed after examination and laboratory review.",
         "Prescription: take {d} twice daily after food for {k} days.",
         "The nurse recorded a temperature that was slightly above the normal range.",
         "Please refer this case to the specialist at the central hospital for an opinion.",
         "The patient reports a history of {c} and is currently taking {d}.",
         "Blood test results will be reviewed during the next visit in {k} days.",
         "No known allergy was reported, although the family should confirm this.",
         "Advise rest, plenty of fluids and an early return if breathing becomes difficult."]
    out = ""
    num = ["three", "five", "seven", "ten", "fourteen"]
    while len(clean(out)) < n_letters:
        out += r.choice(t).format(n=r.choice(names), c=r.choice(cond), d=r.choice(drug), k=r.choice(num)) + " "
    return out

def english_corpus():
    """Attacker's reference language sample: Python's bundled help text (not the clinical notes)."""
    return clean(" ".join(pydoc_data.topics.topics.values()))

def ioc(s):
    n = len(s); return sum(v*(v-1) for v in Counter(s).values()) / (n*(n-1)) if n > 1 else 0

def entropy(values):
    c = Counter(values); n = sum(c.values()); return -sum(v/n*math.log2(v/n) for v in c.values())
