"""Cryptanalysis tools (ciphertext-only unless stated)."""
import itertools, random, math, re
from collections import Counter
import numpy as np
from common.ciphers import *
from common.util import english_corpus, ioc

_corp = english_corpus()
FREQ = np.array([_corp.count(c) for c in A26], float); FREQ /= FREQ.sum()
_idx = np.frombuffer(_corp.encode(), np.uint8).astype(np.int64) - 65
def _ngram(n):
    code = np.zeros(len(_idx)-n+1, np.int64)
    for i in range(n): code = code*26 + _idx[i:len(_idx)-n+1+i]
    c = np.bincount(code, minlength=26**n).astype(float)
    return np.log((c + 0.01) / c.sum())
BI, QUAD = _ngram(2), _ngram(4)

def nums(s): return np.frombuffer(s.encode(), np.uint8).astype(np.int64) - 65
def chi2(s):
    c = np.bincount(nums(s), minlength=26); e = FREQ*len(s); return float(((c-e)**2/e).sum())
def bigram_score(s):
    x = nums(s); return float(BI[x[:-1]*26 + x[1:]].sum())

def break_caesar(ct):
    k = min(range(26), key=lambda k: chi2(caesar(ct, k, True))); return k

def kasiski(ct, top=6):
    pos, dist = {}, []
    for i in range(len(ct)-2):
        g = ct[i:i+3]
        if g in pos: dist.append(i - pos[g])
        pos[g] = i
    return [(f, sum(d % f == 0 for d in dist)) for f in range(2, 13)], len(dist)

def ioc_by_period(ct, mx=12):
    return {m: sum(ioc(ct[i::m]) for i in range(m))/m for m in range(1, mx+1)}

def break_vigenere(ct):
    p = ioc_by_period(ct)
    m = next((m for m, v in p.items() if v > 0.058), max(p, key=p.get))
    key = "".join(A26[break_caesar(ct[i::m])] for i in range(m))
    return key

def break_columnar(ct, max_n=7):
    best = None
    for n in range(2, max_n+1):
        for perm in itertools.permutations(range(n)):
            key = "".join(A26[i] for i in perm)
            pt = columnar(ct, key, True)
            sc = bigram_score(pt)
            if best is None or sc > best[0]: best = (sc, key, pt)
    return best[1], best[2]

def break_mono(ct, restarts=12, seed=7, patience=1500):
    """Hill-climbing on quadgram score, started from the frequency-rank guess."""
    r, x = random.Random(seed), nums(ct)
    def score(tab):
        y = tab[x]
        return QUAD[((y[:-3]*26 + y[1:-2])*26 + y[2:-1])*26 + y[3:]].sum()
    order_c = np.argsort(-np.bincount(x, minlength=26), kind="stable")
    start = np.empty(26, np.int64); start[order_c] = np.argsort(-FREQ, kind="stable")
    best, best_tab = -1e18, start
    for n in range(restarts):
        tab = start.copy()
        if n:
            for _ in range(6 + n % 10):
                i, j = r.sample(range(26), 2); tab[[i, j]] = tab[[j, i]]
        cur, fail = score(tab), 0
        while fail < patience:
            i, j = r.sample(range(26), 2); tab[[i, j]] = tab[[j, i]]
            s = score(tab)
            if s > cur: cur, fail = s, 0
            else: tab[[i, j]] = tab[[j, i]]; fail += 1
        if cur > best: best, best_tab = cur, tab.copy()
    return "".join(A26[v] for v in best_tab[x])

def hill_kpa(pt, ct):
    """Known plaintext: find three blocks whose matrix is invertible mod 36, then K = C * P^-1."""
    blocks = [(pt[i:i+3], ct[i:i+3]) for i in range(0, len(ct)-2, 3) if len(pt[i:i+3]) == 3]
    for trio in itertools.combinations(range(len(blocks)), 3):
        P = [list(r) for r in zip(*[[A36.index(c) for c in blocks[t][0]] for t in trio])]
        if math.gcd(det3(P) % 36, 36) != 1: continue
        C = [list(r) for r in zip(*[[A36.index(c) for c in blocks[t][1]] for t in trio])]
        return matmul(C, inverse3(P)), trio, P, C
    return None

def accuracy(a, b): return sum(x == y for x, y in zip(a, b)) / len(b)
