"""DES, 3DES, Blowfish, RC5-32 and block modes, written for study (not constant-time, not for real data)."""
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))

# ---------------- DES ----------------
IP = [b for s in (58,60,62,64,57,59,61,63) for b in range(s, 0, -8)]
FP = [IP.index(i)+1 for i in range(1, 65)]
E = [((4*i + j - 1) % 32) + 1 for i in range(8) for j in range(6)]
P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
S = ["e4d12fb83a6c5907 0f74e2d1a6cbc9538".replace("c9538","cb9538"), "", "", "", "", "", "", ""]
SBOX = [
 "14 4 13 1 2 15 11 8 3 10 6 12 5 9 0 7 0 15 7 4 14 2 13 1 10 6 12 11 9 5 3 8 4 1 14 8 13 6 2 11 15 12 9 7 3 10 5 0 15 12 8 2 4 9 1 7 5 11 3 14 10 0 6 13",
 "15 1 8 14 6 11 3 4 9 7 2 13 12 0 5 10 3 13 4 7 15 2 8 14 12 0 1 10 6 9 11 5 0 14 7 11 10 4 13 1 5 8 12 6 9 3 2 15 13 8 10 1 3 15 4 2 11 6 7 12 0 5 14 9",
 "10 0 9 14 6 3 15 5 1 13 12 7 11 4 2 8 13 7 0 9 3 4 6 10 2 8 5 14 12 11 15 1 13 6 4 9 8 15 3 0 11 1 2 12 5 10 14 7 1 10 13 0 6 9 8 7 4 15 14 3 11 5 2 12",
 "7 13 14 3 0 6 9 10 1 2 8 5 11 12 4 15 13 8 11 5 6 15 0 3 4 7 2 12 1 10 14 9 10 6 9 0 12 11 7 13 15 1 3 14 5 2 8 4 3 15 0 6 10 1 13 8 9 4 5 11 12 7 2 14",
 "2 12 4 1 7 10 11 6 8 5 3 15 13 0 14 9 14 11 2 12 4 7 13 1 5 0 15 10 3 9 8 6 4 2 1 11 10 13 7 8 15 9 12 5 6 3 0 14 11 8 12 7 1 14 2 13 6 15 0 9 10 4 5 3",
 "12 1 10 15 9 2 6 8 0 13 3 4 14 7 5 11 10 15 4 2 7 12 9 5 6 1 13 14 0 11 3 8 9 14 15 5 2 8 12 3 7 0 4 10 1 13 11 6 4 3 2 12 9 5 15 10 11 14 1 7 6 0 8 13",
 "4 11 2 14 15 0 8 13 3 12 9 7 5 10 6 1 13 0 11 7 4 9 1 10 14 3 5 12 2 15 8 6 1 4 11 13 12 3 7 14 10 15 6 8 0 5 9 2 6 11 13 8 1 4 10 7 9 5 0 15 14 2 3 12",
 "13 2 8 4 6 15 11 1 10 9 3 14 5 0 12 7 1 15 13 8 10 3 7 4 12 5 6 11 0 14 9 2 7 11 4 1 9 12 14 2 0 6 10 13 15 3 5 8 2 1 14 7 4 10 8 13 15 12 9 0 3 5 6 11"]
SBOX = [[int(v) for v in s.split()] for s in SBOX]
del S

def _perm(x, tab, width):
    out = 0
    for i in tab: out = (out << 1) | ((x >> (width - i)) & 1)
    return out

class DES:
    block, rounds = 8, 16
    def __init__(self, key):
        k = _perm(int.from_bytes(key, "big"), PC1, 64); c, d = k >> 28, k & 0xFFFFFFF; self.k = []
        for s in SHIFTS:
            c = ((c << s) | (c >> (28-s))) & 0xFFFFFFF; d = ((d << s) | (d >> (28-s))) & 0xFFFFFFF
            self.k.append(_perm((c << 28) | d, PC2, 56))
    def _f(self, r, k):
        x = _perm(r, E, 32) ^ k; out = 0
        for i in range(8):
            six = (x >> (42 - 6*i)) & 63
            row = ((six >> 4) & 2) | (six & 1); col = (six >> 1) & 15
            out = (out << 4) | SBOX[i][16*row + col]
        return _perm(out, P, 32)
    def _crypt(self, b, keys):
        x = _perm(int.from_bytes(b, "big"), IP, 64); l, r = x >> 32, x & 0xFFFFFFFF
        for k in keys: l, r = r, l ^ self._f(r, k)
        return _perm((r << 32) | l, FP, 64).to_bytes(8, "big")
    def enc(self, b): return self._crypt(b, self.k)
    def dec(self, b): return self._crypt(b, self.k[::-1])

class TripleDES:
    block, rounds = 8, 48
    def __init__(self, key): self.a, self.b, self.c = DES(key[:8]), DES(key[8:16]), DES(key[16:24])
    def enc(self, x): return self.c.enc(self.b.dec(self.a.enc(x)))
    def dec(self, x): return self.a.dec(self.b.enc(self.c.dec(x)))

# ---------------- Blowfish (constants = hex digits of pi) ----------------
def _pi_words(n):
    bits = 32*n + 64; one = 1 << bits
    def arctan(x):
        total = term = one // x; k = 1; sq = x*x
        while term:
            term //= sq; total += (-1 if k % 2 else 1) * (term // (2*k+1)); k += 1
        return total
    frac = (16*arctan(5) - 4*arctan(239)) - 3*one
    return [(frac >> (bits - 32*(i+1))) & 0xFFFFFFFF for i in range(n)]
_PI = _pi_words(18 + 1024)

class Blowfish:
    block, rounds = 8, 16
    def __init__(self, key):
        self.p = [_PI[i] ^ int.from_bytes(bytes(key[(4*i+j) % len(key)] for j in range(4)), "big") for i in range(18)]
        self.s = [_PI[18+256*i:18+256*(i+1)] for i in range(4)]
        l = r = 0
        for arr in [self.p] + self.s:
            for i in range(0, len(arr), 2):
                l, r = self._e(l, r, self.p); arr[i], arr[i+1] = l, r
    def _e(self, l, r, p):
        a, b, c, d = self.s
        for i in range(16):
            l ^= p[i]
            r ^= ((((a[l >> 24] + b[(l >> 16) & 255]) & 0xFFFFFFFF) ^ c[(l >> 8) & 255]) + d[l & 255]) & 0xFFFFFFFF
            l, r = r, l
        l, r = r, l
        return l ^ p[17], r ^ p[16]
    def _go(self, x, p):
        l, r = self._e(int.from_bytes(x[:4], "big"), int.from_bytes(x[4:], "big"), p)
        return l.to_bytes(4, "big") + r.to_bytes(4, "big")
    def enc(self, x): return self._go(x, self.p)
    def dec(self, x): return self._go(x, self.p[::-1])

# ---------------- RC5-32/12/16 ----------------
def _rl(x, n): n &= 31; return ((x << n) | (x >> (32-n))) & 0xFFFFFFFF
class RC5:
    block, rounds = 8, 12
    def __init__(self, key, r=12):
        self.r = r; t = 2*(r+1); c = max(1, len(key)//4); L = [0]*c
        for i in range(len(key)-1, -1, -1): L[i//4] = ((L[i//4] << 8) + key[i]) & 0xFFFFFFFF
        S = [(0xB7E15163 + i*0x9E3779B9) & 0xFFFFFFFF for i in range(t)]
        i = j = A = B = 0
        for _ in range(3*max(t, c)):
            A = S[i] = _rl((S[i] + A + B) & 0xFFFFFFFF, 3)
            B = L[j] = _rl((L[j] + A + B) & 0xFFFFFFFF, A + B)
            i, j = (i+1) % t, (j+1) % c
        self.S = S
    def enc(self, x):
        S = self.S; A = (int.from_bytes(x[:4], "little") + S[0]) & 0xFFFFFFFF; B = (int.from_bytes(x[4:], "little") + S[1]) & 0xFFFFFFFF
        for i in range(1, self.r+1):
            A = (_rl(A ^ B, B) + S[2*i]) & 0xFFFFFFFF; B = (_rl(B ^ A, A) + S[2*i+1]) & 0xFFFFFFFF
        return A.to_bytes(4, "little") + B.to_bytes(4, "little")
    def dec(self, x):
        S = self.S; A = int.from_bytes(x[:4], "little"); B = int.from_bytes(x[4:], "little")
        for i in range(self.r, 0, -1):
            B = _rl((B - S[2*i+1]) & 0xFFFFFFFF, 32 - (A & 31)) ^ A; A = _rl((A - S[2*i]) & 0xFFFFFFFF, 32 - (B & 31)) ^ B
        return ((A - S[0]) & 0xFFFFFFFF).to_bytes(4, "little") + ((B - S[1]) & 0xFFFFFFFF).to_bytes(4, "little")

# ---------------- modes ----------------
def pad(m, n=8): k = n - len(m) % n; return m + bytes([k])*k
def unpad(m):
    k = m[-1]
    if not 1 <= k <= 8 or m[-k:] != bytes([k])*k: raise ValueError("bad padding")
    return m[:-k]
def blocks(m, n=8): return [m[i:i+n] for i in range(0, len(m), n)]
def encrypt(c, mode, m, iv=bytes(8)):
    if mode == "ECB": return b"".join(c.enc(b) for b in blocks(pad(m)))
    out, prev = [], iv
    if mode == "CBC":
        for b in blocks(pad(m)): prev = c.enc(xor(b, prev)); out.append(prev)
    elif mode == "CFB":
        for b in blocks(m): prev = xor(b, c.enc(prev)); out.append(prev)
    elif mode == "OFB":
        for b in blocks(m): prev = c.enc(prev); out.append(xor(b, prev))
    elif mode == "CTR":
        n = int.from_bytes(iv, "big")
        for i, b in enumerate(blocks(m)): out.append(xor(b, c.enc(((n+i) % 2**64).to_bytes(8, "big"))))
    return b"".join(out)
def decrypt(c, mode, ct, iv=bytes(8)):
    if mode == "ECB": return unpad(b"".join(c.dec(b) for b in blocks(ct)))
    if mode in ("OFB", "CTR"): return encrypt(c, mode, ct, iv)
    out, prev = [], iv
    for b in blocks(ct):
        out.append(xor(c.dec(b), prev) if mode == "CBC" else xor(b, c.enc(prev))); prev = b
    m = b"".join(out)
    return unpad(m) if mode == "CBC" else m
