"""Number theory core written from scratch."""
import random, math, hashlib

def gcd(a, b):
    while b: a, b = b, a % b
    return a
def egcd(a, b):
    x0, x1, y0, y1, steps = 1, 0, 0, 1, 0
    while b:
        q = a // b; a, b = b, a - q*b; x0, x1 = x1, x0 - q*x1; y0, y1 = y1, y0 - q*y1; steps += 1
    return a, x0, y0, steps
def modinv(a, m):
    g, x, _, _ = egcd(a % m, m)
    if g != 1: raise ValueError(f"no inverse: gcd={g}")
    return x % m
def modpow(b, e, m, count=None):
    r = 1; b %= m; muls = 0
    for bit in bin(e)[2:]:
        r = r*r % m; muls += 1
        if bit == "1": r = r*b % m; muls += 1
    if count is not None: count.append(muls)
    return r

SMALL = [p for p in range(2, 2000) if all(p % d for d in range(2, int(p**.5)+1))]
def trial_division(n):
    steps = 0
    if n < 2: return False, 0
    d = 2
    while d*d <= n:
        steps += 1
        if n % d == 0: return False, steps
        d += 1 if d == 2 else 2
    return True, steps
def fermat_passes(n, a): return modpow(a, n-1, n) == 1
def mr_passes(n, a):
    s, d = 0, n-1
    while d % 2 == 0: d //= 2; s += 1
    x = modpow(a, d, n)
    if x in (1, n-1): return True
    for _ in range(s-1):
        x = x*x % n
        if x == n-1: return True
    return False
def is_prime(n, rounds=20, rng=random):
    if n < 2000: return n in SMALL
    if any(n % p == 0 for p in SMALL): return False
    return all(mr_passes(n, rng.randrange(2, n-1)) for _ in range(rounds))
def gen_prime(bits, rng=random, rounds=12, counter=None):
    tried = 0
    while True:
        n = rng.getrandbits(bits) | (1 << (bits-1)) | (1 << (bits-2)) | 1; tried += 1
        if is_prime(n, rounds, rng):
            if counter is not None: counter.append(tried)
            return n

class RSAKey:
    def __init__(self, p, q, e=65537):
        if p == q: raise ValueError("p and q must differ")
        self.p, self.q, self.n, self.e = p, q, p*q, e
        self.phi = (p-1)*(q-1)
        if gcd(e, self.phi) != 1: raise ValueError("gcd(e, phi) != 1")
        self.d = modinv(e, self.phi)
    def enc(self, m):
        if not 0 <= m < self.n: raise ValueError("message out of range")
        return modpow(m, self.e, self.n)
    def dec(self, c): return modpow(c, self.d, self.n)
    def sign(self, data): return self.dec(int.from_bytes(hashlib.sha256(data).digest(), "big") % self.n)
    def verify(self, data, s): return 0 <= s < self.n and self.enc(s) == int.from_bytes(hashlib.sha256(data).digest(), "big") % self.n
def gen_rsa(bits, rng=random):
    while True:
        try: return RSAKey(gen_prime(bits//2, rng), gen_prime(bits//2, rng))
        except ValueError: pass

# ---------- OAEP (SHA-256) ----------
def mgf1(seed, n):
    out = b""; i = 0
    while len(out) < n: out += hashlib.sha256(seed + i.to_bytes(4, "big")).digest(); i += 1
    return out[:n]
def _x(a, b): return bytes(i ^ j for i, j in zip(a, b))
def oaep_encrypt(key, m, seed):
    k = (key.n.bit_length()+7)//8; h = hashlib.sha256(b"").digest()
    if len(m) > k - 66: raise ValueError("message too long for OAEP")
    db = h + bytes(k - len(m) - 66) + b"\x01" + m
    mdb = _x(db, mgf1(seed, k-33)); ms = _x(seed, mgf1(mdb, 32))
    return key.enc(int.from_bytes(b"\x00" + ms + mdb, "big")).to_bytes(k, "big")
def oaep_decrypt(key, c):
    k = (key.n.bit_length()+7)//8; em = key.dec(int.from_bytes(c, "big")).to_bytes(k, "big")
    ms, mdb = em[1:33], em[33:]; seed = _x(ms, mgf1(mdb, 32)); db = _x(mdb, mgf1(seed, k-33))
    i = db.find(b"\x01", 32)
    if em[0] or db[:32] != hashlib.sha256(b"").digest() or i < 0 or any(db[32:i]): raise ValueError("decryption error")
    return db[i+1:]
