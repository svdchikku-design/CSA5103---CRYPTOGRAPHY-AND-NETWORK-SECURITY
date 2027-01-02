"""Classical ciphers written from scratch for CSA5103 Assignment 1 (teaching use only)."""
import math, string
A26 = string.ascii_uppercase
A36 = A26 + string.digits

def clean(text, alphabet=A26):
    return "".join(c for c in text.upper() if c in alphabet)

def caesar(text, k, decrypt=False):
    k = -k if decrypt else k
    return "".join(A26[(A26.index(c) + k) % 26] for c in text)

def mono(text, key, decrypt=False):
    if sorted(key) != list(A26):
        raise ValueError("key must be a permutation of A-Z")
    return text.translate(str.maketrans(key, A26) if decrypt else str.maketrans(A26, key))

def vigenere(text, key, decrypt=False):
    if not key or any(c not in A26 for c in key):
        raise ValueError("key must be non-empty A-Z")
    s = -1 if decrypt else 1
    return "".join(A26[(A26.index(c) + s * A26.index(key[i % len(key)])) % 26]
                   for i, c in enumerate(text))

def column_order(key):
    return sorted(range(len(key)), key=lambda i: (key[i], i))

def columnar(text, key, decrypt=False):
    n, order = len(key), column_order(key)
    if n < 2:
        raise ValueError("need at least 2 columns")
    if not decrypt:
        return "".join(text[i::n] for i in order)
    out, pos = [""] * len(text), 0
    for i in order:
        size = len(range(i, len(text), n))
        out[i::n] = text[pos:pos + size]
        pos += size
    return "".join(out)

# ---------- Hill cipher over Z36, 3x3 ----------
def det3(m):
    (a, b, c), (d, e, f), (g, h, i) = m
    return a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)

def adj3(m):
    (a, b, c), (d, e, f), (g, h, i) = m
    return [[e*i - f*h, c*h - b*i, b*f - c*e],
            [f*g - d*i, a*i - c*g, c*d - a*f],
            [d*h - e*g, b*g - a*h, a*e - b*d]]

def inverse3(m, mod=36):
    d = det3(m) % mod
    if math.gcd(d, mod) != 1:
        raise ValueError(f"matrix not invertible: gcd({d},{mod}) != 1")
    di = pow(d, -1, mod)
    return [[(di * x) % mod for x in row] for row in adj3(m)]

def matmul(a, b, mod=36):
    return [[sum(x * y for x, y in zip(r, c)) % mod for c in zip(*b)] for r in a]

def hill(text, key, decrypt=False):
    """text must already be in A36; encryption pads with X to a multiple of 3."""
    k = inverse3(key) if decrypt else key
    if not decrypt:
        inverse3(key)                      # reject unusable keys early
        text += "X" * (-len(text) % 3)
    out = []
    for i in range(0, len(text), 3):
        v = [[A36.index(c)] for c in text[i:i+3]]
        out += [A36[r[0]] for r in matmul(k, v)]
    return "".join(out)
