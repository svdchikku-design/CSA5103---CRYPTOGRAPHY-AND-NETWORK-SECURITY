import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

from common.blockciphers import *
import numpy as np
r = random.Random(205); log = Log("Task01")
key = bytes(r.randrange(256) for _ in range(24))
C = {"DES": DES(key[:8]), "3DES": TripleDES(key), "Blowfish": Blowfish(key[:16]), "RC5-32/12/16": RC5(key[:16])}
msg = b"PATIENT P-2041 | HbA1c 7.9 | Metformin 500mg BD | review in 14 days"
rows = []
for n, c in C.items():
    ct = encrypt(c, "CBC", msg, bytes(range(8))); ok = decrypt(c, "CBC", ct, bytes(range(8))) == msg
    rows.append([n, "PASS" if ok else "FAIL", ct[:16].hex()]); log(n, "round trip", ok, "ct", ct[:16].hex())
log("DES known answer", DES(bytes.fromhex("133457799BBCDFF1")).enc(bytes.fromhex("0123456789ABCDEF")).hex(), "(expected 85e813540f0ab405)")
log("RC5 known answer", RC5(bytes(16)).enc(bytes(8)).hex(), "(expected 21a5dbee154b8f6d)")
table("Task01", "verification", "Encrypt/decrypt verification", ["Cipher", "Round trip", "First 16 ciphertext bytes"], rows, [.2,.15,.65])
# pattern leakage on a synthetic scanned form (no real data)
img = np.full((192, 192), 235, np.uint8)
for y in range(16, 180, 32): img[y:y+12, 16:176] = 60
img[60:140, 64:128] = 140
raw = img.tobytes(); bf = C["Blowfish"]; modes_ = ["ECB", "CBC", "CTR"]
fig, ax = plt.subplots(1, 4, figsize=(11, 3)); ax[0].imshow(img, cmap="gray", vmin=0, vmax=255); ax[0].set_title("plaintext")
for a, m in zip(ax[1:], modes_):
    ct = encrypt(bf, m, raw, b"\x11"*8)[:len(raw)]
    u = len(set(blocks(ct))); log(f"{m}: distinct ciphertext blocks {u} of {len(raw)//8} (plaintext has {len(set(blocks(raw)))})")
    a.imshow(np.frombuffer(ct, np.uint8).reshape(192, 192), cmap="gray"); a.set_title(f"{m}: {u} distinct blocks")
for a in ax: a.axis("off")
save(fig, "Task01", "ecb_pattern.png")
# nonce reuse in CTR
p1 = b"DIAGNOSIS: TYPE 2 DIABETES MELLITUS."; p2 = b"DIAGNOSIS: ACUTE VIRAL HEPATITIS B.."
c1 = encrypt(bf, "CTR", p1, b"N0NCE001"); c2 = encrypt(bf, "CTR", p2, b"N0NCE001"); x = xor(c1, c2)
log("CTR nonce reused: C1 xor C2 == P1 xor P2:", x == xor(p1, p2))
log("attacker knows P1, recovers P2 =", xor(x, p1).decode())
c3 = encrypt(bf, "CTR", p2, b"N0NCE002"); log("with a fresh nonce the same trick gives", xor(xor(c1, c3), p1)[:24].hex())
# error propagation
m = bytes(range(48)); rows = []
for md in ["ECB","CBC","CFB","OFB","CTR"]:
    ct = bytearray(encrypt(bf, md, m, bytes(8))); ct[8] ^= 1
    try: out = decrypt(bf, md, bytes(ct), bytes(8))
    except ValueError: out = b""
    bad = [i for i in range(48) if out[i] != m[i]]
    rows.append([md, len(bad), f"{bad[0]}-{bad[-1]}", {"ECB":"no IV","CBC":"random, unpredictable IV","CFB":"unique IV","OFB":"never repeat IV","CTR":"never repeat nonce/counter"}[md],
                 {"ECB":"yes / yes","CBC":"no / yes","CFB":"no / yes","OFB":"no / no*","CTR":"yes / yes"}[md]])
    log(md, "1 flipped ciphertext bit corrupts", len(bad), "plaintext bytes at", bad)
table("Task01", "modes", "Block cipher modes (* OFB keystream can be precomputed)", ["Mode","Bytes damaged","Positions","IV rule","Parallel enc/dec"], rows, [.1,.15,.12,.36,.2])
# operations and time
sizes = [1024, 4096, 16384, 65536]; res = {}; rows = []
for n, c in C.items():
    for s in sizes:
        d = os.urandom(s); t = time.perf_counter(); ct = encrypt(c, "CTR", d, bytes(8)); dt = time.perf_counter()-t
        assert decrypt(c, "CTR", ct, bytes(8)) == d
        res.setdefault(n, []).append(dt*1000); rows.append([n, s, s//8, s//8*c.rounds, f"{dt*1000:.1f}"]); log(n, s, "bytes:", s//8, "block ops", s//8*c.rounds, "rounds", f"{dt*1000:.1f} ms")
log("Blowfish key setup costs 521 extra block encryptions per key")
table("Task01", "timing", "Operations and time (CTR, pure Python)", ["Cipher","Bytes","Blocks","Total rounds","ms"], rows)
fig, ax = plt.subplots(figsize=(8,4))
for n, v in res.items(): ax.loglog(sizes, v, "o-", label=n)
ax.set_xlabel("bytes"); ax.set_ylabel("ms"); ax.legend(); ax.set_title("Encryption time grows linearly"); save(fig, "Task01", "timing_graph.png")
table("Task01","structures","Algorithm structures",["Cipher","Structure","Block","Key","Rounds","Status"],
 [["DES","Feistel, 8 S-boxes","64","56 effective","16","broken by brute force"],["3DES","DES EDE","64","112/168","48","withdrawn for new use"],["Blowfish","Feistel, key-dependent S","64","32-448","16","legacy (64-bit block)"],["RC5","data-dependent rotation","64 here","0-2040","12 here","legacy"]],[.1,.25,.08,.13,.1,.25])
flow("Task01","feistel.png","One Feistel round (DES)",["Split block\nL | R","Expand R\n32 to 48 bits","XOR round key","8 S-boxes\n48 to 32 bits","Permutation P","XOR with L","Swap halves","Next round"])
