import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

from common.numth import *
log=Log("Task03"); r=random.Random(3); preds=[]
def test(name,prediction,outcome,ok):
    preds.append([name,prediction,outcome,"matches" if ok else "differs"]); log(f"[{name}] predicted: {prediction} | observed: {outcome}")
K=RSAKey(17,23,3); m=42; c=K.enc(m)
log(f"hand example p=17 q=23 n={K.n} phi={K.phi} e=3 d={K.d}; M={m} C={c} decrypted={K.dec(c)}")
B=gen_rsa(2048,r); log("2048-bit key generated, modulus bits",B.n.bit_length())
x=int.from_bytes(b"OTP 482913","big")
test("same message twice","identical ciphertexts", "identical" if B.enc(x)==B.enc(x) else "different", B.enc(x)==B.enc(x))
def iroot3(n):
    lo,hi=0,1<<((n.bit_length()+2)//3+1)
    while lo<hi:
        md=(lo+hi+1)//2
        if md**3<=n: lo=md
        else: hi=md-1
    return lo
while True:
    try: E3=RSAKey(gen_prime(1024,r),gen_prime(1024,r),3); break
    except ValueError: pass
got=iroot3(E3.enc(x)); test("e=3, small message","cube root of C gives M without d",got.to_bytes(10,"big").decode(),got==x)
b_ok=all(B.dec(B.enc(v))==v for v in (0,1,B.n-1)); test("boundaries 0, 1, n-1","decrypt correctly; 0,1,n-1 encrypt to themselves", f"roundtrip={b_ok}, fixed={[B.enc(v)==v for v in (0,1,B.n-1)]}", b_ok)
for name,fn in [("M >= n",lambda:B.enc(B.n)),("p = q",lambda:RSAKey(101,101)),("gcd(e,phi)!=1",lambda:RSAKey(7,13,3))]:
    try: fn(); test(name,"rejected","accepted",False)
    except ValueError as ex: test(name,"rejected",f"rejected: {ex}",True)
a,b=12,7; mult=K.enc(a)*K.enc(b)%K.n; test("multiplicative property","E(a)E(b) = E(ab)",f"{mult} vs {K.enc(a*b%K.n)}",mult==K.enc(a*b%K.n))
guess=next((w for w in ["APPROVE","DENY","HOLD"] if B.enc(int.from_bytes(w.encode(),"big"))==B.enc(int.from_bytes(b"DENY","big"))),None)
test("guess a token from a short list","attacker identifies it by encrypting guesses",guess,guess=="DENY")
# factoring
def f_trial(n):
    s=0
    d=3
    while d*d<=n:
        s+=1
        if n%d==0: return d,s
        d+=2
def f_fermat(n,limit=2_000_000):
    a=math.isqrt(n); a+= a*a<n; s=0
    while s<limit:
        s+=1; b2=a*a-n; b=math.isqrt(b2)
        if b*b==b2: return a-b,s
        a+=1
    return None,s
def nextp(v):
    v|=1
    while not is_prime(v,20,r): v+=2
    return v
rows=[]
for label,p,q in [("16-bit, close",nextp(40000),nextp(40100)),("24-bit, close",nextp(9_000_000),nextp(9_000_500)),("24-bit, far apart",nextp(2_000_000),nextp(15_000_000)),("small factor",nextp(1000),nextp(30_000_000)),("40-bit, close",nextp(700_000_000_000),nextp(700_000_100_000))]:
    n=p*q; res=[]
    for fn in (f_trial,f_fermat):
        if fn is f_trial and n>1<<60: res.append("skipped (too slow)"); continue
        d,s=fn(n); res.append(s if d else f">{s} (gave up)")
        if d: assert n%d==0
    rows.append([label,n.bit_length(),res[0],res[1]]); log(f"{label}: n={n} ({n.bit_length()} bits) trial steps={res[0]} fermat steps={res[1]}")
table("Task03","factoring","Factoring weak toy moduli (loop steps)",["case","n bits","trial division","Fermat"],rows)
# large modulus, bad prime selection
p=gen_prime(512,r); q=p+2
while not is_prime(q,20,r): q+=2
d,s=f_fermat(p*q); test("1024-bit modulus, q just after p","Fermat factors it at once",f"factored in {s} step(s)",d in (p,q))
W=RSAKey(p,q); c=W.enc(x); phi=(d-1)*(p*q//d-1); test("recover d from factors","phi and d recovered, message read",pow(c,modinv(65537,phi),p*q).to_bytes(10,"big").decode(),pow(c,modinv(65537,phi),p*q)==x)
# OAEP
s1=bytes(r.randrange(256) for _ in range(32)); s2=bytes(r.randrange(256) for _ in range(32))
o1=oaep_encrypt(B,b"OTP 482913",s1); o2=oaep_encrypt(B,b"OTP 482913",s2)
test("OAEP same message twice","different ciphertexts",f"{o1[:8].hex()}... / {o2[:8].hex()}...",o1!=o2)
test("OAEP round trip","original message",oaep_decrypt(B,o1).decode(),oaep_decrypt(B,o1)==b"OTP 482913")
bad=bytearray(o1); bad[-1]^=1
try: oaep_decrypt(B,bytes(bad)); test("OAEP one bit tampered","rejected","accepted",False)
except ValueError as ex: test("OAEP one bit tampered","rejected",str(ex),True)
from cryptography.hazmat.primitives.asymmetric import rsa as R, padding
from cryptography.hazmat.primitives import hashes
lib=R.RSAPrivateNumbers(B.p,B.q,B.d,R.rsa_crt_dmp1(B.d,B.p),R.rsa_crt_dmq1(B.d,B.q),R.rsa_crt_iqmp(B.p,B.q),R.RSAPublicNumbers(B.e,B.n)).private_key()
pt=lib.decrypt(o1,padding.OAEP(padding.MGF1(hashes.SHA256()),hashes.SHA256(),None)); log("cross-check: vetted library decrypts our OAEP ciphertext:",pt==b"OTP 482913")
table("Task03","predictions","Prediction before execution vs result",["test","prediction","observed","verdict"],preds,[.24,.34,.32,.1])
flow("Task03","oaep.png","OAEP encoding then RSA",["Message M","DB = H(label) | zeros\n| 01 | M","random seed","maskedDB =\nDB xor MGF(seed)","maskedSeed =\nseed xor MGF(maskedDB)","EM = 00 | maskedSeed\n| maskedDB","C = EM^e mod n"])
