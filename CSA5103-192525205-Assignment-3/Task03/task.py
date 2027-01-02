import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *
from common.numth import *
import hashlib

log=Log("Task03"); r=random.Random(3)
h=lambda m:int.from_bytes(hashlib.sha256(m).digest(),"big")
K=gen_rsa(1024,r); W=gen_rsa(1024,r)
def dsa_params():
    q=gen_prime(48,r)
    while True:
        k=r.getrandbits(80)&~1; p=k*q+1
        if is_prime(p,16,r):
            g=pow(r.randrange(2,p-1),k,p)
            if g>1: return p,q,g
p,q,g=dsa_params(); x=r.randrange(1,q); y=modpow(g,x,p)
def sign(m,k=None):
    while True:
        kk=k or r.randrange(1,q); rr=modpow(g,kk,p)%q; s=modinv(kk,q)*(h(m)+x*rr)%q
        if rr and s: return rr,s
def verify(m,sig,yy=y):
    rr,s=sig
    if not(0<rr<q and 0<s<q): return False
    w=modinv(s,q); return (modpow(g,h(m)*w%q,p)*modpow(yy,rr*w%q,p)%p)%q==rr
log(f"DSA toy parameters p={p} q={q} g={g}\n  x={x} y={y}")
m=b"Pay vendor 5000 INR"; s1=K.sign(m); d=sign(m)
log("RSA s =",hex(s1)[:34]+"...  s^e mod n equals H(m):",K.enc(s1)==h(m)%K.n)
log(f"DSA (r,s)={d} verifies: {verify(m,d)}")
rows=[["valid","accept",K.verify(m,s1),verify(m,d)],["modified message","reject",K.verify(m+b"0",s1),verify(m+b"0",d)],["modified signature","reject",K.verify(m,s1^1),verify(m,(d[0],d[1]^1))],["wrong public key","reject",W.verify(m,s1),verify(m,d,modpow(g,x+1,p))]]
rows=[[a,b,"accept" if c else "reject","accept" if e else "reject"] for a,b,c,e in rows]
for x_ in rows: log(" | ".join(x_))
table("Task03","tests","Verification tests",["case","expected","RSA","DSA"],rows)
k=r.randrange(1,q); m1,m2=b"record A",b"record B"; (r1,a1),(r2,a2)=sign(m1,k),sign(m2,k)
krec=(h(m1)-h(m2))*modinv(a1-a2,q)%q; xrec=(a1*krec-h(m1))*modinv(r1,q)%q
log(f"NONCE REUSE: r1==r2 {r1==r2}; recovered k={krec} (true {k}); recovered x={xrec} correct={xrec==x}")
fm=b"transfer to attacker"; kk=12345; rr=modpow(g,kk,p)%q
log("attacker signs new message with stolen x, verifies:",verify(fm,(rr,modinv(kk,q)*(h(fm)+xrec*rr)%q)))
a,b=1234,5678; sa,sb=K.dec(a),K.dec(b); forged=sa*sb%K.n
log(f"TEXTBOOK RSA forgery: sig({a})*sig({b}) mod n is a valid signature of {a*b}: {K.enc(forged)==a*b}")
log("with hash-then-sign the product does not verify for any chosen message:",K.verify(str(a*b).encode(),K.sign(str(a).encode())*K.sign(str(b).encode())%K.n))
sequence("Task03","sign_verify.png","Hash-then-sign",["Signer (private key)","Verifier (public key)"],[(0,0,"h = H(m)"),(0,0,"s = Sign(private, h)"),(0,1,"m, s"),(1,1,"h' = H(m)"),(1,1,"Verify(public, h', s)")])
flow("Task03","nonce_reuse.png","Nonce reuse attack",["Two signatures\nwith equal r","k = (h1-h2) /\n(s1-s2) mod q","x = (s1 k - h1) /\nr mod q","Attacker signs\nanything"])
