import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *
from common.numth import *
import hashlib

from common.hashes import trunc
log=Log("Task06"); r=random.Random(6)
K=gen_rsa(1024,r); k=32
good="Purchase order: 10 infusion pumps at Rs 40000 each. Ref "
evil="Purchase order: 900 infusion pumps at Rs 95000 each. Ref "
A={}; Bd={}; i=0; t=time.perf_counter()
while True:
    i+=1
    g=f"{good}{i:08d}".encode(); dg=trunc(g,k); A[dg]=g
    if dg in Bd: m1,m2=g,Bd[dg]; break
    e=f"{evil}{i:08d}".encode(); de=trunc(e,k); Bd[de]=e
    if de in A: m1,m2=A[de],e; break
sign=lambda m:modpow(trunc(m,k),K.d,K.n); ver=lambda m,s:modpow(s,K.e,K.n)==trunc(m,k)
s=sign(m1)
log(f"collision after {2*i} hashes ({time.perf_counter()-t:.2f}s), digest {trunc(m1,k):08x}\n  signed : {m1.decode()}\n  forged : {m2.decode()}")
log("signature over benign document verifies:",ver(m1,s),"| SAME signature verifies on malicious document:",ver(m2,s))
full=lambda m:int.from_bytes(hashlib.sha256(m).digest(),"big")
log("with full SHA-256 the same signature verifies on the second document:",modpow(K.sign(m1),K.e,K.n)==full(m2))
def safe():
    while True:
        q=gen_prime(63,r)
        if is_prime(2*q+1,16,r): return 2*q+1,q
p,q=safe()
h=lambda *a:int.from_bytes(hashlib.sha256(b"|".join(a)).digest(),"big")
# ElGamal
g=next(a for a in range(2,99) if pow(a,2,p)!=1 and pow(a,q,p)!=1)
x=r.randrange(2,p-2); y=pow(g,x,p)
def eg_sign(m,k=None):
    while k is None or gcd(k,p-1)!=1: k=r.randrange(2,p-2)
    a=pow(g,k,p); return a,(h(m)-x*a)*modinv(k,p-1)%(p-1)
def eg_ver(m,sig):
    a,s=sig; return 0<a<p and pow(g,h(m)%(p-1),p)==pow(y,a,p)*pow(a,s,p)%p
m=b"discharge P-2041"; sg=eg_sign(m)
log(f"\nElGamal p={p} g={g} x={x} y={y}\n  (r,s)={sg}\n  left  g^H(m) = {pow(g,h(m)%(p-1),p)}\n  right y^r r^s = {pow(y,sg[0],p)*pow(sg[0],sg[1],p)%p}")
log("  valid:",eg_ver(m,sg),"| altered message:",eg_ver(m+b"!",sg),"| altered signature:",eg_ver(m,(sg[0],sg[1]+1)))
kk=r.randrange(2,p-2)|1
while gcd(kk,p-1)!=1: kk=r.randrange(2,p-2)
(a1,s1),(a2,s2)=eg_sign(b"one",kk),eg_sign(b"two",kk)
base=(h(b"one")-h(b"two"))%q*modinv((s1-s2)%q,q)%q
krec=next(c for c in (base,base+q) if pow(g,c,p)==a1)
xb=(h(b"one")-krec*s1)%q*modinv(a1%q,q)%q
xrec=next(c for c in (xb,xb+q) if pow(g,c,p)==y)
log("  repeated k: private key recovered:",xrec==x)
# Schnorr in the order-q subgroup
G=pow(g,2,p); xs=r.randrange(1,q); Y=pow(G,xs,p)
def sch(m,k=None):
    k=k or r.randrange(1,q); R=pow(G,k,p); e=h(str(R).encode(),m)%q; return R,(k+e*xs)%q,e
def sch_ver(m,R,s): return pow(G,s,p)==R*pow(Y,h(str(R).encode(),m)%q,p)%p
R,s_,e=sch(m)
log(f"\nSchnorr q={q} G={G} x={xs} Y={Y}\n  commitment R={R}\n  challenge e={e}\n  response s={s_}\n  G^s={pow(G,s_,p)}\n  R*Y^e={R*pow(Y,e,p)%p}")
log("  valid:",sch_ver(m,R,s_),"| altered message:",sch_ver(m+b"!",R,s_),"| altered response:",sch_ver(m,R,(s_+1)%q))
R1,t1,e1=sch(b"one",777777); R2,t2,e2=sch(b"two",777777)
log("  repeated k: x = (s1-s2)/(e1-e2) recovers the key:",(t1-t2)*modinv(e1-e2,q)%q==xs)
fake_s=r.randrange(1,q); fake_e=r.randrange(1,q); fake_R=pow(G,fake_s,p)*pow(Y,-fake_e,p)%p
log("  if the challenge is predictable, a forger builds (R,s) without x and passes that challenge:",pow(G,fake_s,p)==fake_R*pow(Y,fake_e,p)%p)
rows=[[n,n*(n-1)//2,n,n] for n in [10,100,1000,10000]]
table("Task06","keys","Long-term key relationships for n users",["users","pairwise shared keys","Kerberos (KDC keys)","PKI (key pairs)"],rows)
fig,ax=plt.subplots(figsize=(8,3.2)); ax.loglog([a[0] for a in rows],[a[1] for a in rows],"o-",label="pairwise"); ax.loglog([a[0] for a in rows],[a[2] for a in rows],"s-",label="Kerberos / PKI (about n)"); ax.set_xlabel("users"); ax.legend(); save(fig,"Task06","key_growth.png")
flow("Task06","collision_forgery.png","Collision to forgery",["Attacker prepares\nmany benign and\nmalicious variants","Finds two with the\nsame short digest","Victim signs the\nbenign one","Attacker attaches\nsignature to the\nmalicious one"])
sequence("Task06","schnorr.png","Schnorr identification",["Prover (x)","Verifier (Y)"],[(0,1,"commitment R = G^k"),(1,0,"random challenge e"),(0,1,"response s = k + e x mod q"),(1,1,"check G^s = R * Y^e")])
