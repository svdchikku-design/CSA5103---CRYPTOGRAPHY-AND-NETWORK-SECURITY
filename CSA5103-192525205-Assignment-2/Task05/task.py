import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

from common.numth import *
log=Log("Task05")
p,a,b=97,2,14
def add(P,Q):
    if P is None: return Q
    if Q is None: return P
    if P[0]==Q[0] and (P[1]+Q[1])%p==0: return None
    l=(3*P[0]*P[0]+a)*modinv(2*P[1],p) if P==Q else (Q[1]-P[1])*modinv(Q[0]-P[0],p)
    x=(l*l-P[0]-Q[0])%p; return (x,(l*(P[0]-x)-P[1])%p)
def mul(k,P):
    R=None
    while k:
        if k&1: R=add(R,P)
        P=add(P,P); k>>=1
    return R
assert (4*a**3+27*b**2)%p
pts=[(x,y) for x in range(p) for y in range(p) if (y*y-x**3-a*x-b)%p==0]
def order(P):
    n,Q=1,P
    while Q is not None: Q=add(Q,P); n+=1
    return n
primes=[(order(P),P) for P in pts]; n,G=max((o,P) for o,P in primes if all(o%d for d in range(2,int(o**.5)+1)))
log(f"curve y^2 = x^3 + {a}x + {b} mod {p}: {len(pts)+1} points including infinity; base point G={G} of prime order n={n}")
dA,dB=13%n or 2,29%n or 3; QA,QB=mul(dA,G),mul(dB,G); SA,SB=mul(dA,QB),mul(dB,QA)
log(f"dA={dA} QA={QA}; dB={dB} QB={QB}; shared A={SA} B={SB} equal={SA==SB}")
log("multiples of G:",[mul(k,G) for k in range(1,6)])
log("point validation: (1,1) on curve?",(1,1) in pts)
fig,ax=plt.subplots(figsize=(6,5)); ax.scatter(*zip(*pts),s=14)
for name,P,c in [("G",G,"red"),("QA",QA,"green"),("QB",QB,"orange"),("shared",SA,"purple")]: ax.scatter(*P,s=90,c=c,label=f"{name} {P}")
ax.legend(fontsize=8,loc="upper left",bbox_to_anchor=(1,1)); ax.set_title(f"Points of y² = x³+{a}x+{b} mod {p}"); save(fig,"Task05","toy_curve.png")
from cryptography.hazmat.primitives.asymmetric import rsa,dh,ec,x25519,mlkem
def bench(f,k=30):
    t=time.perf_counter()
    for _ in range(k): f()
    return (time.perf_counter()-t)/k*1000
rows=[]
k=rsa.generate_private_key(65537,3072)
rows.append(["RSA-3072","128","384",f"{bench(lambda:rsa.generate_private_key(65537,3072),5):.1f}","key transport / signatures"])
log("generating 2048-bit DH parameters for the timing test"); par=dh.generate_parameters(2,2048); x=par.generate_private_key(); y=par.generate_private_key().public_key()
rows.append(["DH-2048","112","256",f"{bench(lambda:(par.generate_private_key().exchange(y))):.2f}","key agreement"])
for nm,cv,sz in [("ECDH P-256",ec.SECP256R1(),65),("ECDH P-384",ec.SECP384R1(),97)]:
    o=ec.generate_private_key(cv).public_key()
    rows.append([nm,"128" if sz==65 else "192",str(sz),f"{bench(lambda:ec.generate_private_key(cv).exchange(ec.ECDH(),o)):.2f}","key agreement"])
o=x25519.X25519PrivateKey.generate().public_key()
rows.append(["X25519","128","32",f"{bench(lambda:x25519.X25519PrivateKey.generate().exchange(o)):.2f}","key agreement"])
mk_=mlkem.MLKEM768PrivateKey.generate().public_key()
rows.append(["ML-KEM-768","category 3","1184 (+1088 ct)",f"{bench(lambda:(mlkem.MLKEM768PrivateKey.generate(),mk_.encapsulate())):.2f}","post-quantum KEM"])
for row in rows: log(" | ".join(row))
table("Task05","comparison","Public-key comparison (this machine)",["Scheme","Classical security bits","Public key bytes","ms (keygen or key agreement)","Use"],rows,[.16,.18,.18,.24,.24])
fig,ax=plt.subplots(figsize=(8,3.5)); ax.bar([r[0] for r in rows],[int(r[2].split()[0]) for r in rows]); ax.set_ylabel("public key bytes"); save(fig,"Task05","key_sizes.png")
