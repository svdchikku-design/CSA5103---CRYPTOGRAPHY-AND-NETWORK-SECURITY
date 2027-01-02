import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

from common.numth import *
log=Log("Task04"); r=random.Random(4)
p,g,a,b=23,5,6,15; A=pow(g,a,p); Bp=pow(g,b,p); log(f"hand example p={p} g={g} a={a} b={b}: A={A} B={Bp} K_a={pow(Bp,a,p)} K_b={pow(A,b,p)}")
def safe_prime(bits):
    while True:
        q=gen_prime(bits-1,r)
        if is_prime(2*q+1,16,r): return 2*q+1,q
def generator(p,q):
    return next(g for g in range(2,p) if pow(g,q,p)!=1 and pow(g,2,p)!=1)
P,Q=safe_prime(64); G=generator(P,Q); a=r.randrange(2,P-1); b=r.randrange(2,P-1)
A,Bv=modpow(G,a,P),modpow(G,b,P); log(f"larger toy p={P} g={G}: A={A} B={Bv} keys equal: {modpow(Bv,a,P)==modpow(A,b,P)}")
def brute(g,h,p):
    x,v=0,1
    while v!=h: v=v*g%p; x+=1
    return x
def bsgs(g,h,p):
    m=math.isqrt(p)+1; t={}; v=1
    for j in range(m): t.setdefault(v,j); v=v*g%p
    f=pow(g,-m,p); y=h
    for i in range(m):
        if y in t: return i*m+t[y], m+i
        y=y*f%p
rows=[]; bx=[];by=[];sx=[];sy=[];ly=[]
for bits in [12,16,20,24,28,32,36]:
    p,q=safe_prime(bits); g=generator(p,q); x=r.randrange(p//2,p-2); h=pow(g,x,p)
    t=time.perf_counter()
    for _ in range(200): modpow(g,x,p)
    legit=(time.perf_counter()-t)/200*1000
    bf="-"
    if bits<=24:
        t=time.perf_counter(); assert brute(g,h,p)==x; bf=(time.perf_counter()-t)*1000; bx.append(bits); by.append(bf)
    t=time.perf_counter(); y,ops=bsgs(g,h,p); bs=(time.perf_counter()-t)*1000; assert pow(g,y,p)==h
    sx.append(bits); sy.append(bs); ly.append(legit)
    rows.append([bits,p,f"{legit:.4f}",x if bits<=24 else "-",f"{bf:.1f}" if bits<=24 else "-",ops,f"{bs:.1f}"]); log(rows[-1])
table("Task04","growth","Legitimate cost vs discrete-log attack",["p bits","p","legit ms","brute steps","brute ms","BSGS steps","BSGS ms"],rows)
fig,ax=plt.subplots(figsize=(8,4)); ax.semilogy(sx,ly,"o-",label="legitimate modpow"); ax.semilogy(bx,by,"s-",label="brute force"); ax.semilogy(sx,sy,"^-",label="baby-step giant-step"); ax.set_xlabel("bits of p"); ax.set_ylabel("ms"); ax.legend(); save(fig,"Task04","growth_graph.png")
# MITM on unauthenticated DH
def kdf(k): return hashlib.sha256(str(k).encode()).hexdigest()[:16]
p,g=P,G; a,b,m1,m2=(r.randrange(2,p-2) for _ in range(4))
A,B_,M1,M2=pow(g,a,p),pow(g,b,p),pow(g,m1,p),pow(g,m2,p)
ka,ma=kdf(pow(M2,a,p)),kdf(pow(A,m2,p)); kb,mb=kdf(pow(M1,b,p)),kdf(pow(B_,m1,p))
log("UNAUTHENTICATED: clinic A key",ka,"= attacker key",ma); log("UNAUTHENTICATED: clinic B key",kb,"= attacker key",mb); log("A and B share a key:",ka==kb)
# signed DH
SA,SB,SM=gen_rsa(1024,r),gen_rsa(1024,r),gen_rsa(1024,r)
def blob(who,peer,v): return f"{who}|{peer}|{p}|{g}|{v}".encode()
sig=SA.sign(blob("A","B",A)); log("SIGNED: B verifies genuine A value:",SA.verify(blob("A","B",A),sig))
log("SIGNED: attacker substitutes value, keeps signature:",SA.verify(blob("A","B",M1),sig),"-> abort")
log("SIGNED: attacker signs with own key:",SA.verify(blob("A","B",M1),SM.sign(blob("A","B",M1))),"-> abort")
sequence("Task04","dh_sequence.png","Diffie-Hellman",["Clinic A","Public network","Clinic B"],[(0,0,"secret a"),(2,2,"secret b"),(0,2,"A = g^a mod p"),(2,0,"B = g^b mod p"),(0,0,"K = B^a"),(2,2,"K = A^b")])
sequence("Task04","mitm.png","Man-in-the-middle on unauthenticated DH",["Clinic A","Attacker","Clinic B"],[(0,1,"A = g^a"),(1,2,"M1 = g^m1 (replaces A)"),(2,1,"B = g^b"),(1,0,"M2 = g^m2 (replaces B)"),(1,1,"holds K1 with A and K2 with B"),(0,1,"data under K1"),(1,2,"re-encrypted under K2")])
sequence("Task04","signed_dh.png","Authenticated (signed) DH",["Clinic A","Clinic B"],[(0,1,"cert_A, A, Sign_A(A,B,p,g,A)"),(1,1,"verify certificate and signature"),(1,0,"cert_B, B, Sign_B(B,A,p,g,B,A)"),(0,0,"verify; K = KDF(g^ab)"),(0,1,"key confirmation MAC")])
table("Task04","key_policy","Key-management policy",["Stage","Rule"],[["Generate","OS secure random source, on the device"],["Store","Identity key in TPM / secure element; never in source code"],["Distribute","Certificates from hospital CA, checked at enrolment"],["Rotate","Identity keys yearly; session keys per session or 1 hour"],["Revoke","CRL/OCSP; block device at once when lost"],["Compromise","Revoke, re-enrol, review logs, re-key partners"],["Destroy","Erase session keys when the session ends"]],[.2,.8])
