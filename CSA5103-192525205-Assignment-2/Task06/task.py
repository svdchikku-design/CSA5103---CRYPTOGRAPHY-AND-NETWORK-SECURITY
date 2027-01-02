import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

from common.numth import *
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
log=Log("Task06"); r=random.Random(6)
K=gen_rsa(1024,r); doc=b"Discharge summary: patient P-2041 fit for discharge."; s=K.sign(doc)
log("own hash-then-sign verify:",K.verify(doc,s),"| altered document:",K.verify(doc+b"!",s))
S=rsa.generate_private_key(65537,3072); R=rsa.generate_private_key(65537,3072)
PSS=padding.PSS(padding.MGF1(hashes.SHA256()),32); OAEP=padding.OAEP(padding.MGF1(hashes.SHA256()),hashes.SHA256(),None); H=hashes.SHA256()
def seal(data):
    key=AESGCM.generate_key(256); nonce=os.urandom(12); ek=R.public_key().encrypt(key,OAEP)
    ct=AESGCM(key).encrypt(nonce,data,b"clinic-07>hospital"); sig=S.sign(ek+nonce+ct,PSS,H); return [ek,nonce,ct,sig]
def open_(e):
    ek,nonce,ct,sig=e; S.public_key().verify(sig,ek+nonce+ct,PSS,H)
    return AESGCM(R.decrypt(ek,OAEP)).decrypt(nonce,ct,b"clinic-07>hospital")
data=os.urandom(1_000_000); env=seal(data); rows=[["untouched","accept","accepted, identical" if open_(env)==data else "corrupt"]]
for name,i in [("file byte changed",2),("signature changed",3),("wrapped key changed",0),("nonce changed",1)]:
    e=list(env); x=bytearray(e[i]); x[len(x)//2]^=1; e[i]=bytes(x)
    try: open_(e); res="ACCEPTED"
    except Exception as ex: res="rejected ("+type(ex).__name__+")"
    rows.append([name,"reject",res])
for x in rows: log(" | ".join(x))
table("Task06","tamper","Tamper tests on the hybrid envelope",["case","expected","observed"],rows)
rows=[]; chunk=384-2*32-2
for n in [1_000,10_000,100_000,1_000_000,10_000_000]:
    blocks_=math.ceil(n/chunk); d=os.urandom(n)
    measured=""
    if n<=100_000:
        t=time.perf_counter(); out=[R.public_key().encrypt(d[i:i+chunk],OAEP) for i in range(0,n,chunk)]
        dec=b"".join(R.decrypt(c,OAEP) for c in out); measured=f"{(time.perf_counter()-t)*1000:.0f}"; assert dec==d
    t=time.perf_counter(); assert open_(seal(d))==d; ht=(time.perf_counter()-t)*1000
    e=seal(d); hsize=sum(map(len,e))
    rows.append([n,blocks_,blocks_*384,measured or "not run",2,hsize,f"{ht:.1f}"])
    log(f"{n} bytes: direct RSA {blocks_} encryptions, {blocks_*384} bytes, {measured or 'not run'} ms enc+dec | hybrid 1 wrap + 1 signature, {hsize} bytes, {ht:.1f} ms")
table("Task06","growth","Direct RSA vs hybrid",["file bytes","direct RSA ops","direct size","direct ms","hybrid public ops (send)","hybrid size","hybrid ms"],rows)
fig,ax=plt.subplots(figsize=(8,3.5)); ax.loglog([x[0] for x in rows],[x[1] for x in rows],"o-",label="direct RSA"); ax.loglog([x[0] for x in rows],[2]*len(rows),"s-",label="hybrid"); ax.set_xlabel("file bytes"); ax.set_ylabel("sender public-key operations"); ax.legend(); save(fig,"Task06","ops_graph.png")
def bb84(n,eve,seed):
    q=random.Random(seed); kept=errs=0
    for _ in range(n):
        bit,ab=q.getrandbits(1),q.getrandbits(1); v,basis=bit,ab
        if eve:
            eb=q.getrandbits(1); v=v if eb==basis else q.getrandbits(1); basis=eb
        bb=q.getrandbits(1); m=v if bb==basis else q.getrandbits(1)
        if bb==ab: kept+=1; errs+=m!=bit
    return kept, errs/kept
q=[]
for eve in (False,True):
    k,e=bb84(20000,eve,1); q.append(100*e); log(f"BB84 simulation eve={eve}: sifted bits {k}, error rate {100*e:.1f}%")
fig,ax=plt.subplots(figsize=(6,3)); ax.bar(["no eavesdropper","intercept-resend"],q,color=["#4a7","#c55"]); ax.set_ylabel("error rate %"); ax.set_title("BB84 (ideal simulation, no channel noise)"); save(fig,"Task06","bb84.png")
table("Task06","signatures","Signature schemes",["","RSA","DSA/DSS","ECDSA"],[["Hard problem","factoring","discrete log","elliptic-curve discrete log"],["Public key / signature (128-bit)","384 / 384 B","384 / 64 B","65 / 64 B"],["Randomness at signing","PSS salt","fresh secret k essential","fresh secret k essential"],["Faster operation","verify","sign","sign"],["Quantum (Shor)","broken","broken","broken"]],[.31,.23,.23,.23])
flow("Task06","signature_flow.png","Hash-then-sign",["Document","SHA-256 digest","Sign with\nprivate key","Send document\n+ signature","Receiver hashes\ndocument again","Verify with\npublic key","Accept or reject"])
flow("Task06","hybrid_flow.png","Hybrid envelope",["Random AES-256 key\nand nonce","AES-GCM encrypts\nlarge file","RSA-OAEP wraps\nAES key","RSA-PSS signs\nkey|nonce|ciphertext","Send envelope","Verify signature","Unwrap key","Decrypt and\ncheck GCM tag"])
