import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *
from common.numth import *
import hashlib

import statistics
log=Log("Task01"); r=random.Random(1)
def toy(m):                      # XOR-fold into 32 bits (deliberately weak)
    out=bytearray(4)
    for i,b in enumerate(m): out[i%4]^=b
    return bytes(out)
sha=lambda m:hashlib.sha256(m).digest()
diff=lambda a,b:bin(int.from_bytes(a,"big")^int.from_bytes(b,"big")).count("1")
log("predicted: SHA-256 changes 128 bits on average (sd 8); XOR-fold changes exactly 1 bit")
rows=[];dist=[]
for size in [8,64,1024,8192]:
    T=2000; ds=[];dt=[]
    for _ in range(T):
        m=bytearray(r.randbytes(size)); m2=bytearray(m); i=r.randrange(size*8); m2[i//8]^=1<<(i%8)
        ds.append(diff(sha(m),sha(m2))); dt.append(diff(toy(m),toy(m2)))
    rows.append([size,T,f"{statistics.mean(ds):.2f}",f"{statistics.pstdev(ds):.2f}",f"{statistics.mean(dt):.2f}",f"{100*statistics.mean(dt)/32:.1f}%"]); dist+=ds
    log(f"{size} bytes: SHA-256 mean {rows[-1][2]} sd {rows[-1][3]} | toy mean {rows[-1][4]} of 32")
table("Task01","avalanche","Bits changed after a one-bit input flip",["message bytes","trials","SHA-256 mean","SHA-256 sd","toy mean","toy share"],rows)
fig,ax=plt.subplots(figsize=(8,3.5)); ax.hist(dist,bins=range(95,162),density=True,label="observed")
ax.plot(range(95,161),[math.comb(256,x)/2**256 for x in range(95,161)],"r",label="Binomial(256, 1/2)"); ax.set_xlabel("changed bits"); ax.legend(); save(fig,"Task01","avalanche_hist.png")
a=b"dose=05mg pump=A1"; b=bytearray(a); b[0:4],b[4:8]=a[4:8],a[0:4]
log("similar messages: swap two 4-byte groups -> toy collision:",toy(a)==toy(bytes(b)),a,bytes(b))
log("toy second pre-image: append 8 zero bytes:",toy(a)==toy(a+bytes(8)))
rows=[];means=[]
for k in [16,20,24,28,32]:
    counts=[]
    for run in range(20):
        seen=set(); n=0; salt=r.randbytes(8)
        while True:
            n+=1; d=int.from_bytes(sha(salt+n.to_bytes(8,"big")),"big")>>(256-k)
            if d in seen: break
            seen.add(d)
        counts.append(n)
    th=math.sqrt(math.pi/2*2**k); m=statistics.mean(counts); means.append(m)
    rows.append([k,20,min(counts),f"{m:.0f}",max(counts),2**(k//2),f"{th:.0f}",2**k]); log(f"k={k}: runs {counts[:8]}... mean {m:.0f}; theory {th:.0f}")
table("Task01","collisions","Hashes computed before the first collision",["k","runs","min","mean","max","2^(k/2)","1.25 x 2^(k/2)","2^k"],rows)
ks=[16,20,24,28,32]; fig,ax=plt.subplots(figsize=(8,3.5)); ax.semilogy(ks,means,"o-",label="observed mean"); ax.semilogy(ks,[math.sqrt(math.pi/2*2**k) for k in ks],"--",label="sqrt(pi/2 * 2^k)"); ax.semilogy(ks,[2**k for k in ks],":",label="2^k"); ax.set_xlabel("digest bits k"); ax.set_ylabel("hashes"); ax.legend(); save(fig,"Task01","birthday.png")
