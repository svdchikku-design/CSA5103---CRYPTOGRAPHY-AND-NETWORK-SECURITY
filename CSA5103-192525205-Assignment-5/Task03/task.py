import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import struct, hmac, hashlib, socket
from esp import *
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
log=Log("Task03")
ida,idb=ed25519.Ed25519PrivateKey.generate(),ed25519.Ed25519PrivateKey.generate()
def establish(spi):
    """IKE-like (not real IKEv2): signed ephemeral X25519, then HKDF."""
    a,b=x25519.X25519PrivateKey.generate(),x25519.X25519PrivateKey.generate()
    A,B=a.public_key().public_bytes_raw(),b.public_key().public_bytes_raw()
    ida.public_key().verify(ida.sign(A+B),A+B); idb.public_key().verify(idb.sign(B+A),B+A)
    def km(z): return HKDF(hashes.SHA256(),36,None,b"child-sa"+struct.pack(">I",spi)).derive(z)
    k=km(a.exchange(b.public_key())); assert k==km(b.exchange(a.public_key()))
    return (SA(spi,k[:32],k[32:],"203.0.113.1","198.51.100.1"),SA(spi,k[:32],k[32:],"203.0.113.1","198.51.100.1"))
tx,rx=establish(0x1001); sad={0x1001:rx}; events=[]
log(f"SA: spi=0x{tx.spi:08x} mode=tunnel cipher=AES-256-GCM window={W} peers {tx.src} -> {tx.dst} (keys derived, not printed)")
inner=lambda i:ipv4("10.1.0.5","10.2.0.9",17,f"vital-reading #{i:03d} HR=72".encode())
pkts={i:send(tx,inner(i)) for i in range(1,101)}
log("\nSTAGE A: normal protection")
for i in range(1,6):
    out=receive(sad,pkts[i],events); log(events[-1]); log("   decapsulated:",socket.inet_ntoa(out[12:16]),"->",socket.inet_ntoa(out[16:20]),out[20:].decode())
held={50,68,69,84}
for i in range(6,101):
    if i not in held: receive(sad,pkts[i],events)
log("state after stream: highest",rx.highest,"window",f"{rx.bitmap:032b}")
log("\nSTAGE B: predictions recorded before execution (W = 32, highest = 100)")
mod=bytearray(pkts[100]); mod[24:28]=struct.pack(">I",101)
tests=[("exact replay of 100",pkts[100],"DROP"),("delayed W/2: seq 84 (d=16)",pkts[84],"ACCEPT"),("window edge: seq 69 (d=31)",pkts[69],"ACCEPT"),("just outside: seq 68 (d=32)",pkts[68],"DROP"),("far delayed: seq 50 (d=50)",pkts[50],"DROP"),("replay with sequence changed to 101",bytes(mod),"DROP"),("seq 84 again",pkts[84],"DROP")]
rows=[]
for n,p,pred in tests:
    h=rx.highest; out=receive(sad,p,events); got="ACCEPT" if out else "DROP"
    rows.append([n,pred,got,events[-1].split(" window=")[0].replace("spi=0x00001001 ","")]); log(f"[{n}] predicted {pred} | got {got} | {events[-1][:100]}")
table("Task03","replay","Replay and reordering",["test","predicted","observed","log reason"],rows,[.3,.1,.1,.5])
log("\nSTAGE C: tamper and misconfiguration")
t=send(tx,inner(101)); bad=bytearray(t); bad[-20]^=1
r1=receive(sad,bytes(bad),events); log(events[-1],"| response to sender:",r1)
u=bytearray(send(tx,inner(102))); u[20:24]=struct.pack(">I",0x9999); r2=receive(sad,bytes(u),events); log(events[-1],"| response to sender:",r2)
tx.seq=SEQ_MAX-1; log("last sequence number used:",receive(sad,send(tx,inner(103)),events) is not None)
try: send(tx,inner(104))
except OverflowError as e:
    log("SENDER:",e); tx2,rx2=establish(0x1002); sad[0x1002]=rx2; del sad[0x1001]
    receive(sad,send(tx2,inner(104)),events); log("after rekey:",events[-1][:60])
    receive(sad,pkts[100],events); log("old SA packet:",events[-1])
open(os.path.join(outdir("Task03"),"events.log"),"w").write("\n".join(events)+"\n")
with open(os.path.join(outdir("Task03"),"esp_simulated.pcap"),"wb") as f:
    f.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,65535,101))
    for i in range(1,11): f.write(struct.pack("<IIII",i,0,len(pkts[i]),len(pkts[i]))+pkts[i])
log("\nfirst packet on the wire (hex):",pkts[1].hex()[:96],"...")
log("\nSTAGE D: AH vs ESP behind NAT")
def ah_icv(pkt,key):
    b=bytearray(pkt); b[1]=0; b[6:8]=b"\0\0"; b[8]=0; b[10:12]=b"\0\0"   # mutable fields zeroed
    return hmac.new(key,bytes(b),hashlib.sha256).digest()[:16]
k=os.urandom(32); orig=ipv4("10.1.0.5","198.51.100.1",51,b"protected-data"); icv=ah_icv(orig,k)
natted=ipv4("203.0.113.77","198.51.100.1",51,b"protected-data"); hop=ipv4("10.1.0.5","198.51.100.1",51,b"protected-data",ttl=61)
log("AH verify after TTL change:",hmac.compare_digest(ah_icv(hop,k),icv)); log("AH verify after NAT source rewrite:",hmac.compare_digest(ah_icv(natted,k),icv))
tx3,rx3=establish(0x1003); p=send(tx3,inner(1)); n2=ipv4("203.0.113.77","198.51.100.1",50,p[20:])
log("ESP verify after NAT source rewrite:",receive({0x1003:rx3},n2,[]) is not None)
cov=[["original IP header","visible, not authenticated","encrypted + authenticated (inner)","authenticated except mutable fields"],["new outer IP header","none","visible, not authenticated","none in transport mode"],["ESP/AH header (SPI, seq)","authenticated","authenticated","authenticated"],["TCP/UDP header","encrypted + authenticated","encrypted + authenticated","visible, authenticated"],["application data","encrypted + authenticated","encrypted + authenticated","visible, authenticated"],["ICV","is the tag","is the tag","is the tag"]]
table("Task03","coverage","Protection coverage",["part","ESP transport","ESP tunnel","AH transport"],cov,[.22,.25,.28,.25])
sequence("Task03","tunnel.png","Tunnel-mode path",["Host 10.1.0.5","Gateway A","Gateway B","Host 10.2.0.9"],[(0,1,"inner IP packet"),(1,2,"outer IP | SPI | seq | encrypted inner | ICV"),(2,2,"SPI lookup, ICV, replay, decrypt"),(2,3,"inner IP packet")])
sequence("Task03","ike.png","SA establishment (IKE role)",["Gateway A","Gateway B"],[(0,1,"propose algorithms + DH share"),(1,0,"choose + DH share"),(0,1,"identity + signature (protected)"),(1,0,"identity + signature; child SA keys"),(0,1,"rekey before limits (new SPI)")])
