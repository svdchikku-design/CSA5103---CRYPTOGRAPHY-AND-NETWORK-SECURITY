import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import subprocess, base64, shutil
from common.pgp import *
log=Log("Task01"); H=os.path.dirname(os.path.abspath(__file__)); W=H+"/work"; shutil.rmtree(W,ignore_errors=True); os.makedirs(W)
def cli(*a, show=True):
    p=subprocess.run([sys.executable,H+"/mailtool.py",*a],capture_output=True,text=True)
    if show: log("$ mailtool.py",*[x.replace(H+"/","") for x in a]); log((p.stdout+p.stderr).rstrip()); log("exit status",p.returncode)
    return p
names=["alice","bob","r2","r3","r4","r5","mallory"]
for n in names: cli("keygen",n,show=False)
note=("Patient P-2041: continue metformin 500 mg twice daily. Review HbA1c in 3 months. "*12).encode()
open(W+"/m.txt","wb").write(note)
cli("send","-s","alice","-r","bob",W+"/m.txt",W+"/m.asc"); cli("receive","-u","bob","-t","alice",W+"/m.asc")
from mailtool import priv,pub
tr={}; text=protect(note,priv("alice"),[pub("bob")],tr); head,packets,nonce,ct=tr["parts"]
log("\nLABELLED VIEW (hex, first bytes of each part)")
for lab,v in [("magic + recipient count",head),("recipient key id",packets[:8]),("RSA-OAEP wrapped session key",packets[8:]),("GCM nonce",nonce),("ciphertext of compressed (signer id | signature | message)",ct[:-16]),("GCM tag",ct[-16:])]:
    log(f"  {lab:58s} {len(v):5d} B  {v[:16].hex()}")
log("  base64 begins:",text[:64].decode())
table("Task01","sizes","Component sizes (bytes)",["component","bytes"],[[k,tr[k]] for k in ["plain","signature","before_compress","after_compress","key_packets","ciphertext","binary","base64"]],[.5,.3])
table("Task01","keys_used","Which key does what",["step","key used"],[["sign","sender private key"],["compress","none"],["encrypt body","fresh AES-256 session key"],["wrap session key","each recipient public key"],["unwrap","that recipient private key"],["verify","sender public key from validated ring"]],[.4,.6])
# requirement change: predictions first
log("\nPREDICTIONS: each extra recipient adds 392 bytes and 1 public-key operation; symmetric ops stay 1;\n a 10x message raises the size much less than 10x here because repeated text compresses; recipients change the number of public-key operations, message size does not change it")
rnd=base64.b64encode(os.urandom(700))[:len(note)]
cases=[("1 recipient",note,["bob"]),("5 recipients",note,["bob","r2","r3","r4","r5"]),("10x repeated text",note*10,["bob"]),("random text",rnd,["bob"]),("10x random text",base64.b64encode(os.urandom(7500))[:10*len(note)],["bob"])]
rows=[]
for lab,m,rc in cases:
    t={}; dts=[]
    for _ in range(5):
        a=time.perf_counter(); out=protect(m,priv("alice"),[pub(x) for x in rc],t); dts.append(time.perf_counter()-a)
    assert all(unprotect(out,priv(x),{key_id(pub("alice")):("alice",pub("alice"))})[0]==m for x in rc)
    rows.append([lab,t["plain"],t["after_compress"],t["binary"],t["base64"],t["public_ops"],t["symmetric_ops"],f"{sorted(dts)[2]*1000:.2f}"]); log(rows[-1])
table("Task01","requirement_change","Measured results",["case","plain","compressed","binary","base64","public ops","sym ops","send ms"],rows,[.22,.1,.13,.1,.1,.12,.1,.1])
# boundary and tamper tests
blob=bytearray(base64.b64decode(open(W+"/m.asc","rb").read()))
bad=bytearray(blob); bad[-40]^=1; open(W+"/t.asc","wb").write(base64.b64encode(bad))
open(W+"/e.txt","wb").write(b""); 
log("\nBOUNDARY AND TAMPER CASES")
cli("receive","-u","bob","-t","alice",W+"/t.asc")
cli("receive","-u","mallory","-t","alice",W+"/m.asc")
cli("send","-s","mallory","-r","bob",W+"/m.txt",W+"/f.asc",show=False); cli("receive","-u","bob","-t","alice",W+"/f.asc")
cli("send","-s","alice","-r","bob",W+"/e.txt",W+"/e.asc",show=False); cli("receive","-u","bob","-t","alice",W+"/e.asc")
open(W+"/g.asc","wb").write(b"!!not base64!!"); cli("receive","-u","bob","-t","alice",W+"/g.asc")
flow("Task01","pipeline.png","Secure mail engine",["Sign (RSA-PSS)","Compress (zlib)","Encrypt once\nAES-256-GCM","Wrap key per\nrecipient (OAEP)","Base64","Receiver: decode,\nfind own packet","Decrypt, check tag,\nlimit size","Check signer trust\nand signature"])
fig,ax=plt.subplots(figsize=(8,3.5)); ax.bar([r[0] for r in rows],[r[4] for r in rows]); ax.set_ylabel("base64 bytes"); ax.tick_params(axis="x",labelsize=8); save(fig,"Task01","size_graph.png")
shutil.rmtree(W)
