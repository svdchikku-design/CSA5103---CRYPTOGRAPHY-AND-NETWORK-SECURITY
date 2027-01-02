import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import json, hashlib, base64, struct, datetime as dt
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
log=Log("Task06"); NOW=dt.date(2027,1,2); OPS={"public":0,"symmetric":0}
fp=lambda pk:hashlib.sha256(pk).hexdigest()[:16]
PRIV={}
def enrol(store,who,start=-30,end=335,revoked=False,trusted=True):
    k=x25519.X25519PrivateKey.generate(); pk=k.public_key().public_bytes_raw(); PRIV[fp(pk)]=k
    rec={"public_key":base64.b64encode(pk).decode(),"not_before":str(NOW+dt.timedelta(start)),"not_after":str(NOW+dt.timedelta(end)),"revoked":revoked,"trust":"verified" if trusted else "unverified","fingerprint":fp(pk)}
    store.setdefault(who,[]).insert(0,rec); return rec
def state(store,who):
    if who not in store: return "missing",None
    r=store[who][0]
    if r["revoked"]: return "revoked",r
    if str(NOW)<r["not_before"]: return "not yet valid",r
    if str(NOW)>r["not_after"]: return "expired",r
    if r["trust"]!="verified": return "untrusted",r
    return "valid",r
def kek(z,eph,pk): return HKDF(hashes.SHA256(),32,None,b"wrap"+eph+pk).derive(z)
def encrypt(store,rcpts,msg):
    ok,skip=[],[]
    for w in rcpts:
        s,r=state(store,w); (ok.append((w,r)) if s=="valid" else skip.append((w,s)))
    if not ok: raise ValueError("no valid recipient: nothing sent")
    ks,nonce=AESGCM.generate_key(256),os.urandom(12); packets=[]
    for w,r in ok:
        pk=base64.b64decode(r["public_key"]); e=x25519.X25519PrivateKey.generate(); eph=e.public_key().public_bytes_raw()
        z=e.exchange(x25519.X25519PublicKey.from_public_bytes(pk)); OPS["public"]+=1
        packets.append(bytes.fromhex(r["fingerprint"])+eph+AESGCM(kek(z,eph,pk)).encrypt(bytes(12),ks,None))
    head=struct.pack(">I",len(packets))+b"".join(packets)
    ct=AESGCM(ks).encrypt(nonce,msg,head); OPS["symmetric"]+=1
    return head+nonce+ct,ok,skip
def decrypt(blob,priv):
    pk=priv.public_key().public_bytes_raw(); me=bytes.fromhex(fp(pk)); n=struct.unpack(">I",blob[:4])[0]
    for i in range(n):
        p=blob[4+88*i:92+88*i]
        if p[:8]==me:
            ks=AESGCM(kek(priv.exchange(x25519.X25519PublicKey.from_public_bytes(p[8:40])),p[8:40],pk)).decrypt(bytes(12),p[40:],None)
            h=4+88*n; return AESGCM(ks).decrypt(blob[h:h+12],blob[h+12:],blob[:h])
    raise ValueError("no key packet for this recipient")
store={}; msg=b"Newsletter: flu vaccination camp on 10 January."
for w,kw in [("alice",{}),("bob",{}),("carol",{"start":-400,"end":-5}),("dave",{"revoked":True}),("erin",{})]: enrol(store,w,**kw)
json.dump(store,open(os.path.join(outdir("Task06"),"keystore_public.json"),"w"),indent=2)
log("HAND-DERIVED EXPECTATION: alice, bob, erin can decrypt; carol (expired) and dave (revoked) cannot")
names=["alice","bob","carol","dave","erin"]; blob,ok,skip=encrypt(store,names,msg)
reason=", ".join(f"1 {s}" for _,s in skip)
log(f"Recipients valid: {len(ok)} | skipped: {len(skip)} ({reason})\nsucceeded: {[w for w,_ in ok]}\nskipped: {skip}\nfinal size {len(blob)} bytes | public-key operations {OPS['public']} | symmetric operations {OPS['symmetric']}")
rows=[]
for w in names:
    try: got=decrypt(blob,PRIV[store[w][0]["fingerprint"]])==msg; res="decrypted"
    except ValueError as e: res="cannot: "+str(e)
    exp="decrypts" if w in ("alice","bob","erin") else "cannot"
    rows.append([w,state(store,w)[0],exp,res]); log(f"  {w:6s} state={state(store,w)[0]:8s} expected {exp:8s} actual {res}")
table("Task06","validation","Hand result vs actual decryption",["recipient","key state","expected","actual"],rows,[.15,.15,.15,.55])
old_fp=store["bob"][0]["fingerprint"]; old=blob; enrol(store,"bob"); b2,_,_=encrypt(store,["bob"],msg)
log("ROLLOVER bob: new key decrypts new mail:",decrypt(b2,PRIV[store['bob'][0]['fingerprint']])==msg,"| old private key still reads old mail:",decrypt(old,PRIV[old_fp])==msg)
try: decrypt(b2,PRIV[old_fp]); log("old key reads new mail: True")
except ValueError: log("old key reads new mail: False")
store["bob"][0]["revoked"]=True
try: encrypt(store,["bob"],msg)
except ValueError as e: log("after revoking bob's new key:",e)
try: encrypt(store,["zara"],msg)
except ValueError as e: log("missing key:",e)
ten={}; 
for i in range(10): enrol(ten,f"u{i}",**({"end":-1,"start":-100} if i==3 else {"revoked":True} if i==7 else {}))
OPS.update(public=0,symmetric=0); _,ok,skip=encrypt(ten,list(ten),msg)
log(f"TEN-USER RUN: Recipients valid: {len(ok)} | skipped: {len(skip)} (1 expired, 1 revoked)\nPublic-key operations: {OPS['public']} | Symmetric operations: {OPS['symmetric']}")
rows=[]; big={}
for i in range(10000): enrol(big,f"r{i}")
for n in [1,10,100,1000,10000]:
    OPS.update(public=0,symmetric=0); t=time.perf_counter(); b,_,_=encrypt(big,[f"r{i}" for i in range(n)],msg); ms=(time.perf_counter()-t)*1000
    rows.append([n,OPS["public"],OPS["symmetric"],len(b),f"{ms:.1f}"]); log("n,public,symmetric,bytes,ms =",rows[-1])
table("Task06","growth","Cost growth",["recipients","public-key ops","symmetric ops","bytes","ms"],rows)
fig,ax=plt.subplots(figsize=(8,3.5)); ax.loglog([r[0] for r in rows],[r[3] for r in rows],"o-",label="message bytes"); ax.loglog([r[0] for r in rows],[r[1] for r in rows],"s-",label="public-key ops"); ax.set_xlabel("recipients"); ax.legend(); save(fig,"Task06","growth_graph.png")
log(f"200,000 subscribers would need 200000 wraps and about {88*200000/1e6:.1f} MB of key packets in one message")
flow("Task06","key_states.png","Key life cycle",["new\n(unverified)","verified:\nencrypt allowed","rollover:\nnew key active,\nold kept to read","expired:\nblocked","revoked:\nblocked"],5)
