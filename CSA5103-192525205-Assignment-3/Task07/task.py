import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *
from common.numth import *
import hashlib

import json
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives import hashes
log=Log("Task07"); r=random.Random(7)
def keys(): return ec.generate_private_key(ec.SECP384R1()), mldsa.MLDSA65PrivateKey.generate()
def pubs(k): return k[0].public_key(), k[1].public_key()
def both_sign(k,d): return k[0].sign(d,ec.ECDSA(hashes.SHA384())), k[1].sign(d)
def both_ok(pk,sig,d):
    pk[0].verify(sig[0],d,ec.ECDSA(hashes.SHA384())); pk[1].verify(sig[1],d)
ROOT=keys(); REL=keys(); BAD=keys()
def statement(kid,k,nb,na,signer=ROOT):
    raw=(kid+f"|{nb}|{na}|").encode()+k[1].public_key().public_bytes_raw()+str(k[0].public_key().public_numbers()).encode()
    return {"id":kid,"nb":nb,"na":na,"pk":pubs(k),"raw":raw,"sig":both_sign(signer,raw)}
def revlist(seq,ids):
    raw=json.dumps([seq,ids]).encode(); return {"seq":seq,"ids":ids,"raw":raw,"sig":both_sign(ROOT,raw)}
def package(image,version,k=REL,cert=None,model="PUMP-X2",minv=0):
    cert=cert or statement("rel-2027",k,20270101,20281231)
    man=json.dumps({"model":model,"version":version,"size":len(image),"sha384":hashlib.sha384(image).hexdigest(),"built":20270102,"key":cert["id"]},sort_keys=True).encode()
    return {"image":image,"manifest":man,"sig":both_sign(k,man),"cert":cert}
class Pump:
    def __init__(s): s.model="PUMP-X2"; s.version=5; s.time_floor=20270101; s.rseq=0; s.revoked=[]
    def load_revocations(s,rl):
        both_ok(pubs(ROOT),rl["sig"],rl["raw"])
        seq,ids=json.loads(rl["raw"])
        if seq<=s.rseq: return False
        s.rseq,s.revoked=seq,ids; return True
    def verify(s,pk,clock):
        s.cost={"hash":0,"sig":0}
        c=pk["cert"]
        try: both_ok(pubs(ROOT),c["sig"],c["raw"]); s.cost["sig"]+=2
        except Exception: return "REJECT release certificate not signed by root"
        now=max(clock,s.time_floor)                      # never trust a clock that went backwards
        if c["id"] in s.revoked: return "REJECT signing key revoked"
        if not c["nb"]<=now<=c["na"]: return "REJECT certificate outside validity"
        try: both_ok(c["pk"],pk["sig"],pk["manifest"]); s.cost["sig"]+=2
        except Exception: return "REJECT manifest signature invalid"
        m=json.loads(pk["manifest"])
        if m["model"]!=s.model: return "REJECT wrong device model"
        if m["version"]<=s.version: return "REJECT rollback or same version"
        s.cost["hash"]+=1
        if len(pk["image"])!=m["size"] or hashlib.sha384(pk["image"]).hexdigest()!=m["sha384"]: return "REJECT image does not match manifest"
        s.version=m["version"]; s.time_floor=max(s.time_floor,m["built"]); return "ACCEPT and install"
img=r.randbytes(2_000_000); bad=bytearray(img); bad[1000]^=1; bad=bytes(bad)
good=package(img,6)
def sigflip(p):
    s=bytearray(p["sig"][1]); s[10]^=1; return dict(p,sig=(p["sig"][0],bytes(s)))
exp=statement("rel-old",REL,20240101,20251231)
cases=[("valid update v6",good,20270110,None),("modified image",dict(good,image=bad),20270110,None),("modified signature",sigflip(good),20270110,None),
 ("replayed older v4",package(img,4),20270110,None),("expired certificate",package(img,6,cert=exp),20270110,None),("revoked key",good,20270110,revlist(1,["rel-2027"])),
 ("attacker's own key",package(bad,7,BAD,statement("rel-2027",BAD,20270101,20281231,signer=BAD)),20270110,None),("wrong device model",package(img,6,model="PUMP-Z9"),20270110,None),
 ("clock reset to 2000",good,20000101,None),("clock far in future",good,20400101,None)]
def baseline(image,digest): return "ACCEPT" if hashlib.sha256(image).hexdigest()==digest else "REJECT"
base={"valid update v6":(img,img),"modified image":(bad,bad),"replayed older v4":(img,img),"attacker's own key":(bad,bad),"wrong device model":(img,img),"expired certificate":(img,img),"revoked key":(img,img)}
rows=[]
for n,p,clk,rl in cases:
    P=Pump()
    if rl: P.load_revocations(rl)
    t=time.perf_counter(); res=P.verify(p,clk); ms=(time.perf_counter()-t)*1000
    b=baseline(base[n][0],hashlib.sha256(base[n][1]).hexdigest()) if n in base else "not applicable"
    rows.append([n,b,res,P.cost["sig"],P.cost["hash"],f"{ms:.1f}"]); log(f"{n:22s} baseline={b:14s} design={res} (sig checks {P.cost['sig']}, hashes {P.cost['hash']}, {ms:.1f} ms)")
table("Task07","results","Baseline (bare SHA-256) vs final design",["case","baseline","final design","sig checks","image hashes","ms"],rows,[.2,.13,.43,.08,.09,.07])
P=Pump(); P.load_revocations(revlist(2,["rel-2027"])); log("old revocation list replayed is ignored:",not P.load_revocations(revlist(1,[])),"| still revoked:",P.verify(good,20270110))
meta=len(good["manifest"])+sum(map(len,good["sig"]))+len(good["cert"]["raw"])+sum(map(len,good["cert"]["sig"]))
log("added metadata bytes:",meta)
# pump -> hospital server authentication (challenge-response)
PK=ec.generate_private_key(ec.SECP384R1()); nonce=os.urandom(32); msg=b"server.hospital.test|pump-0042|"+nonce
sg=PK.sign(msg,ec.ECDSA(hashes.SHA384()))
def chk(m):
    try: PK.public_key().verify(sg,m,ec.ECDSA(hashes.SHA384())); return "ACCEPT"
    except Exception: return "REJECT"
log("pump authentication:",chk(msg),"| replayed answer to a new nonce:",chk(msg[:-32]+os.urandom(32)))
sequence("Task07","update_flow.png","Firmware update flow",["Build server + HSM","Hospital server","Infusion pump"],[(0,0,"manifest = model, version, size, SHA-384"),(0,0,"sign with ECDSA P-384 and ML-DSA-65"),(0,1,"image, manifest, signatures, release certificate"),(1,2,"deliver (network or USB)"),(2,2,"verify certificate with built-in root keys"),(2,2,"revocation, validity, signatures, model, version"),(2,2,"check hash, install, advance counter"),(2,1,"signed install report")])
flow("Task07","verify_logic.png","Pump verification (any failure: keep old firmware)",["Release certificate\nsigned by root?","Key revoked?\nDates valid?","Both signatures\nvalid?","Right model?","Version newer?","Image hash\nmatches?","Install and\nadvance counter"])
