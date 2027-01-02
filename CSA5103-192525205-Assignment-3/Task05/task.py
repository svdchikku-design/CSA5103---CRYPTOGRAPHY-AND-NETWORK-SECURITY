import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *
from common.numth import *
import hashlib

import json, base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
log=Log("Task05")
def enc(k,obj): n=os.urandom(12); return n+AESGCM(k).encrypt(n,json.dumps(obj).encode(),None)
def dec(k,b): return json.loads(AESGCM(k).decrypt(b[:12],b[12:],None))
new=lambda:AESGCM.generate_key(256); b64=lambda b:base64.b64encode(b).decode(); ub=base64.b64decode
pw=lambda p,u:hashlib.pbkdf2_hmac("sha256",p.encode(),u.encode(),100000)
USERS={"asha":pw("monsoon123","asha")}; KTGS=new(); KSVC=new(); LIFE=600; SKEW=300
class KDC:
    up=True
    def AS(s,user,now):
        if not s.up: raise ConnectionError("KDC unavailable")
        k=new(); tgt=enc(KTGS,{"u":user,"k":b64(k),"exp":now+LIFE})
        return enc(USERS[user],{"k":b64(k),"srv":"tgs","exp":now+LIFE}),tgt
    def TGS(s,tgt,auth,svc,now):
        if not s.up: raise ConnectionError("KDC unavailable")
        t=dec(KTGS,tgt); a=dec(ub(t["k"]),auth)
        if now>t["exp"]: raise ValueError("TGT expired")
        if abs(now-a["ts"])>SKEW or a["u"]!=t["u"]: raise ValueError("bad authenticator")
        k=new(); return enc(ub(t["k"]),{"k":b64(k),"srv":svc,"exp":now+LIFE}), enc(KSVC,{"u":t["u"],"k":b64(k),"exp":now+LIFE})
class Service:
    def __init__(s,replay=True): s.cache=set(); s.replay=replay
    def accept(s,ticket,auth,now):
        try: t=dec(KSVC,ticket); a=dec(ub(t["k"]),auth)
        except Exception: return "REJECT ticket or authenticator cannot be decrypted",None
        if now>t["exp"]: return "REJECT ticket expired",None
        if a["u"]!=t["u"]: return "REJECT user mismatch",None
        if abs(now-a["ts"])>SKEW: return "REJECT clock skew too large",None
        if s.replay:
            tag=(a["u"],a["ts"],a["n"])
            if tag in s.cache: return "REJECT replayed authenticator",None
            s.cache.add(tag)
        return "ACCEPT "+t["u"], enc(ub(t["k"]),{"ts":a["ts"]+1})
def login(kdc,user,password,now):
    rep,tgt=kdc.AS(user,now); k1=ub(dec(pw(password,user),rep)["k"])
    rep2,st=kdc.TGS(tgt,enc(k1,{"u":user,"ts":now}),"records",now); k2=ub(dec(k1,rep2)["k"])
    return st,k2
auth=lambda k,ts:enc(k,{"u":"asha","ts":ts,"n":os.urandom(8).hex()})
kdc=KDC(); S=Service(); T=1000000
st,k2=login(kdc,"asha","monsoon123",T); a=auth(k2,T)
res,rep=S.accept(st,a,T); rows=[["normal login",res]]
rows.append(["mutual authentication (ts+1)","ACCEPT service proven" if dec(k2,rep)["ts"]==T+1 else "REJECT"])
rows.append(["replay, cache ON",S.accept(st,a,T+5)[0]])
U=Service(replay=False); U.accept(st,a,T); rows.append(["replay, cache OFF",U.accept(st,a,T+5)[0]])
rows.append(["replay after skew window, cache OFF",U.accept(st,a,T+SKEW+1)[0]])
rows.append(["expired ticket",S.accept(st,auth(k2,T+LIFE+1),T+LIFE+1)[0]])
rows.append(["client clock 10 minutes slow",S.accept(st,auth(k2,T-600),T)[0]])
rows.append(["stolen ticket, no session key",S.accept(st,auth(new(),T+1),T+1)[0]])
rows.append(["stolen ticket AND session key",S.accept(st,auth(k2,T+2),T+2)[0]])
try: login(kdc,"asha","wrong-password",T); rows.append(["wrong password","ACCEPT"])
except Exception: rows.append(["wrong password","REJECT cannot decrypt AS reply"])
kdc.up=False
try: login(kdc,"asha","monsoon123",T); rows.append(["KDC down, new login","ACCEPT"])
except ConnectionError as e: rows.append(["KDC down, new login",f"REJECT {e}"])
rows.append(["KDC down, ticket already held",S.accept(st,auth(k2,T+30),T+30)[0]])
kdc.up=True
rep,_=kdc.AS("asha",T); tries=0; found=None
for guess in ["password","123456","hospital","welcome1","monsoon123","admin"]:
    tries+=1
    try: dec(pw(guess,"asha"),rep); found=guess; break
    except Exception: pass
rows.append(["offline guessing on captured AS reply",f"test password found after {tries} guesses: {found}"])
for x in rows: log(f"{x[0]:38s} {x[1]}")
table("Task05","tests","Kerberos simulation results",["test","outcome"],rows,[.4,.6])
sequence("Task05","kerberos_flow.png","Kerberos message flow",["Client","AS","TGS","Service"],[(0,1,"1. user name"),(1,0,"2. {Kc,tgs}Kc + TGT={user,Kc,tgs,life}Ktgs"),(0,2,"3. TGT + {user,time}Kc,tgs + service name"),(2,0,"4. {Kc,s}Kc,tgs + Ticket={user,Kc,s,life}Ks"),(0,3,"5. Ticket + {user,time,nonce}Kc,s"),(3,0,"6. {time+1}Kc,s")])
