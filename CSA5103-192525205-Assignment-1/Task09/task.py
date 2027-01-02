import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import time, statistics, random
from common.attacks import *
log=Log("Task09")
MONO="HOSPITALBCDEFGJKMNQRUVWXYZ"; HK=[[7,2,3],[4,9,2],[1,5,8]]
S={"caesar":(lambda t:caesar(t,3),lambda t:caesar(t,3,True)),"mono":(lambda t:mono(t,MONO),lambda t:mono(t,MONO,True)),
"vigenere":(lambda t:vigenere(t,"MEDICINE"),lambda t:vigenere(t,"MEDICINE",True)),"columnar":(lambda t:columnar(t,"CLINIC"),lambda t:columnar(t,"CLINIC",True)),
"hill36":(lambda t:hill(t,HK),lambda t:hill(t,HK,True))}
passed=total=0
r=random.Random(1)
edge=["","A","AB","ABC","ABCD","PATIENTID","Z"*101]+["".join(r.choice(A26) for _ in range(r.randint(1,300))) for _ in range(200)]
for n,(e,d) in S.items():
    ok=0
    for m in edge:
        back=d(e(m)); total+=1
        good = back==(m+"X"*(-len(m)%3) if n=="hill36" else m); ok+=good; passed+=good
    log(f"{n:9s} round trip {ok}/{len(edge)}")
m=clean("PT-20481 AMOX 500MG, twice!",A36); log("digits/punctuation:",m,"->",hill(m,HK),"->",hill(hill(m,HK),HK,True))
for label,fn in [("mono bad key",lambda:mono("A","AAAA")),("vigenere empty key",lambda:vigenere("A","")),("hill singular key",lambda:hill("ABC",[[2,0,0],[0,1,0],[0,0,1]])),("columnar 1 column",lambda:columnar("ABC","A"))]:
    total+=1
    try: fn(); log(label,": NOT rejected")
    except ValueError as ex: passed+=1; log(label,": rejected -",ex)
log(f"TOTAL {passed}/{total} checks passed")
base=clean(clinical_note(100000,seed=3)); rows=[]; T={}
for size in [100,1000,10000,100000]:
    t=base[:size]
    for n,(e,d) in S.items():
        te=[];td=[]
        for _ in range(5):
            a=time.perf_counter(); c=e(t); b=time.perf_counter(); p=d(c); z=time.perf_counter(); te.append(b-a); td.append(z-b)
        assert p[:size]==t
        T.setdefault(n,[]).append((size,statistics.median(te)*1000,statistics.median(td)*1000))
for n,v in T.items():
    for s,a,b in v: rows.append([n,s,f"{a:.3f}",f"{b:.3f}"]); log(f"{n} size={s} enc={a:.3f}ms dec={b:.3f}ms")
fig,ax=plt.subplots(figsize=(8,4))
for n,v in T.items(): ax.loglog([a[0] for a in v],[a[1] for a in v],"o-",label=n)
ax.set_xlabel("characters"); ax.set_ylabel("encryption time (ms)"); ax.legend(); ax.set_title("Median of 5 runs"); save(fig,"Task09","timing.png")
table_img("Task09","timing_table.png","Timing (ms)",["Scheme","Characters","Encrypt","Decrypt"],rows)
