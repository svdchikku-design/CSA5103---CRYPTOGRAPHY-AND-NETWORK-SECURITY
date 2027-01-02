import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import random
from common.attacks import *
log=Log("Task10")
MONO="HOSPITALBCDEFGJKMNQRUVWXYZ"
pt=clean(clinical_note(3000,seed=21))
data={"plaintext":pt,"caesar":caesar(pt,3),"mono":mono(pt,MONO),"vigenere":vigenere(pt,"MEDICINE"),"columnar":columnar(pt,"CLINIC"),"hill36":hill(pt,[[7,2,3],[4,9,2],[1,5,8]])}
fig,ax=plt.subplots(3,2,figsize=(10,8))
for a,(n,s) in zip(ax.flat,data.items()):
    al=A36 if n=="hill36" else A26; a.bar(list(al),[s.count(c)/len(s) for c in al]); a.set_title(n); a.tick_params(labelsize=5)
    log(f"{n:9s} IoC={ioc(s):.4f}")
fig.tight_layout(); save(fig,"Task10","histograms.png")
fig,ax=plt.subplots(figsize=(8,3.5)); ax.bar(list(data),[ioc(s) for s in data.values()]); ax.set_title("Index of coincidence"); save(fig,"Task10","ioc.png")
lengths=[40,80,160,320,640,1280]; N=20; res={"caesar":[],"columnar":[],"mono":[],"vigenere":[]}
corpus=clean(clinical_note(60000,seed=99))
for L in lengths:
    r=random.Random(L); cnt=dict.fromkeys(res,0)
    for t in range(N):
        s=r.randrange(0,len(corpus)-L); m=corpus[s:s+L]
        k=r.randrange(1,26); cnt["caesar"]+=break_caesar(caesar(m,k))==k
        ck="".join(r.sample(A26,6)); cnt["columnar"]+=accuracy(break_columnar(columnar(m,ck),6)[1],m)>=.9
        mk="".join(r.sample(A26,26)); cnt["mono"]+=accuracy(break_mono(mono(m,mk),restarts=5,seed=t,patience=800),m)>=.9
        vk="".join(r.choice(A26) for _ in range(8)); cv=vigenere(m,vk); cnt["vigenere"]+=accuracy(vigenere(cv,break_vigenere(cv),True),m)>=.9
    for n in res: res[n].append(100*cnt[n]/N)
    log("length",L,{n:res[n][-1] for n in res})
fig,ax=plt.subplots(figsize=(8,4))
for n,v in res.items(): ax.plot(lengths,v,"o-",label=n)
ax.set_xscale("log",base=2); ax.set_xticks(lengths,lengths); ax.set_xlabel("ciphertext length"); ax.set_ylabel("success % (20 trials, >=90% recovered)"); ax.legend(); save(fig,"Task10","attack_success.png")
table_img("Task10","success_table.png","Attack success (%)",["Length"]+list(res),[[L]+[f"{res[n][i]:.0f}" for n in res] for i,L in enumerate(lengths)])
