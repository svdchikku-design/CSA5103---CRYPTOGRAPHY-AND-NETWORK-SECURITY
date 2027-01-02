import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import math, time
from common.attacks import *
log = Log("Task06")
pt=clean(clinical_note(2000,seed=11))
MONO="HOSPITALBCDEFGJKMNQRUVWXYZ"
# Caesar
c=caesar(pt,7); t=time.time(); k=break_caesar(c); log(f"CAESAR recovered shift={k} accuracy={accuracy(caesar(c,k,True),pt):.3f} time={time.time()-t:.3f}s")
# Mono
cm=mono(pt,MONO); t=time.time(); g=break_mono(cm); log(f"MONO hill-climb accuracy={accuracy(g,pt):.3f} time={time.time()-t:.1f}s"); log("  recovered:",g[:90])
# Vigenere
cv=vigenere(pt,"MEDICINE"); kas,nr=kasiski(cv); per=ioc_by_period(cv)
log("VIGENERE repeated trigram distances",nr); log("  Kasiski factor counts",kas)
log("  IoC by period",{m:round(v,3) for m,v in per.items()})
k=break_vigenere(cv); log(f"  key={k} accuracy={accuracy(vigenere(cv,k,True),pt):.3f}")
# Columnar
cc=columnar(pt,"CLINIC"); t=time.time(); ck,p=break_columnar(cc); log(f"COLUMNAR recovered order={ck} accuracy={accuracy(p,pt):.3f} time={time.time()-t:.1f}s")
# Hill known-plaintext on ID/dosage records
HK=[[7,2,3],[4,9,2],[1,5,8]]
known=clean("PATIENT ID PT20481 DIAGNOSIS TYPE2 DIABETES PRESCRIPTION AMOX 500MG",A36)
hc=hill(known,HK); K,trio,P,C=hill_kpa(known,hc)
log("HILL KPA blocks used",trio); log("  P",P); log("  C",C); log("  P^-1",inverse3(P)); log("  recovered K",K,"correct:",K==HK)
later=hill(clean("PT30977 METFORMIN 850MG NIGHT",A36),HK); log("  later intercept decrypts to",hill(later,K,True))
fig,ax=plt.subplots(figsize=(8,3.8)); ax.plot(list(per),list(per.values()),"o-"); ax.axhline(.066,ls="--",c="g",label="English ~0.066"); ax.axhline(.0385,ls="--",c="r",label="random 0.038")
ax.set_xlabel("trial key length"); ax.set_ylabel("average IoC"); ax.set_title("Index of coincidence peaks at key length 8"); ax.legend(); save(fig,"Task06","ioc_period.png")
fig,ax=plt.subplots(figsize=(8,3.5)); ax.bar([f for f,_ in kas],[v for _,v in kas],color="#c0504d"); ax.set_xlabel("factor"); ax.set_ylabel("distances divisible"); ax.set_title("Kasiski examination"); save(fig,"Task06","kasiski.png")
table_img("Task06","ranking.png","Resistance ranking (weakest first)",["Rank","Scheme","Attack","Needs"],[[1,"Caesar","Brute force / chi-square","a few dozen letters"],[2,"Columnar (6)","Try all 720 orders + bigrams","ciphertext only"],[3,"Monoalphabetic","Frequency + quadgram search","hundreds of letters"],[4,"Vigenere (8)","Kasiski, IoC, per-column shift","hundreds of letters"],[5,"Hill 3x3","Known plaintext, linear algebra","3 suitable blocks"]],[.08,.2,.42,.3])
