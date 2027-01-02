import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import random
from common.attacks import *
log=Log("Task07")
pt=clean(clinical_note(1500,seed=5)); MONO="HOSPITALBCDEFGJKMNQRUVWXYZ"
sub=mono(pt,MONO); tr=columnar(pt,"CLINIC"); prod=columnar(sub,"CLINIC")
data=[("plaintext",pt),("substitution",sub),("transposition",tr),("sub + transposition",prod)]
fig,ax=plt.subplots(2,2,figsize=(10,6))
for a,(n,s) in zip(ax.flat,data):
    a.bar(list(A26),[s.count(c)/len(s) for c in A26]); a.set_title(f"{n}  IoC={ioc(s):.3f}",fontsize=9); a.tick_params(labelsize=6); log(f"{n:20s} IoC={ioc(s):.4f} E%={100*s.count('E')/len(s):.1f} bigram score={bigram_score(s):.0f}")
fig.tight_layout(); save(fig,"Task07","product_histograms.png")
log("mono attack on substitution alone : accuracy %.3f"%accuracy(break_mono(sub),pt))
log("mono attack on product cipher     : accuracy %.3f"%accuracy(break_mono(prod),pt))
log("columnar attack on product cipher : accuracy %.3f"%accuracy(break_columnar(prod)[1],pt))
# Lab table, 24 rows of fixed width: ID(3) test(3) value(4) = 10 symbols
r=random.Random(4); tests=["HBA","GLU","CRE","URE","SOD","POT"]
rows=[f"P{i:02d}{r.choice(tests)}{r.randint(50,999):04d}" for i in range(1,25)]
KEY="LABTEST"; enc=lambda rs: columnar("".join(rs),KEY); dec=lambda c:[columnar(c,KEY,True)[i:i+10] for i in range(0,240,10)]
ct=enc(rows); assert dec(ct)==rows
plain_sum=lambda rs: sum(A36.index(c) for x in rs for c in x)%97
def weighted(rs): return sum((i+1)*sum((j+1)*A36.index(c) for j,c in enumerate(x)) for i,x in enumerate(rs))%97
base=(plain_sum(rows),weighted(rows))
changed=list(ct); p=next(i for i,c in enumerate(ct) if c.isdigit()); changed[p]=str((int(ct[p])+3)%10); changed="".join(changed)
swapped=rows.copy(); swapped[2],swapped[9]=swapped[9],swapped[2]
comp=rows.copy(); a=list(comp[4]); b=list(comp[7])
a[9]=str((int(a[9])+1)%10); b[9]=str((int(b[9])-1)%10); comp[4]="".join(a); comp[7]="".join(b)
cases=[("one cipher symbol changed",dec(changed)),("two rows swapped",swapped),("two values changed +1/-1",comp)]
res=[]
for n,t in cases:
    res.append([n,"no","YES" if plain_sum(t)!=base[0] else "no","YES" if weighted(t)!=base[1] else "no"])
forged=rows.copy(); forged[0]=forged[0][:6]+"0999"
res.append(["value forged, checksum recomputed","no","no","no"])
log("checksums original (plain,weighted)",base,"forged rows recomputed",(plain_sum(forged),weighted(forged)),"- attacker sends the new values and nobody can tell")
for x in res: log(" | ".join(x))
log("rows:",rows[:6],"...")
table_img("Task07","tamper_detection.png","Which check detects the change?",["Attack","Transposition alone","Plain sum mod 97","Weighted mod 97"],res,[.4,.2,.2,.2],{(i,j):("#d8efd3" if v=="YES" else "#f4b6b6") for i,x in enumerate(res) for j,v in enumerate(x) if j})
table_img("Task07","lab_table.png","Lab table used (24 rows)",["Patient","Test","Value"],[[x[:3],x[3:6],x[6:]] for x in rows])
