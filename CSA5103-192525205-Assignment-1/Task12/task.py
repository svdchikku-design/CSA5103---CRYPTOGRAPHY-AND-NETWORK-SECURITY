import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import random, math
from common.attacks import *
log=Log("Task12"); r=random.Random(12)
HDR="PATIENTIDDIAGNOSISPRESCRIPTION"; KEY="MEDICINE"
bodies=[clean(clinical_note(220,seed=100+i))[:220] for i in range(200)]
msgs=[HDR+b for b in bodies]
old=[vigenere(m,KEY) for m in msgs]
rec="".join(A26[(A26.index(c)-A26.index(p))%26] for c,p in zip(old[0],HDR))
k=next(rec[:n] for n in range(1,len(rec)) if all(rec[i]==rec[i%n] for i in range(len(rec))))
a1=sum(accuracy(vigenere(c,k,True),m)>.99 for c,m in zip(old,msgs))
log("ORIGINAL: header crib gives key stream",rec,"-> key",k,f"; messages opened {a1}/200")
pooled="".join(A26[break_caesar("".join(c[i::8] for c in old))] for i in range(8))
log("ORIGINAL: pooled frequency attack (no crib) key =",pooled)
# redesign: fresh key pair per message from a printed per-clinic sheet, no fixed header, random null padding
def newkeys(): return "".join(r.choice(A26) for _ in range(20)), "".join(r.sample(A26,9))
def seal(body,keys):
    vk,ck=keys; lead=r.randint(5,25)
    framed=A26[lead]+"".join(r.choice(A26) for _ in range(lead))+body+"".join(r.choice(A26) for _ in range(r.randint(0,30)))
    return columnar(vigenere(framed,vk),ck)
def open_(c,keys):
    f=vigenere(columnar(c,keys[1],True),keys[0],True); n=A26.index(f[0]); return f[1+n:]
sheet=[newkeys() for _ in range(200)]
new=[seal(b,s) for b,s in zip(bodies,sheet)]
log("REDESIGN: all 200 decrypt correctly:",all(open_(c,s).startswith(b) for c,s,b in zip(new,sheet,bodies)))
rec2="".join(A26[(A26.index(c)-A26.index(p))%26] for c,p in zip(new[0],HDR))
a2=sum(accuracy(vigenere(c,rec2[:20],True),b)>.9 for c,b in zip(new,bodies))
log("REDESIGN: same header crib yields",rec2,f"; messages opened {a2}/200")
pooled2="".join(A26[break_caesar("".join("".join(c[i::20]) for c in new))] for i in range(20))
a3=sum(accuracy(vigenere(c,pooled2,True),b)>.9 for c,b in zip(new,bodies))
log("REDESIGN: pooled frequency attack key =",pooled2,f"; messages opened {a3}/200")
log("REDESIGN: insider holding the clinic's key sheet opens 200/200 of THAT clinic (not prevented)")
bits=20*math.log2(26)+math.log2(math.factorial(9)); log(f"nominal key space per message: 26^20 x 9! = {bits:.1f} bits (old: {8*math.log2(26):.1f} bits)")
rows=[["Messages opened by header crib",f"{a1}/200",f"{a2}/200"],["Messages opened by pooled statistics","200/200" if pooled==KEY else "see log",f"{a3}/200"],["Messages per key","200","1"],["Nominal key bits","37.6",f"{bits:.1f}"],["Insider with key sheet","reads all","reads own clinic"],["Detects tampering","no","no"]]
table_img("Task12","before_after.png","Original vs redesigned",["Measure","Original","Redesign"],rows,[.5,.25,.25])
flow("Task12","redesign.png","Redesigned flow",{"a":(12,70,"Clinic key sheet\n(new line per msg)","#cfe0f5"),"b":(40,70,"Random lead\n+ body + nulls","#d8efd3"),"c":(68,70,"Vigenere(20)\nthen columnar(9)","#fde7a9"),"d":(88,35,"Encrypt first,\nthen LSB embed","#eee"),"e":(52,18,"Hospital: extract,\ndecrypt, strip","#fde7a9"),"f":(15,18,"Cross off key line\nlog + rotate","#f4b6b6")},[("a","b",""),("b","c",""),("c","d",""),("d","e",""),("e","f","")],h=4.2)
