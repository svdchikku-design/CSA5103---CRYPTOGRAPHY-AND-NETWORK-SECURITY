import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

log = Log("Task04")
MONO="HOSPITALBCDEFGJKMNQRUVWXYZ"; VK="MEDICINE"; CK="CLINIC"; HK=[[7,2,3],[4,9,2],[1,5,8]]
msg=clean("Patient Arun needs amoxicillin twice daily")
log("message",msg,len(msg))
ex=[("Caesar k=3",caesar(msg,3),caesar(caesar(msg,3),3,True)),
    ("Monoalphabetic",mono(msg,MONO),mono(mono(msg,MONO),MONO,True)),
    ("Vigenere "+VK,vigenere(msg,VK),vigenere(vigenere(msg,VK),VK,True)),
    ("Columnar "+CK,columnar(msg,CK),columnar(columnar(msg,CK),CK,True))]
hm=clean("PT-20481 AMOX 500MG TWICE",A36); hc=hill(hm,HK)
ex.append(("Hill mod 36",hc,hill(hc,HK,True)))
for n,c,d in ex:
    log(f"{n}\n  cipher  {c}\n  decrypt {d}")
log("Hill plaintext (symbols outside A36 dropped):",hm,len(hm))
assert ex[-1][2].rstrip("X")==hm
assert all(d==msg for _,_,d in ex[:4])
table_img("Task04","worked_examples.png","Five schemes on scenario messages",["Scheme","Ciphertext"],[[n,c] for n,c,_ in ex],[.25,.75])
flow("Task04","cipher_pipeline.png","Encrypt and decrypt pipeline",{"a":(12,70,"Plaintext","#d8efd3"),"b":(38,70,"Normalise\n(A-Z or A-Z0-9)","#cfe0f5"),"c":(64,70,"Encrypt\nwith key","#fde7a9"),"d":(88,70,"Ciphertext","#f4b6b6"),"e":(88,25,"Public\nnetwork","#eee"),"f":(56,25,"Decrypt with\nsame key","#fde7a9"),"g":(20,25,"Plaintext","#d8efd3")},[("a","b",""),("b","c",""),("c","d",""),("d","e",""),("e","f",""),("f","g","")],h=4)
# column layout picture for the transposition key
n=len(CK); rows=[list(msg[i:i+n])+[""]*(n-len(msg[i:i+n])) for i in range(0,len(msg),n)]
order=column_order(CK)
table_img("Task04","columnar_grid.png",f"Columnar grid, key {CK} (read order in brackets)",[f"{c} ({order.index(i)+1})" for i,c in enumerate(CK)],rows)
