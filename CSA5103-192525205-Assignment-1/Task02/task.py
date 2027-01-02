import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

log = Log("Task02")
G = ["Confidentiality","Integrity","Availability","Authentication","Non-repudiation"]
F = {"Record upload":[3,3,2,3,1], "Prescription transmission":[2,3,3,3,3], "Specialist consultation":[3,3,2,3,2]}
C = ["Weak","No","No","No","No"]
rows = [[f]+[{3:"High",2:"Medium",1:"Low"}[v] for v in p] for f,p in F.items()] + [["Classical cipher gives"]+C]
col = {(i,j+1):{"High":"#f4b6b6","Medium":"#fde7a9","Low":"#d8efd3","Weak":"#fde7a9","No":"#f4b6b6"}[rows[i][j+1]] for i in range(4) for j in range(5)}
table_img("Task02","goal_matrix.png","Security goals by function",["Function"]+G,rows,[.25]+[.15]*5,col)
# demonstration: altered ciphertext still decrypts without any error
key="MEDICINE"; p="GIVEMETFORMINFIVEHUNDREDMG"
c=vigenere(p,key); i=p.index("FIVE")
bad=list(c)
for j,(old,new) in enumerate(zip("FIVE","NINE")):
    bad[i+j]=A26[(A26.index(bad[i+j])+A26.index(new)-A26.index(old))%26]
bad="".join(bad)
log("plaintext      ",p); log("ciphertext     ",c); log("tampered cipher",bad); log("receiver reads ",vigenere(bad,key,True))
log("No error raised: FIVE hundred became NINE hundred without knowledge of the key.")
flow("Task02","tamper_flow.png","Tampering passes undetected",{"a":(12,50,"Doctor\nFIVE HUNDRED","#d8efd3"),"b":(50,50,"Attacker shifts\n4 cipher letters\n(no key needed)","#f4b6b6"),"c":(88,50,"Pharmacy\nNINE HUNDRED\nno warning","#fde7a9")},[("a","b",""),("b","c","")],h=3)
