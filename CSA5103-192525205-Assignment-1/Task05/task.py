import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import math, itertools
log = Log("Task05")
def gl(p):
    return sum(1 for e in itertools.product(range(p),repeat=9) if det3([e[0:3],e[3:6],e[6:9]])%p)
g2,g3=gl(2),gl(3); m4=g2*2**9; m9=g3*3**9; hillk=m4*m9
log("|GL3(F2)|",g2,"|GL3(F3)|",g3); log("|GL3(Z4)|",m4,"|GL3(Z9)|",m9); log("|GL3(Z36)| =",hillk)
sp=[("Caesar",25),("Columnar, 6 columns",math.factorial(6)),("Vigenere, length 8",26**8),("Hill 3x3 mod 36",hillk),("Monoalphabetic",math.factorial(26))]
for n,k in sp: log(f"{n:22s} keys={k:.4e} bits={math.log2(k):.1f}")
K=[[7,2,3],[4,9,2],[1,5,8]]; d=det3(K); Ki=inverse3(K)
log("K",K,"det",d,"det mod 36",d%36,"gcd",math.gcd(d,36),"det^-1",pow(d%36,-1,36))
log("adj(K)",adj3(K)); log("K^-1",Ki); log("K*K^-1",matmul(K,Ki))
fig,ax=plt.subplots(figsize=(8,4)); ax.barh([s[0] for s in sp],[math.log2(s[1]) for s in sp],color="#4a7ebb")
for i,s in enumerate(sp): ax.text(math.log2(s[1])+1,i,f"{math.log2(s[1]):.1f} bits",va="center",fontsize=8)
ax.set_xlabel("log2(key space)"); ax.set_xlim(0,105); ax.set_title("Key space is not the same as strength"); save(fig,"Task05","keyspace.png")
