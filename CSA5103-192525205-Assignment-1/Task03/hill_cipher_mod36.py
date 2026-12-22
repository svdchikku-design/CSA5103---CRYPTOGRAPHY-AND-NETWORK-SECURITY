"""Task 3: Hill cipher mod 36: invertibility, inverse and known-plaintext attack."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

from itertools import combinations
S=A+string.digits
def num(s): return [S.index(c) for c in s]
def prep(t):
    t=''.join(c for c in t.upper() if c in S); return t+'X'*((-len(t))%3)
def det3(M): return int(M[0][0]*(M[1][1]*M[2][2]-M[1][2]*M[2][1])-M[0][1]*(M[1][0]*M[2][2]-M[1][2]*M[2][0])+M[0][2]*(M[1][0]*M[2][1]-M[1][1]*M[2][0]))
def adj(M):
    return np.array([[((-1)**(i+j))*int(M[(j+1)%3 if False else 0][0]) if False else 0 for j in range(3)] for i in range(3)])
def adjugate(M):
    C=np.zeros((3,3),int)
    for i in range(3):
        for j in range(3):
            m=np.delete(np.delete(M,i,0),j,1); C[i,j]=(-1)**(i+j)*int(m[0,0]*m[1,1]-m[0,1]*m[1,0])
    return C.T
def inv(M): d=det3(M)%36; return (pow(d,-1,36)*adjugate(M))%36
def enc(t,K): 
    v=num(t); return ''.join(S[x] for i in range(0,len(v),3) for x in (K@v[i:i+3])%36)
K=np.array([[1,2,3],[0,1,4],[5,6,1]]); 
d=det3(K)
if math.gcd(d%36,36)!=1: K=np.array([[3,10,20],[20,9,17],[9,4,17]]); d=det3(K)
while math.gcd(det3(K)%36,36)!=1: K[2,2]+=1
d=det3(K); Ki=inv(K)
assert ((K@Ki)%36==np.eye(3)).all()
msgs=['PT-20481, AMOX 500MG','PT-31877, METF 850MG','PT-40962, PARA 650MG','PT-55013, INSU 012IU','PATIENT ID 7719 DOSE 20MG']
P=[prep(m) for m in msgs]; C=[enc(p,K) for p in P]
for p,c in zip(P,C): assert enc(c,Ki)==p
# known-plaintext attack: find three known blocks whose matrix is invertible mod 36
blocks=[(p[i:i+3],c[i:i+3]) for p,c in zip(P,C) for i in range(0,len(p),3)]
for n,tri in enumerate(combinations(blocks,3),1):
    Pm=np.array([num(b[0]) for b in tri]).T; Cm=np.array([num(b[1]) for b in tri]).T
    if math.gcd(det3(Pm)%36,36)==1:
        Kr=(Cm@inv(Pm))%36; break
assert (Kr==K%36).all()
save_json({'K':K.tolist(),'det':d,'det_mod36':d%36,'det_inverse':pow(d%36,-1,36),'adjugate':adjugate(K).tolist(),'K_inverse':Ki.tolist(),
 'messages':[[m,p,c] for m,p,c in zip(msgs,P,C)],'known_blocks':[list(b) for b in tri],'P_matrix':Pm.tolist(),'C_matrix':Cm.tolist(),'recovered':Kr.tolist(),'triples_tried':n,'keyspace_note':'invertible 3x3 matrices mod 36'})
