"""Task 8: Attack on hundreds of messages under one key with predictable headers."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

r=random.Random(8); H=['PATIENTID','DIAGNOSIS','PRESCRIPTION']
def msg(i): return r.choice(H)+clean(note(120,seed=1000+i))[18:]
def depth_attack(cts,plen):
    # same key restarts in every message: each position is a Caesar cipher across all messages
    F=Counter(clean(note(20000,seed=77))); tot=sum(F.values())
    key=''
    for i in range(plen):
        col=''.join(c[i::plen] for c in cts)
        key+=A[max(range(26),key=lambda k:sum(math.log((F[A[(A.index(x)-k)%26]]+1)/tot) for x in col))]
    return key
R={'vigenere':{}}
for klen in (8,12,30):
    key=''.join(random.Random(klen).choice(A) for _ in range(klen))
    P=[msg(i) for i in range(300)]; C=[vig(p,key) for p in P]
    crib=''.join(A[(A.index(c)-A.index(p))%26] for c,p in zip(C[0],'PRESCRIPTION' if P[0].startswith('PRESCRIPTION') else P[0][:9]))
    g=depth_attack(C,klen)
    R['vigenere'][klen]={'key_letters_from_one_header':min(len(crib),klen),'key_letters_correct_from_300_messages':sum(a==b for a,b in zip(g,key))}
save_json(R)
