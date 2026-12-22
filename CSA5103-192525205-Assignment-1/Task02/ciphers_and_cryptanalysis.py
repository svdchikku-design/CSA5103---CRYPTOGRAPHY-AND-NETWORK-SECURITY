"""Task 2: Caesar, monoalphabetic, Vigenere and columnar transposition, with attacks."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

import glob, itertools, time
# language model: quadgram counts from open licence texts on the system (NOT from the secret notes)
ref=''.join(clean(open(f,errors='ignore').read()) for f in sorted(glob.glob('/usr/share/common-licenses/*')) if os.path.isfile(f))
if len(ref)<50000: import pydoc_data.topics as t; ref+=clean(' '.join(t.topics.values()))
else:
    import pydoc_data.topics as t; ref+=clean(' '.join(t.topics.values()))
W=26**np.arange(3,-1,-1)
def nums(s): return np.frombuffer(s.encode(),np.uint8).astype(np.int64)-65
def grams(a): return a[:-3]*17576+a[1:-2]*676+a[2:-1]*26+a[3:]
Q=np.bincount(grams(nums(ref)),minlength=26**4).astype(float); Q=np.log10((Q+0.01)/Q.sum())
def score(a): return Q[grams(a)].sum()
F=np.bincount(nums(ref),minlength=26)/len(ref)
def chi(s):
    o=np.bincount(nums(s),minlength=26); e=F*len(s); return ((o-e)**2/e).sum()
def ioc(s):
    n=len(s); return sum(v*(v-1) for v in Counter(s).values())/(n*(n-1))
def break_caesar(c): k=min(range(26),key=lambda k:chi(caesar(c,-k))); return caesar(c,-k)
def kasiski(c):
    pos={}; d=Counter()
    for i in range(len(c)-3):
        g=c[i:i+4]
        if g in pos:
            for m in range(3,13):
                if (i-pos[g])%m==0: d[m]+=1
        pos[g]=i
    return d.most_common(5)
def break_vig(c):
    avg={m:np.mean([ioc(c[i::m]) for i in range(m)]) for m in range(1,13)}
    good=[m for m in avg if avg[m]>0.9*max(avg.values())]; m=min(good)
    key=''.join(A[min(range(26),key=lambda k:chi(caesar(c[i::m],-k)))] for i in range(m))
    return vig(c,key,-1),key
def break_mono(c,restarts=6,seed=5):
    rng=random.Random(seed); a=nums(c); best=(-1e18,None)
    freq=[i for i,_ in Counter(a.tolist()).most_common()]; freq+=[i for i in range(26) if i not in freq]
    for r in range(restarts):
        m=np.zeros(26,np.int64); m[freq]=np.argsort(-F)
        if r:
            for _ in range(6): i,j=rng.sample(range(26),2); m[i],m[j]=m[j],m[i]
        s=score(m[a]); up=True
        while up:
            up=False
            for i,j in itertools.combinations(range(26),2):
                m[i],m[j]=m[j],m[i]; t=score(m[a])
                if t>s: s=t; up=True
                else: m[i],m[j]=m[j],m[i]
        if s>best[0]: best=(s,m.copy())
    return ''.join(A[i] for i in best[1][a])
def break_trans(c,seed=2):
    rng=random.Random(seed); best=(-1e18,'')
    for w in range(2,11):
        for r in range(4):
            key=list(A[:w]); rng.shuffle(key); s=score(nums(untrans(c,key))); up=True
            while up:
                up=False
                moves=[]
                for i,j in itertools.combinations(range(w),2):
                    k=key[:]; k[i],k[j]=k[j],k[i]; moves.append(k)
                for i in range(w):
                    for j in range(w):
                        k=key[:]; x=k.pop(i); k.insert(j,x); moves.append(k)
                for k in moves:
                    t=score(nums(untrans(c,k)))
                    if t>s+1e-9: key,s,up=k,t,True
            if s>best[0]: best=(s,untrans(c,key))
    return best[1]
def acc(a,b): return 100*sum(x==y for x,y in zip(a,b))/len(a)
K_mono=''.join(random.Random(9).sample(A,26)); K_vig='HOSPITAL'; K_tr='MEDICINE'
R={'recovery':{},'keyspace':{'Caesar':[26,math.log2(26)],'Monoalphabetic':['26!',math.log2(math.factorial(26))],'Vigenere (length 8)':['26^8',8*math.log2(26)],'Columnar (8 columns)':['8!',math.log2(math.factorial(8))]}}
for n in (200,1000,10000):
    p=clean(note(n,seed=n))[:n]; row={}
    enc={'Caesar':caesar(p,7),'Monoalphabetic':mono(p,K_mono),'Vigenere':vig(p,K_vig),'Columnar':trans(p,K_tr)}
    assert caesar(enc['Caesar'],-7)==p and unmono(enc['Monoalphabetic'],K_mono)==p and vig(enc['Vigenere'],K_vig,-1)==p and untrans(enc['Columnar'],K_tr)==p
    for name,fn in [('Caesar',break_caesar),('Monoalphabetic',break_mono),('Vigenere',lambda c:break_vig(c)[0]),('Columnar',break_trans)]:
        t=time.time(); g=fn(enc[name]); row[name]={'recovered_%':round(acc(p,g),1),'seconds':round(time.time()-t,2),'ioc':round(ioc(enc[name]),4)}
    R['recovery'][n]=row
    if n==1000:
        R['sample']={'plain':p[:60],**{k:v[:60] for k,v in enc.items()}}
        R['kasiski']=kasiski(enc['Vigenere']); R['vig_key_found']=break_vig(enc['Vigenere'])[1]
        fig,ax=plt.subplots(1,3,figsize=(10,2.8))
        for x,(t,s) in zip(ax,[('English reference',ref),('Monoalphabetic',enc['Monoalphabetic']),('Vigenere',enc['Vigenere'])]):
            x.bar(list(A),[s.count(c)/len(s) for c in A]); x.set_title(t); x.tick_params(labelsize=6)
        plt.tight_layout(); plt.savefig('outputs/frequency.png',dpi=150)
R['ioc_plain']=round(ioc(p),4)
save_json(R)
