"""Shared code: classical ciphers, sample clinical text, simulated scan. All patient data is FICTIONAL."""
import os, json, random, math, string
from collections import Counter
import numpy as np
A = string.ascii_uppercase

def clean(t): return ''.join(c for c in t.upper() if c in A)
def caesar(t,k): return ''.join(A[(A.index(c)+k)%26] for c in t)
def mono(t,key): return t.translate(str.maketrans(A,key))
def unmono(t,key): return t.translate(str.maketrans(key,A))
def vig(t,key,s=1): return ''.join(A[(A.index(c)+s*A.index(key[i%len(key)]))%26] for i,c in enumerate(t))
def order(key): return sorted(range(len(key)),key=lambda i:(key[i],i))
def trans(t,key): return ''.join(t[i::len(key)] for i in order(key))
def untrans(c,key):
    n,w=len(c),len(key); out=['']*n; p=0
    for col in order(key):
        L=len(range(col,n,w)); out[col::w]=c[p:p+L]; p+=L
    return ''.join(out)

def note(letters, seed=1):
    """Build a fictional clinical note with at least `letters` letters."""
    r=random.Random(seed)
    parts=['patient reports {s} for {n} days','on examination the {o} is {q}','blood pressure was {q} during the morning round',
      'we advise {d} after food and review in {n} days','there is no history of {s} in the family','laboratory results show that the {o} remains {q}',
      'the nurse should record the temperature every {n} hours','kindly send a specialist opinion about the {o}','the {o} scan was compared with the earlier study',
      'continue {d} and stop it if {s} appears','the family was told about the plan and they agreed','refer to the central hospital when {s} becomes worse']
    w=dict(s=['fever','cough','headache','chest pain','nausea','fatigue','dizziness','breathlessness','joint pain','vomiting'],
      o=['liver','heart','abdomen','left lung','right kidney','throat','spine','thyroid'],q=['normal','raised','low','stable','tender','clear','enlarged'],
      d=['paracetamol','amoxicillin','metformin','an inhaler','oral fluids','complete bed rest','iron tablets'],n=['two','three','five','seven','ten','four','six'])
    t='PATIENT ID. DIAGNOSIS. '
    while len(clean(t))<letters: t+=r.choice(parts).format(**{k:r.choice(v) for k,v in w.items()})+'. '
    return t

def scan(n=512, seed=3):
    """Simulated chest-CT style phantom (not a real patient image)."""
    import cv2
    img=np.full((n,n),8,np.float32); s=n/512
    e=lambda c,a,v: cv2.ellipse(img,(int(c[0]*s),int(c[1]*s)),(int(a[0]*s),int(a[1]*s)),0,0,360,v,-1,cv2.LINE_AA)
    e((256,268),(215,170),105); e((170,250),(72,112),40); e((342,250),(72,112),40); e((258,292),(54,62),150)
    e((256,398),(30,28),230); e((256,398),(10,9),90); e((148,228),(13,13),200)
    for k in range(10): e((60+k*44,180+int(150*abs(k-4.5)/4.5)),(9,6),215)
    img=cv2.GaussianBlur(img,(0,0),1.2)+np.random.default_rng(seed).normal(0,3,img.shape)
    return np.clip(img,0,255).astype(np.uint8)

def save_json(R): json.dump(R,open('outputs/results.json','w'),indent=1,default=str); print(json.dumps(R,indent=1,default=str)[:3000])
