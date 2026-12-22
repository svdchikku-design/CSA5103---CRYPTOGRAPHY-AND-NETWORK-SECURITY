"""Task 6: LSB image hiding and a text method, with PSNR, chi-square and JPEG tests."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

import cv2
from scipy.stats import chi2
img=scan()
REPORT=('CONFIDENTIAL. Patient PT-20481. CT chest reviewed. Small nodule in right lung, follow-up in 3 months. ')
def bits(b): return np.unpackbits(np.frombuffer(b,np.uint8))
def embed(x,payload):
    b=bits(len(payload).to_bytes(4,'big')+payload); f=x.ravel().copy(); f[:b.size]=(f[:b.size]&254)|b; return f.reshape(x.shape)
def extract(x):
    f=x.ravel()&1; n=int.from_bytes(np.packbits(f[:32]).tobytes(),'big'); return np.packbits(f[32:32+8*n]).tobytes()
def psnr(a,b): m=np.mean((a.astype(float)-b)**2); return float(10*np.log10(255**2/m))
def chip(x):
    """Pairs-of-values test: p near 1 means pairs are evened out (embedding suspected)."""
    h=np.bincount(x.ravel(),minlength=256).astype(float); e=(h[0::2]+h[1::2])/2; m=e>4
    s=(((h[0::2]-e)**2)[m]/e[m]).sum(); return float(chi2.sf(s,m.sum()-1))
st=embed(img,REPORT.encode()); assert extract(st)==REPORT.encode()
cv2.imwrite('outputs/stego.png',st)
R={'report_chars':len(REPORT),'capacity_bytes':img.size//8-4,'extracted_ok':True,'psnr_short':round(psnr(img,st),2),'load':{}}
rng=np.random.default_rng(1)
for frac in (0,0.01,0.25,0.5,1.0):
    x=img.ravel().copy(); n=int(frac*x.size)
    if n: x[:n]=(x[:n]&254)|rng.integers(0,2,n,dtype=np.uint8)
    x=x.reshape(img.shape)
    R['load'][f'{int(frac*100)}%']={'psnr':None if not n else round(psnr(img,x),2),'p_whole_image':round(chip(x),4),'p_used_region':None if not n else round(chip(x.ravel()[:n]),4)}
R['jpeg']={}
sent=bits(len(REPORT).to_bytes(4,'big')+REPORT.encode())
for q in (100,95,75,50):
    j=cv2.imdecode(cv2.imencode('.jpg',st,[1,q])[1],0); got=j.ravel()[:sent.size]&1
    R['jpeg'][q]={'bit_error_%':round(float((got!=sent).mean())*100,1),'report_recovered':bool((got==sent).all())}
# text method: one bit per gap between words of a circular (one space = 0, two spaces = 1)
cover=('All staff are informed that the monthly infection control meeting will be held in the seminar hall on Friday at three in the afternoon. '*12).split()
secret=b'PT-20481 REVIEW'; sb=bits(secret); assert len(cover)-1>=sb.size
out=cover[0]
for k,w in enumerate(cover[1:]): out+=('  ' if k<sb.size and sb[k] else ' ')+w
import re
gaps=[len(g)-1 for g in re.findall(' +',out)]
rec=np.packbits(np.array(gaps[:sb.size],np.uint8)).tobytes(); assert rec==secret
norm=' '.join(out.split())
R['text']={'secret':secret.decode(),'capacity_bits':len(cover)-1,'used_bits':int(sb.size),'extracted':rec.decode(),'survives_space_reformatting':'  ' in norm}
open('outputs/circular_stego.txt','w').write(out)
diff=((st^img)*255)
fig,ax=plt.subplots(1,3,figsize=(9,3.2))
for a,(t,x) in zip(ax,[('Cover',img),('Stego',st),('Changed bits (x255)',diff)]): a.imshow(x,cmap='gray',vmin=0,vmax=255); a.set_title(t); a.axis('off')
plt.tight_layout(); plt.savefig('outputs/stego_compare.png',dpi=150)
save_json(R)
