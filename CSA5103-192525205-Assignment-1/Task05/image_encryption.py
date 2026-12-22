"""Task 5: Intensity shift and pixel permutation of a simulated scan."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, '..', 'common'))
os.chdir(here); os.makedirs('outputs', exist_ok=True)
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import *

import cv2
img=scan(); K=93
shift=((img.astype(int)+K)%256).astype(np.uint8)
perm=np.random.default_rng(2027).permutation(img.size)
pm=img.ravel()[perm].reshape(img.shape)
d1=((shift.astype(int)-K)%256).astype(np.uint8); d2=np.empty(img.size,np.uint8); d2[perm]=pm.ravel(); d2=d2.reshape(img.shape)
def ent(x):
    p=np.bincount(x.ravel(),minlength=256)/x.size; p=p[p>0]; return float(-(p*np.log2(p)).sum())
def corr(x): return float(np.corrcoef(x[:,:-1].ravel(),x[:,1:].ravel())[0,1])
R={n:{'entropy':round(ent(x),4),'neighbour_correlation':round(corr(x),4)} for n,x in [('original',img),('shift',shift),('permutation',pm)]}
R['decrypt_exact']={'shift':bool((d1==img).all()),'permutation':bool((d2==img).all())}
R['permutation_same_histogram']=bool((np.bincount(img.ravel(),minlength=256)==np.bincount(pm.ravel(),minlength=256)).all())
fig,ax=plt.subplots(2,3,figsize=(9,5.6))
for j,(n,x) in enumerate([('Original (simulated)',img),('Intensity shift +93',shift),('Pixel permutation',pm)]):
    ax[0,j].imshow(x,cmap='gray',vmin=0,vmax=255); ax[0,j].set_title(n); ax[0,j].axis('off'); ax[1,j].hist(x.ravel(),bins=256,range=(0,256))
plt.tight_layout(); plt.savefig('outputs/image_encryption.png',dpi=150)
cv2.imwrite('outputs/scan.png',img)
save_json(R)
