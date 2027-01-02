import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import io, numpy as np, re
from PIL import Image
from scipy.stats import chi2 as chidist
log=Log("Task08"); rng=np.random.default_rng(7); O=outdir("Task08")
# simulated head scan (no real patient data)
y,x=np.mgrid[-1:1:256j,-1:1:256j]
def el(cx,cy,a,b): return ((x-cx)/a)**2+((y-cy)/b)**2<=1
img=np.zeros((256,256)); img[el(0,0,.75,.9)]=210; img[el(0,0,.66,.81)]=95; img[el(-.2,-.1,.12,.3)]=40; img[el(.2,-.1,.12,.3)]=40; img[el(.3,.38,.1,.1)]=165
img=img+rng.normal(0,6,img.shape)
img=np.clip(np.round((np.clip(img,0,255)/255)**0.9*255*1.15),0,255).astype(np.uint8)   # window/level step
Image.fromarray(img).save(f"{O}/cover_scan.png")
# ---- part A: image encryption
shift=((img.astype(int)+93)%256).astype(np.uint8)
perm=np.random.default_rng(20481).permutation(img.size)
pimg=img.ravel()[perm].reshape(img.shape)
d1=((shift.astype(int)-93)%256).astype(np.uint8); d2=np.empty(img.size,np.uint8); d2[perm]=pimg.ravel()
log("decrypt shift exact:",np.array_equal(d1,img),"| decrypt permutation exact:",np.array_equal(d2.reshape(img.shape),img))
def corr(a): return float(np.corrcoef(a[:,:-1].ravel(),a[:,1:].ravel())[0,1])
fig,ax=plt.subplots(2,3,figsize=(10,6))
for k,(n,a) in enumerate([("original",img),("shift +93 mod 256",shift),("pixel permutation",pimg)]):
    e,c=entropy(a.ravel().tolist()),corr(a); log(f"{n:20s} entropy={e:.4f} adjacent correlation={c:.3f}")
    ax[0,k].imshow(a,cmap="gray",vmin=0,vmax=255); ax[0,k].axis("off"); ax[0,k].set_title(n,fontsize=9)
    ax[1,k].hist(a.ravel(),bins=256,range=(0,256)); ax[1,k].set_title(f"H={e:.2f}, corr={c:.2f}",fontsize=9)
fig.tight_layout(); save(fig,"Task08","image_encryption.png")
# ---- part B: encrypt then embed (LSB)
report=clean("REPORT PT20481 CT HEAD SHOWS SMALL LESION RIGHT SIDE REVIEW BY NEUROLOGY IN SEVEN DAYS "*3)
cipher=vigenere(report,"MEDICINE")
def tobits(b): return np.unpackbits(np.frombuffer(b,np.uint8))
def embed(im,data):
    bits=tobits(len(data).to_bytes(4,"big")+data); f=im.ravel().copy(); f[:bits.size]=(f[:bits.size]&254)|bits; return f.reshape(im.shape),bits
def extract(im):
    b=im.ravel()&1; n=int.from_bytes(np.packbits(b[:32]).tobytes(),"big"); n=min(n,(im.size-32)//8); return np.packbits(b[32:32+8*n]).tobytes()
st,bits=embed(img,cipher.encode()); Image.fromarray(st).save(f"{O}/stego_scan.png")
out=extract(np.array(Image.open(f"{O}/stego_scan.png"))).decode()
log("extracted and decrypted matches:",vigenere(out,"MEDICINE",True)==report,"| report chars:",len(report))
mse=((img.astype(float)-st)**2).mean(); log(f"MSE={mse:.5f} PSNR={10*np.log10(255**2/mse):.2f} dB")
log("capacity at 1 bit/pixel:",(img.size-32)//8,"bytes")
def pval(a):
    h=np.bincount(a.ravel(),minlength=256).astype(float); o=h[0::2]; e=(h[0::2]+h[1::2])/2; m=e>4
    return float(chidist.sf(((o[m]-e[m])**2/e[m]).sum(),m.sum()-1))
rows=[]
for frac in [0,.1,.25,.5,.75,1.0]:
    f=img.ravel().copy(); n=int(frac*img.size); f[:n]=(f[:n]&254)|rng.integers(0,2,n,dtype=np.uint8)
    region=f[:n] if n else f
    rows.append([f"{int(frac*100)}%",f"{pval(region):.4f}",f"{pval(f):.4f}"])
    log("embedded",rows[-1][0],"chi-square p (embedded region)",rows[-1][1],"(whole image)",rows[-1][2])
table_img("Task08","chi_square.png","Chi-square detector (p near 1 suggests hidden data)",["Pixels carrying data","p on that region","p on whole image"],rows)
j=[]
for q in [100,95,75,50]:
    buf=io.BytesIO(); Image.fromarray(st).save(buf,"JPEG",quality=q); a=np.array(Image.open(buf))
    ber=float(((a.ravel()[:bits.size]&1)!=bits).mean()); j.append((q,ber)); log(f"JPEG q={q}: bit error rate {ber:.3f}")
fig,ax=plt.subplots(figsize=(7,3)); ax.bar([str(q) for q,_ in j],[b for _,b in j]); ax.axhline(.5,ls="--",c="r"); ax.set_xlabel("JPEG quality"); ax.set_ylabel("bit error rate"); ax.set_title("LSB data does not survive JPEG"); save(fig,"Task08","jpeg_survival.png")
fig,ax=plt.subplots(1,3,figsize=(10,3.6))
for a,(n,d) in zip(ax,[("cover",img),("stego",st),("difference x255",(img^st)*255)]): a.imshow(d,cmap="gray",vmin=0,vmax=255); a.set_title(n); a.axis("off")
save(fig,"Task08","stego_compare.png")
# ---- part C: text steganography (double space = 1)
secret="MEET DR RAO"; sb="".join(f"{ord(c):08b}" for c in secret)
words=("All staff are reminded to update the duty register before leaving the clinic each evening . "*8).split()
text=words[0]+"".join(("  " if i<len(sb) and sb[i]=="1" else " ")+w for i,w in enumerate(words[1:]))
got="".join("1" if len(g)==2 else "0" for g in re.findall(r" +",text))[:len(sb)]
rec="".join(chr(int(got[i:i+8],2)) for i in range(0,len(got),8))
open(f"{O}/stego_circular.txt","w").write(text)
def reveal(t):
    b="".join("1" if len(g)==2 else "0" for g in re.findall(r" +",t))[:len(sb)]
    return "".join(chr(int(b[i:i+8],2)) for i in range(0,len(b),8)).strip(chr(0))
cleaned=re.sub(r" +"," ",text)
log("text stego recovered:",rec,"| after whitespace clean-up:",repr(reveal(cleaned)),"(secret destroyed)" if reveal(cleaned)!=secret else "")
