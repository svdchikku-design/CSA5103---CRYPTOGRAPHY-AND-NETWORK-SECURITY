import os,time,json,random,collections
import matplotlib;matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from PIL import Image,ImageDraw
from ciphers import *
from modes import *
os.makedirs('outputs',exist_ok=True);rng=random.Random(5103);rb=lambda n:bytes(rng.getrandbits(8) for _ in range(n))
log=[];res={}
def say(t): print(t);log.append(t)
K={'DES':(DES,rb(8)),'3DES':(TripleDES,rb(24)),'Blowfish':(Blowfish,rb(16)),'RC5':(RC5,rb(16))}
C={n:f(k) for n,(f,k) in K.items()}
# published test vectors
assert DES(bytes.fromhex('133457799BBCDFF1')).enc(bytes.fromhex('0123456789ABCDEF')).hex()=='85e813540f0ab405'
assert Blowfish(bytes(8)).enc(bytes(8)).hex()=='4ef997456198dd78'
assert RC5(bytes(16),12).enc(bytes(8)).hex()=='21a5dbee154b8f6d'
say('Known-answer tests passed: DES, Blowfish, RC5-32/12/16')
rec=b'PatientID:P1042;Name:Test Patient A;Rx:Metformin 500mg;Bill:1250'
res['verify']=[]
for n,c in C.items():
    for m in ['ECB','CBC','CFB','OFB','CTR']:
        ct=encrypt(c,m,rec,rb(8) if False else b'IV123456');assert decrypt(c,m,ct,b'IV123456')==rec
    x=encrypt(c,'CBC',rec,b'IV123456');res['verify'].append((n,x[:16].hex(),'PASS'));say(f'{n:9s} CBC {x[:16].hex()}... round-trip PASS in 5 modes')
# ECB pattern
im=Image.new('L',(96,48),255);d=ImageDraw.Draw(im);d.text((8,8),'Rx: PATIENT',fill=0);d.text((8,26),'INSULIN 10U',fill=0)
im=im.resize((384,192),Image.NEAREST);raw=im.tobytes();c=C['RC5']
e=encrypt(c,'ECB',raw)[:len(raw)];b=encrypt(c,'CBC',raw,rb(8))[:len(raw)]
fig,ax=plt.subplots(3,1,figsize=(5,7.5))
for a,dd,t in zip(ax,[raw,e,b],['Plaintext record image','ECB: text still visible','CBC: pattern hidden']):
    a.imshow(Image.frombytes('L',im.size,dd),cmap='gray');a.set_title(t);a.axis('off')
plt.tight_layout();plt.savefig('outputs/ecb.png',dpi=150);plt.close()
u=lambda x:len(set(blocks(x,8)));res['ecb']=(len(raw)//8,u(raw),u(e),u(b));say(f'Blocks total/distinct plain/ECB/CBC: {res["ecb"]}')
# nonce reuse
p1=b'Patient A: HIV test result NEGATIVE ';p2=b'Patient B: blood group O+, bill 4200'
c1=encrypt(c,'CTR',p1,b'NONCE001');c2=encrypt(c,'CTR',p2,b'NONCE001')
got=xor(xor(c1,c2),p1);assert got==p2;res['nonce']=(p1.decode(),xor(c1,c2).hex(),got.decode());say('CTR nonce reuse recovered: '+got.decode())
h=b'HOSPITAL-REPORT:'
res['cbciv']=(encrypt(c,'CBC',h+b'ravi',b'FIXEDIV0')[:16].hex(),encrypt(c,'CBC',h+b'mary',b'FIXEDIV0')[:16].hex());say(f'Fixed CBC IV, same header: {res["cbciv"]}')
# error propagation
data=rb(80);res['err']=[]
for m in ['ECB','CBC','CFB','OFB','CTR']:
    ct=bytearray(encrypt(c,m,data,b'IV123456'));ct[17]^=1
    out=decrypt(c,m,bytes(ct),b'IV123456',strip=False)
    bad=[i for i in range(80) if out[i]!=data[i]];bits=sum(bin(out[i]^data[i]).count('1') for i in bad)
    res['err'].append((m,len(bad),bits,sorted({i//8+1 for i in bad})));say(f'{m}: 1 flipped bit -> {len(bad)} bytes, {bits} bits wrong, blocks {res["err"][-1][3]}')
# timing
sizes=[1,4,16,64];res['time']={}
for n,c in C.items():
    res['time'][n]=[]
    for kb in sizes:
        dd=rb(kb*1024);best=9e9
        for _ in range(3):
            t=time.perf_counter();encrypt(c,'CTR',dd,bytes(8));best=min(best,time.perf_counter()-t)
        res['time'][n].append(best*1000);say(f'{n:9s}{kb:3d} KB {best*1000:8.1f} ms')
res['setup']={}
for n,(f,k) in K.items():
    t=time.perf_counter()
    for _ in range(5): f(k)
    res['setup'][n]=(time.perf_counter()-t)*200;say(f'{n} key setup {res["setup"][n]:.3f} ms')
for n,v in res['time'].items(): plt.plot(sizes,v,marker='o',label=n)
plt.xlabel('Message size (KB)');plt.ylabel('Time (ms)');plt.legend();plt.tight_layout();plt.savefig('outputs/timing.png',dpi=150);plt.close()
# diagrams
def diagram(name,title,steps):
    fig,ax=plt.subplots(figsize=(6,len(steps)*.62+.4));ax.set_xlim(0,10);ax.set_ylim(0,len(steps));ax.axis('off');ax.set_title(title)
    for i,t in enumerate(steps):
        y=len(steps)-i-1
        ax.add_patch(FancyBboxPatch((.7,y+.22),8.6,.56,boxstyle='round,pad=0.05',fc='#dbeafe',ec='#1e3a8a'));ax.text(5,y+.5,t,ha='center',va='center',fontsize=9)
        if i<len(steps)-1: ax.annotate('',(5,y-.18),(5,y+.17),arrowprops=dict(arrowstyle='->'))
    plt.tight_layout();plt.savefig(f'outputs/{name}.png',dpi=150);plt.close()
diagram('des','DES (Feistel, 16 rounds)',['64-bit block, initial permutation','Split into L and R (32 bits each)','Expand R to 48 bits, XOR round key','8 S-boxes (6 to 4 bits), then P permutation','New L = R ; new R = L XOR F(R, K)  (x16)','Swap halves, final permutation'])
diagram('tdes','3DES (Encrypt - Decrypt - Encrypt)',['64-bit plaintext','DES encrypt with K1','DES decrypt with K2','DES encrypt with K3','64-bit ciphertext'])
diagram('blowfish','Blowfish (Feistel, 16 rounds)',['64-bit block split into L and R','L = L XOR P[i]','R = R XOR F(L), F uses four 8-to-32 bit S-boxes','Swap L and R  (x16)','Undo last swap, XOR with P17 and P18'])
diagram('rc5','RC5-w/r/b (data-dependent rotations)',['Two words A and B; A += S[0], B += S[1]','A = ((A XOR B) <<< B) + S[2i]','B = ((B XOR A) <<< A) + S[2i+1]','Repeat for r rounds','Ciphertext = A, B'])
json.dump(res,open('outputs/results.json','w'),indent=1);open('outputs/test_log.txt','w').write('\n'.join(log)+'\n')
