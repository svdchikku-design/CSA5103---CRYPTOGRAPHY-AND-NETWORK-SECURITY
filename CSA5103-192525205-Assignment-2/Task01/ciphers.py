"""DES, 3DES, Blowfish and RC5-32/20/16 written in pure Python (teaching simulation, not for real data)."""
def _t(s): return [int(x) for x in s.split()]
IP=_t("58 50 42 34 26 18 10 2 60 52 44 36 28 20 12 4 62 54 46 38 30 22 14 6 64 56 48 40 32 24 16 8 57 49 41 33 25 17 9 1 59 51 43 35 27 19 11 3 61 53 45 37 29 21 13 5 63 55 47 39 31 23 15 7")
FP=[IP.index(i)+1 for i in range(1,65)]
E=_t("32 1 2 3 4 5 4 5 6 7 8 9 8 9 10 11 12 13 12 13 14 15 16 17 16 17 18 19 20 21 20 21 22 23 24 25 24 25 26 27 28 29 28 29 30 31 32 1")
PP=_t("16 7 20 21 29 12 28 17 1 15 23 26 5 18 31 10 2 8 24 14 32 27 3 9 19 13 30 6 22 11 4 25")
PC1=_t("57 49 41 33 25 17 9 1 58 50 42 34 26 18 10 2 59 51 43 35 27 19 11 3 60 52 44 36 63 55 47 39 31 23 15 7 62 54 46 38 30 22 14 6 61 53 45 37 29 21 13 5 28 20 12 4")
PC2=_t("14 17 11 24 1 5 3 28 15 6 21 10 23 19 12 4 26 8 16 7 27 20 13 2 41 52 31 37 47 55 30 40 51 45 33 48 44 49 39 56 34 53 46 42 50 36 29 32")
SHIFTS=[1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
S=[_t(x) for x in (
"14 4 13 1 2 15 11 8 3 10 6 12 5 9 0 7 0 15 7 4 14 2 13 1 10 6 12 11 9 5 3 8 4 1 14 8 13 6 2 11 15 12 9 7 3 10 5 0 15 12 8 2 4 9 1 7 5 11 3 14 10 0 6 13",
"15 1 8 14 6 11 3 4 9 7 2 13 12 0 5 10 3 13 4 7 15 2 8 14 12 0 1 10 6 9 11 5 0 14 7 11 10 4 13 1 5 8 12 6 9 3 2 15 13 8 10 1 3 15 4 2 11 6 7 12 0 5 14 9",
"10 0 9 14 6 3 15 5 1 13 12 7 11 4 2 8 13 7 0 9 3 4 6 10 2 8 5 14 12 11 15 1 13 6 4 9 8 15 3 0 11 1 2 12 5 10 14 7 1 10 13 0 6 9 8 7 4 15 14 3 11 5 2 12",
"7 13 14 3 0 6 9 10 1 2 8 5 11 12 4 15 13 8 11 5 6 15 0 3 4 7 2 12 1 10 14 9 10 6 9 0 12 11 7 13 15 1 3 14 5 2 8 4 3 15 0 6 10 1 13 8 9 4 5 11 12 7 2 14",
"2 12 4 1 7 10 11 6 8 5 3 15 13 0 14 9 14 11 2 12 4 7 13 1 5 0 15 10 3 9 8 6 4 2 1 11 10 13 7 8 15 9 12 5 6 3 0 14 11 8 12 7 1 14 2 13 6 15 0 9 10 4 5 3",
"12 1 10 15 9 2 6 8 0 13 3 4 14 7 5 11 10 15 4 2 7 12 9 5 6 1 13 14 0 11 3 8 9 14 15 5 2 8 12 3 7 0 4 10 1 13 11 6 4 3 2 12 9 5 15 10 11 14 1 7 6 0 8 13",
"4 11 2 14 15 0 8 13 3 12 9 7 5 10 6 1 13 0 11 7 4 9 1 10 14 3 5 12 2 15 8 6 1 4 11 13 12 3 7 14 10 15 6 8 0 5 9 2 6 11 13 8 1 4 10 7 9 5 0 15 14 2 3 12",
"13 2 8 4 6 15 11 1 10 9 3 14 5 0 12 7 1 15 13 8 10 3 7 4 12 5 6 11 0 14 9 2 7 11 4 1 9 12 14 2 0 6 10 13 15 3 5 8 2 1 14 7 4 10 8 13 15 12 9 0 3 5 6 11")]
def perm(v,tab,n):
    r=0
    for i in tab: r=(r<<1)|((v>>(n-i))&1)
    return r
class DES:
    bs=8
    def __init__(s,key):
        k=perm(int.from_bytes(key,'big'),PC1,64);c,d=k>>28,k&0xfffffff;s.rk=[]
        for n in SHIFTS:
            c=((c<<n)|(c>>(28-n)))&0xfffffff;d=((d<<n)|(d>>(28-n)))&0xfffffff
            s.rk.append(perm((c<<28)|d,PC2,56))
    def _run(s,b,keys):
        v=perm(int.from_bytes(b,'big'),IP,64);l,r=v>>32,v&0xffffffff
        for k in keys:
            x=perm(r,E,32)^k;o=0
            for i in range(8):
                six=(x>>(42-6*i))&63
                o=(o<<4)|S[i][(((six>>4)&2)|(six&1))*16+((six>>1)&15)]
            l,r=r,l^perm(o,PP,32)
        return perm((r<<32)|l,FP,64).to_bytes(8,'big')
    def enc(s,b): return s._run(b,s.rk)
    def dec(s,b): return s._run(b,s.rk[::-1])
class TripleDES:
    bs=8
    def __init__(s,key): s.a,s.b,s.c=DES(key[:8]),DES(key[8:16]),DES(key[16:24])
    def enc(s,x): return s.c.enc(s.b.dec(s.a.enc(x)))
    def dec(s,x): return s.a.dec(s.b.enc(s.c.dec(x)))
def _pi_words(n):
    bits=n*32+64;one=1<<bits
    def atan(x):
        t=total=one//x;i=1;sign=1
        while t:
            t//=x*x;i+=2;sign=-sign;total+=sign*(t//i)
        return total
    frac=(16*atan(5)-4*atan(239))-3*one
    return [(frac>>(bits-32*(i+1)))&0xffffffff for i in range(n)]
_PI=_pi_words(18+1024)
class Blowfish:
    bs=8
    def __init__(s,key):
        s.P=_PI[:18];s.S=[_PI[18+256*i:274+256*i] for i in range(4)]
        for i in range(18): s.P[i]^=int.from_bytes(bytes(key[(4*i+j)%len(key)] for j in range(4)),'big')
        l=r=0
        for box in [s.P]+s.S:
            for i in range(0,len(box),2):
                l,r=s._e(l,r);box[i],box[i+1]=l,r
    def _f(s,x): return (((s.S[0][x>>24]+s.S[1][(x>>16)&255])&0xffffffff^s.S[2][(x>>8)&255])+s.S[3][x&255])&0xffffffff
    def _e(s,l,r,P=None):
        P=P or s.P
        for i in range(16):
            l^=P[i];r^=s._f(l);l,r=r,l
        l,r=r,l
        return l^P[17],r^P[16]
    def _blk(s,b,P):
        l,r=s._e(int.from_bytes(b[:4],'big'),int.from_bytes(b[4:],'big'),P)
        return l.to_bytes(4,'big')+r.to_bytes(4,'big')
    def enc(s,b): return s._blk(b,s.P)
    def dec(s,b): return s._blk(b,s.P[::-1])
M=0xffffffff
def rol(x,n): n&=31;return ((x<<n)|(x>>(32-n)))&M
def ror(x,n): return rol(x,32-(n&31))
class RC5:
    bs=8
    def __init__(s,key,r=20):
        s.r=r;c=max(1,(len(key)+3)//4);L=[0]*c
        for i in range(len(key)-1,-1,-1): L[i//4]=((L[i//4]<<8)+key[i])&M
        t=2*(r+1);S_=[(0xB7E15163+i*0x9E3779B9)&M for i in range(t)];a=b=i=j=0
        for _ in range(3*max(t,c)):
            a=S_[i]=rol((S_[i]+a+b)&M,3);b=L[j]=rol((L[j]+a+b)&M,a+b);i=(i+1)%t;j=(j+1)%c
        s.S=S_
    def enc(s,x):
        a=(int.from_bytes(x[:4],'little')+s.S[0])&M;b=(int.from_bytes(x[4:],'little')+s.S[1])&M
        for i in range(1,s.r+1):
            a=(rol(a^b,b)+s.S[2*i])&M;b=(rol(b^a,a)+s.S[2*i+1])&M
        return a.to_bytes(4,'little')+b.to_bytes(4,'little')
    def dec(s,x):
        a=int.from_bytes(x[:4],'little');b=int.from_bytes(x[4:],'little')
        for i in range(s.r,0,-1):
            b=ror((b-s.S[2*i+1])&M,a)^a;a=ror((a-s.S[2*i])&M,b)^b
        return ((a-s.S[0])&M).to_bytes(4,'little')+((b-s.S[1])&M).to_bytes(4,'little')
