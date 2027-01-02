import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

from common.numth import *
log = Log("Task02"); r = random.Random(2)
log("gcd(3120,17) =", gcd(3120,17)); g,x,y,s = egcd(17,3120); log(f"egcd(17,3120): g={g} x={x} y={y} steps={s}; inverse = {x%3120}")
tr=[]; a,b=3120,17
while b: tr.append([a,b,a//b,a%b]); a,b=b,a%b
table("Task02","euclid_trace","Euclidean algorithm for gcd(3120,17)",["a","b","q","remainder"],tr)
rows=[]
for m in [101, 3120, 65520, 1048573, 10000019]:
    a = r.randrange(m//3,m)
    while gcd(a,m)!=1: a+=1
    trial=next(i for i in range(1,m) if a*i%m==1); st=egcd(a,m)[3]; assert trial==modinv(a,m)
    rows.append([m,a,trial,st]); log(f"inverse mod {m}: trial search tried {trial} values, extended Euclid {st} steps")
table("Task02","inverse_compare","Modular inverse: trial search vs Extended Euclid",["modulus","a","trial values tried","Euclid steps"],rows)
rows=[]; nv=[]; sm=[]; es=[17,257,4097,65537,1000003]
for e in es:
    acc=1; n=3233
    for _ in range(e): acc=acc*65%n
    c=[]; assert modpow(65,e,n,c)==acc==pow(65,e,n)
    rows.append([e,e,c[0]]); nv.append(e); sm.append(c[0]); log(f"65^{e} mod 3233: naive {e} multiplications, square-and-multiply {c[0]}")
table("Task02","modexp_compare","Modular exponentiation",["exponent","naive multiplications","square-and-multiply"],rows)
fig,ax=plt.subplots(figsize=(8,3.5)); ax.loglog(es,nv,"o-",label="naive"); ax.loglog(es,sm,"s-",label="square-and-multiply"); ax.set_xlabel("exponent"); ax.set_ylabel("modular multiplications"); ax.legend(); save(fig,"Task02","modexp.png")
rows=[]
for n in [97,221,561,1105,1729,2465,2821,6601,10007,25326001]:
    real,steps=trial_division(n)
    if n<20000: bases=[a for a in range(2,n-1) if gcd(a,n)==1]
    else: bases=r.sample(range(2,n-1),3000); bases=[a for a in bases if gcd(a,n)==1]
    f=sum(fermat_passes(n,a) for a in bases)/len(bases); m=sum(mr_passes(n,a) for a in bases)/len(bases)
    rows.append([n,"prime" if real else "composite",steps,f"{100*f:.1f}%",f"{100*m:.1f}%"]); log(f"n={n} {'prime' if real else 'composite'} trial steps={steps} Fermat pass={100*f:.1f}% MR pass={100*m:.1f}% of coprime bases")
log("25326001 fools Miller-Rabin with fixed bases 2,3,5:",[mr_passes(25326001,a) for a in (2,3,5)],"base 7:",mr_passes(25326001,7))
table("Task02","primality","Primality tests (share of coprime bases that say 'prime')",["n","truth","trial-division steps","Fermat says prime","Miller-Rabin says prime"],rows)
bits=[16,32,64,128,256,512,1024,1536]; obs=[]; rows=[]
for b in bits:
    k=20 if b<=256 else 8 if b<=512 else 4
    c=[]; t=time.perf_counter()
    for _ in range(k): gen_prime(b,r,6,c)
    dt=(time.perf_counter()-t)/k; obs.append(sum(c)/k); pred=b*math.log(2)/2
    rows.append([b,2*b,k,f"{pred:.0f}",f"{obs[-1]:.0f}",f"{dt*1000:.1f}",f"{2**(b/2)/2:.1e}"]); log(f"{b}-bit prime: predicted {pred:.0f} odd candidates, observed {obs[-1]:.0f} (n={k}), {dt*1000:.1f} ms; trial division would need about {2**(b/2)/2:.1e} steps")
table("Task02","prime_density","Prime search cost (modulus = 2 x prime size)",["prime bits","modulus bits","samples","predicted candidates","observed","ms per prime","trial-division steps"],rows)
fig,ax=plt.subplots(figsize=(8,3.5)); ax.plot(bits,[b*math.log(2)/2 for b in bits],"--",label="predicted ln(N)/2"); ax.plot(bits,obs,"o-",label="observed"); ax.set_xlabel("prime bits"); ax.set_ylabel("odd candidates tried"); ax.legend(); save(fig,"Task02","prime_density_graph.png")
