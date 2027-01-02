import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

from common.numth import *
from cryptography.hazmat.primitives.asymmetric import ec,mlkem,mldsa,rsa,padding
from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
log=Log("Task07"); r=random.Random(7)
table("Task07","prediction","Prediction recorded before the measurements",["measure","baseline","redesign (predicted)"],[["public-key ops for 100 kB","one per 318-byte block","fixed, independent of file size"],["man-in-the-middle","succeeds","rejected"],["tampered file","accepted silently","rejected"],["keys to manage, 26 sites","325 shared pairs","26 identity keys"],["handshake bytes","small","larger (PQC keys and signatures)"]],[.34,.3,.36])
OAEP=padding.OAEP(padding.MGF1(hashes.SHA256()),hashes.SHA256(),None)
R=rsa.generate_private_key(65537,3072)
def raw(k): return k.public_bytes(ser.Encoding.X962,ser.PublicFormat.UncompressedPoint)
IDA,IDB,IDM=(mldsa.MLDSA65PrivateKey.generate() for _ in range(3))
TRUST={"clinic":IDA.public_key(),"hospital":IDB.public_key()}   # stands in for CA certificates
def handshake(attack=False, count=None):
    # clinic -> hospital : ECDH share + ML-KEM public key, signed
    a=ec.generate_private_key(ec.SECP384R1()); k=mlkem.MLKEM768PrivateKey.generate()
    m1=raw(a.public_key())+k.public_key().public_bytes_raw(); s1=IDA.sign(b"clinic>hospital"+m1)
    if attack:
        m=ec.generate_private_key(ec.SECP384R1()); mk_=mlkem.MLKEM768PrivateKey.generate()
        m1=raw(m.public_key())+mk_.public_key().public_bytes_raw(); s1=IDM.sign(b"clinic>hospital"+m1)
    TRUST["clinic"].verify(s1,b"clinic>hospital"+m1)
    b=ec.generate_private_key(ec.SECP384R1())
    pkA=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(),m1[:97])
    ss,ct=mlkem.MLKEM768PublicKey.from_public_bytes(m1[97:]).encapsulate()
    m2=raw(b.public_key())+ct; s2=IDB.sign(b"hospital>clinic"+m1+m2)
    TRUST["hospital"].verify(s2,b"hospital>clinic"+m1+m2)
    def kdf(z): return HKDF(hashes.SHA384(),32,None,hashlib.sha384(m1+m2).digest()).derive(z)
    ka=kdf(a.exchange(ec.ECDH(),ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(),m2[:97]))+k.decapsulate(m2[97:]))
    kb=kdf(b.exchange(ec.ECDH(),pkA)+ss); assert ka==kb
    return ka, len(m1)+len(s1)+len(m2)+len(s2)
key,hb=handshake(); log("redesign handshake ok; bytes on the wire:",hb)
try: handshake(attack=True); log("REDESIGN MITM: succeeded")
except Exception as e: log("REDESIGN MITM: rejected at signature check (",type(e).__name__,")")
P=2**127-1; g=3; a,b,m=(r.randrange(2,P-2) for _ in range(3))
log("BASELINE MITM: attacker shares clinic key:",pow(pow(g,m,P),a,P)==pow(pow(g,a,P),m,P),"(nothing is checked)")
rows=[]; chunk=318
for n in [1_000,100_000,1_000_000]:
    d=os.urandom(n); ops=math.ceil(n/chunk)
    if n<=100_000:
        t=time.perf_counter(); c=[R.public_key().encrypt(d[i:i+chunk],OAEP) for i in range(0,n,chunk)]; assert b"".join(R.decrypt(x,OAEP) for x in c)==d
        bt=f"{(time.perf_counter()-t)*1000:.0f}"
    else: bt="not run"
    t=time.perf_counter(); key,hb=handshake(); nonce=os.urandom(12); c2=AESGCM(key).encrypt(nonce,d,None); assert AESGCM(key).decrypt(nonce,c2,None)==d; nt=(time.perf_counter()-t)*1000
    rows.append([n,ops,ops*384+32,bt,6,hb+12+len(c2),f"{nt:.1f}"]); log(rows[-1])
table("Task07","comparison","Baseline vs redesign",["file bytes","baseline public ops (send)","baseline bytes","baseline ms","redesign handshake PK ops","redesign bytes","redesign ms"],rows)
bad=bytearray(c2); bad[10]^=1
try: AESGCM(key).decrypt(nonce,bytes(bad),None); log("tamper accepted")
except Exception as e: log("REDESIGN tampered file rejected:",type(e).__name__)
x=[R.public_key().encrypt(b"DOSE 5 mg",OAEP)]; x2=R.public_key().encrypt(b"DOSE 50 mg",OAEP)
log("BASELINE swap of an RSA block is accepted:",R.decrypt(x2,OAEP).decode(),"(anyone can encrypt with the public key)")
rows=[[n,n*(n-1)//2,n] for n in [2,26,50,100,500]]
for x in rows: log(f"{x[0]} sites: pairwise keys {x[1]}, identity key pairs {x[2]}")
table("Task07","key_events","Key-management growth",["sites","pairwise secret keys","PKI identity keys"],rows)
fig,ax=plt.subplots(figsize=(8,3.5)); ax.plot([x[0] for x in rows],[x[1] for x in rows],"o-",label="pairwise n(n-1)/2"); ax.plot([x[0] for x in rows],[x[2] for x in rows],"s-",label="identity keys n"); ax.set_yscale("log"); ax.set_xlabel("sites"); ax.legend(); save(fig,"Task07","key_growth.png")
sequence("Task07","redesign_protocol.png","Redesigned protocol",["Clinic","Hospital"],[(0,1,"ECDH P-384 share + ML-KEM-768 key, ML-DSA-65 signed"),(1,1,"verify with clinic certificate"),(1,0,"ECDH share + ML-KEM ciphertext, signed over both"),(0,0,"K = HKDF(ECDH secret || ML-KEM secret)"),(0,1,"AES-256-GCM (file)"),(1,1,"check tag, then accept; erase session secrets")])
flow("Task07","migration.png","Post-quantum migration plan",["Now 2027:\ninventory every\nRSA/DH/ECC use","Now: leave P-256\nand Ed25519\n(NIST: deprecated)","2027-28: hybrid\nECDH P-384 +\nML-KEM-768","2028-29: ML-DSA\ncertificates,\nfirmware signing","by 2032:\nremove RSA\nand ECC"])
