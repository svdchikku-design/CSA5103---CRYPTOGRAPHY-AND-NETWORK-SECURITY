import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import subprocess, shutil, base64
from common.pki import *
from common.pgp import *
log=Log("Task02"); H=os.path.dirname(os.path.abspath(__file__)); W=H+"/work"; shutil.rmtree(W,ignore_errors=True); os.makedirs(W); os.chdir(W)
def sh(*a): return subprocess.run(["openssl",*a],capture_output=True,text=True)
def first_error(p):
    L=[l for l in p.stderr.splitlines() if l.strip()]
    if "content verify error" in p.stderr: return "content verify error (digest/signature mismatch)"
    for l in L:
        for k in ["Verify error:","verify error:"]:
            if k in l: return l.split(k)[1].strip()
    for l in L:
        if "digest failure" in l or "signature failure" in l or "content verify error" in l: return "content digest / signature failure"
    return L[-1][:90] if L else ""
(root,rk),(inter,ik)=hierarchy(); u1,u2=key(),key()
c1=issue(name("User One","user1@hospital.test"),u1.public_key(),inter,ik,email="user1@hospital.test",usage=EKU.EMAIL_PROTECTION)
c2=issue(name("User Two","user2@hospital.test"),u2.public_key(),inter,ik,email="user2@hospital.test",usage=EKU.EMAIL_PROTECTION)
for f,o in [("root.pem",root),("inter.pem",inter),("u1.pem",c1),("u2.pem",c2),("u1.key",u1),("u2.key",u2),("crl.pem",crl(inter,ik,[])),("rootcrl.pem",crl(root,rk,[]))]: save(f,o)
open("crls.pem","wb").write(open("crl.pem","rb").read()+open("rootcrl.pem","rb").read())
msg="Report 77: HbA1c 7.9. Continue treatment.\n"; open("msg.txt","w").write(msg)
def send(cert="u1.pem",k="u1.key",chain=True):
    a=["cms","-sign","-binary","-in","msg.txt","-signer",cert,"-inkey",k,"-out","signed.eml","-nodetach"]+(["-certfile","inter.pem"] if chain else [])
    assert sh(*a).returncode==0
    assert sh("cms","-encrypt","-binary","-aes-256-gcm","-in","signed.eml","-out","enc.eml","-recip","u2.pem","-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256").returncode==0
def bundle(ca,crls):
    open("bundle.pem","wb").write(open(ca,"rb").read()+open(crls,"rb").read()); return "bundle.pem"
def receive(ca="root.pem",crls="crls.pem",email="user1@hospital.test",infile=None):
    if infile is None:
        d=sh("cms","-decrypt","-binary","-in","enc.eml","-recip","u2.pem","-inkey","u2.key","-out","dec.eml")
        if d.returncode: return d
        infile="dec.eml"
    return sh("cms","-verify","-binary","-in",infile,"-CAfile",bundle(ca,crls),"-crl_check_all","-purpose","smimesign","-verify_email",email,"-out","out.txt")
send(); p=receive(); log("S/MIME NORMAL CASE: exit",p.returncode,p.stderr.strip())
log("receiver validation sequence: 1 decrypt with User2 key | 2 verify signature over content | 3 build chain | 4 check dates, CA flags, purpose | 5 CRLs | 6 email match")
v=sh("verify","-show_chain","-CAfile","root.pem","-untrusted","inter.pem","-crl_check_all","-CRLfile","crls.pem","-purpose","smimesign","u1.pem"); log(v.stdout.strip())
info=sh("x509","-in","u1.pem","-noout","-subject","-issuer","-email","-dates"); log(info.stdout.strip())
size_smime=os.path.getsize("enc.eml"); signed_size=os.path.getsize("signed.eml")
rows=[]
def case(label,predict,p,step):
    ok=p.returncode==0; err="accepted" if ok else first_error(p)
    rows.append([label,predict,step if not ok else "-",err]); log(f"[{label}] predicted: {predict} | exit {p.returncode} | first rejecting step: {step} | {err}")
    log("   raw:", (p.stderr.strip().splitlines() or [""])[-1][:160])
old=issue(c1.subject,u1.public_key(),inter,ik,email="user1@hospital.test",usage=EKU.EMAIL_PROTECTION,nb=NOW-D(60),na=NOW-D(30)); save("old.pem",old)
send("old.pem"); case("expired certificate","reject: dates",receive(),"validity period")
fk,fi=hierarchy()[0][1],None
(froot,frk),(finter,fik)=hierarchy(); save("finter.pem",finter)
fc=issue(c1.subject,u1.public_key(),finter,fik,email="user1@hospital.test",usage=EKU.EMAIL_PROTECTION); save("fake.pem",fc)
assert sh("cms","-sign","-binary","-in","msg.txt","-signer","fake.pem","-inkey","u1.key","-certfile","finter.pem","-nodetach","-out","fs.eml").returncode==0
case("untrusted CA","reject: chain",receive(infile="fs.eml"),"chain building")
send(); case("sender email mismatch","reject: identity",receive(email="director@hospital.test"),"email match")
save("crl2.pem",crl(inter,ik,[c1.serial_number])); open("crls2.pem","wb").write(open("crl2.pem","rb").read()+open("rootcrl.pem","rb").read())
case("revoked certificate","reject: CRL",receive(crls="crls2.pem"),"revocation")
send(); sh("cms","-decrypt","-binary","-in","enc.eml","-recip","u2.pem","-inkey","u2.key","-out","dec.eml")
sgn=sh("cms","-sign","-binary","-in","msg.txt","-signer","u1.pem","-inkey","u1.key","-certfile","inter.pem","-nodetach","-outform","DER","-out","s.der")
der=bytearray(open("s.der","rb").read()); i=der.find(b"7.9"); der[i]=ord("9"); open("tam.der","wb").write(bytes(der))
p=sh("cms","-verify","-binary","-inform","DER","-in","tam.der","-CAfile",bundle("root.pem","crls.pem"),"-crl_check_all","-purpose","smimesign","-out","out.txt")
case("tampered message body","reject: digest",p,"message digest")
send(chain=False); case("missing intermediate","reject: chain",receive(),"chain building")
table("Task02","failures","S/MIME failure tests",["case","prediction","rejected at","observed error"],rows,[.22,.17,.19,.42])
# PGP with a web of trust
ring={n:new_key() for n in ["alice","bob","carol","dave"]}
def valid(signers,trust):
    full=sum(trust.get(s)=="full" for s in signers); marg=sum(trust.get(s)=="marginal" for s in signers); return full>=1 or marg>=2
def sig_ok(introducer,target):
    data=b"certify:"+key_id(ring[target].public_key()); s=ring[introducer].sign(data,PSS,hashes.SHA256())
    ring[introducer].public_key().verify(s,data,PSS,hashes.SHA256()); return True
trust={"carol":"marginal","dave":"marginal"}
for label,signers in [("two marginal introducers",["carol","dave"]),("one marginal introducer",["carol"])]:
    good=[s for s in signers if sig_ok(s,"alice")]; ok=valid(good,trust)
    trusted={key_id(ring["alice"].public_key()):("alice",ring["alice"].public_key())} if ok else {}
    text=protect(msg.encode(),ring["alice"],[ring["bob"].public_key()])
    log(f"\nPGP {label}: alice key valid = {ok}")
    try: m,who=unprotect(text,ring["bob"],trusted); log("  ACCEPTED, signer",who,"| trust path:",", ".join(good),"-> alice")
    except PgpError as e: log("  WARNING: key not validated (insufficient signatures) ->",e)
size_pgp=len(protect(msg.encode(),ring["alice"],[ring["bob"].public_key()]))
cert_bytes=sum(len(c.public_bytes(ser.Encoding.DER)) for c in (c1,inter))
cmp_=[["public-key ops, sender","2 (sign, wrap)","2 (sign, wrap)"],["public-key ops, receiver","unwrap, signature, 2 chain signatures, 2 CRL signatures","unwrap, signature (+ introducer signatures once)"],["message size, signed+encrypted",f"{size_smime} B (PEM)",f"{size_pgp} B (base64)"],["certificate/key overhead",f"{cert_bytes} B certificates inside","0 B; key fetched beforehand"],["new unknown sender","automatic if chain ends at trusted root","fetch key, check fingerprint or introducers"],["receiver must trust","root CA, CA procedures, CRLs","chosen introducers"]]
for r in cmp_: log(" | ".join(r))
table("Task02","comparison","S/MIME and PGP-style compared",["measure","S/MIME","PGP-style"],cmp_,[.24,.42,.34])
flow("Task02","hierarchy.png","Certificate hierarchy",["Root CA","Issuing CA","user1 and user2\ncertificates"],3)
flow("Task02","smime_steps.png","S/MIME receive",["Decrypt","Digest and\nsignature","Build chain","Dates, CA flags,\npurpose","CRL check","Email match","Accept"])
os.chdir(H); shutil.rmtree(W)
