import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *
from common.numth import *
import hashlib

import datetime as dt
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.x509 import ocsp
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
log=Log("Task04")
NOW=dt.datetime(2027,1,2,tzinfo=dt.timezone.utc); D=lambda n:dt.timedelta(days=n)
key=lambda:ec.generate_private_key(ec.SECP384R1())
name=lambda cn:x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
def cert(cn,pub,issuer,ikey,ca=False,nb=NOW-D(10),na=NOW+D(90),dns=None,pathlen=None):
    b=(x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(issuer)).public_key(pub).serial_number(x509.random_serial_number())
       .not_valid_before(nb).not_valid_after(na).add_extension(x509.BasicConstraints(ca,pathlen if ca else None),True)
       .add_extension(x509.KeyUsage(not ca,False,False,False,False,ca,ca,False,False),True))
    if dns: b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]),False)
    return b.sign(ikey,hashes.SHA384())
rk,ik,lk=key(),key(),key()
root=cert("Hospital Root CA",rk.public_key(),"Hospital Root CA",rk,True,pathlen=1,na=NOW+D(3650))
inter=cert("Hospital Issuing CA",ik.public_key(),"Hospital Root CA",rk,True,pathlen=0,na=NOW+D(900))
host="pumps.hospital.test"
leaf=cert(host,lk.public_key(),"Hospital Issuing CA",ik,dns=host)
def crl(serials,issuer="Hospital Issuing CA",k=ik):
    b=x509.CertificateRevocationListBuilder().issuer_name(name(issuer)).last_update(NOW-D(1)).next_update(NOW+D(1))
    for s in serials: b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(NOW-D(1)).build())
    return b.sign(k,hashes.SHA384())
def sig_ok(c,issuer):
    try: issuer.public_key().verify(c.signature,c.tbs_certificate_bytes,ec.ECDSA(c.signature_hash_algorithm)); return True
    except Exception: return False
def validate(chain,hostname,anchors,crl_=None,require_crl=True):
    for i,c in enumerate(chain):
        who=c.subject.rfc4514_string()[3:]
        if not c.not_valid_before_utc<=NOW: return f"REJECT validity: {who} not yet valid"
        if not NOW<=c.not_valid_after_utc: return f"REJECT validity: {who} expired"
        if i+1<len(chain):
            p=chain[i+1]
            if c.issuer!=p.subject: return f"REJECT issuer/subject mismatch at {who}"
            bc=p.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca: return "REJECT basic constraints: issuer is not a CA"
            if bc.path_length is not None and i>bc.path_length: return "REJECT path length exceeded"
            if not p.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign: return "REJECT key usage: no keyCertSign"
            if not sig_ok(c,p): return f"REJECT signature invalid on {who}"
    if chain[-1] not in anchors: return "REJECT chain does not end at a trusted root"
    try: names=chain[0].extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound: names=[]
    if hostname not in names: return "REJECT name mismatch"
    if not chain[0].extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature: return "REJECT leaf key usage"
    if require_crl:
        if crl_ is None: return "REJECT revocation status unavailable (fail closed)"
        if not crl_.is_signature_valid(chain[1].public_key()) or crl_.next_update_utc<NOW: return "REJECT CRL invalid or stale"
        if crl_.get_revoked_certificate_by_serial_number(chain[0].serial_number): return "REJECT certificate revoked"
    return "ACCEPT"
anchors=[root]; good=crl([])
L=lambda **kw:cert(host,lk.public_key(),"Hospital Issuing CA",ik,dns=host,**kw)
der=bytearray(leaf.public_bytes(ser.Encoding.DER)); i=der.find(b"pumps"); der[i]=ord("q")
tam=x509.load_der_x509_certificate(bytes(der))
ee=cert(host,lk.public_key(),host,lk,dns=host)
sub=cert("evil.test",key().public_key(),host,lk,dns="evil.test")
rr=key(); fr=cert("Hospital Root CA",rr.public_key(),"Hospital Root CA",rr,True)
fi=cert("Hospital Issuing CA",ik.public_key(),"Hospital Root CA",rr,True)
cases=[("valid chain",[leaf,inter,root],host,good,True),
 ("expired",[L(nb=NOW-D(100),na=NOW-D(1)),inter,root],host,good,True),
 ("not yet valid",[L(nb=NOW+D(5)),inter,root],host,good,True),
 ("wrong issuer",[leaf,root],host,good,True),
 ("tampered field",[tam,inter,root],host,good,True),
 ("hostname mismatch",[leaf,inter,root],"lab.hospital.test",good,True),
 ("end-entity used as CA",[sub,leaf,inter,root],"evil.test",good,True),
 ("untrusted look-alike root",[leaf,fi,fr],host,good,True),
 ("revoked",[leaf,inter,root],host,crl([leaf.serial_number]),True),
 ("revoked, check skipped",[leaf,inter,root],host,None,False),
 ("CRL unavailable",[leaf,inter,root],host,None,True)]
rows=[]
for n,ch,hn,c,req in cases:
    res=validate(ch,hn,anchors,c,req); rows.append([n,res]); log(f"{n:28s} {res}")
table("Task04","cases","Validation results",["case","result"],rows,[.3,.7])
rq=ocsp.OCSPRequestBuilder().add_certificate(leaf,inter,hashes.SHA256()).build()
rs=(ocsp.OCSPResponseBuilder().add_response(cert=leaf,issuer=inter,algorithm=hashes.SHA256(),cert_status=ocsp.OCSPCertStatus.REVOKED,this_update=NOW,next_update=NOW+D(1),revocation_time=NOW-D(1),revocation_reason=None)
    .responder_id(ocsp.OCSPResponderEncoding.HASH,inter).sign(ik,hashes.SHA384()))
sizes=[[n,len(crl([x509.random_serial_number() for _ in range(n)]).public_bytes(ser.Encoding.DER))] for n in [0,100,1000,10000]]
for n,s in sizes: log(f"CRL with {n} entries: {s} bytes")
log("OCSP request bytes",len(rq.public_bytes(ser.Encoding.DER)),"response bytes",len(rs.public_bytes(ser.Encoding.DER)),"status",rs.certificate_status.name)
table("Task04","crl_size","CRL size growth",["revoked entries","DER bytes"],sizes)
for n,c in [("root",root),("intermediate",inter),("leaf",leaf)]: open(os.path.join(outdir("Task04"),n+".pem"),"wb").write(c.public_bytes(ser.Encoding.PEM))
log(f"leaf fields: subject={leaf.subject.rfc4514_string()} issuer={leaf.issuer.rfc4514_string()} serial={leaf.serial_number}\n  valid {leaf.not_valid_before_utc.date()} to {leaf.not_valid_after_utc.date()} sig={leaf.signature_hash_algorithm.name}")
flow("Task04","hierarchy.png","Three-level hierarchy",["Root CA\n(trusted locally)","Issuing CA\n(pathlen 0)","End entity\npumps.hospital.test"],3)
flow("Task04","validation.png","Validation order",["Validity dates","Issuer = subject","CA flag, path\nlength, keyCertSign","Signature on\neach link","Trusted anchor","Name match","Leaf key usage","Revocation"])
