import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import json, base64, hashlib, re, ipaddress
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes,serialization as ser
log=Log("Task05")
dk=rsa.generate_private_key(65537,2048)
pub=base64.b64encode(dk.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)).decode()
DNS={"hospital.test":{"TXT":"v=spf1 ip4:192.0.2.10 -all"},"s1._domainkey.hospital.test":{"TXT":"v=DKIM1; k=rsa; p="+pub},"_dmarc.hospital.test":{"TXT":"v=DMARC1; p=reject; adkim=r; aspf=r"},"list.test":{"TXT":"v=spf1 ip4:198.51.100.20 -all"},"attacker.test":{"TXT":"v=spf1 ip4:203.0.113.66 -all"}}
json.dump(DNS,open(os.path.join(outdir("Task05"),"dns_zone.json"),"w"),indent=2)
org=lambda d:".".join(d.split(".")[-2:])
def spf(ip,envelope):
    d=envelope.split("@")[1]; rec=DNS.get(d,{}).get("TXT","")
    if not rec.startswith("v=spf1"): return "none",d,"no record"
    for term in rec.split()[1:]:
        if term.startswith("ip4:") and ipaddress.ip_address(ip) in ipaddress.ip_network(term[4:]): return "pass",d,term
    return ("fail" if rec.endswith("-all") else "softfail"),d,rec
SIGNED=["from","to","subject","date"]
def ch(n,v): return n.lower()+":"+re.sub(r"\s+"," ",v).strip()+"\r\n"
def cb(b):
    L=[re.sub(r"[ \t]+"," ",l).rstrip() for l in b.split("\n")]
    while L and not L[-1]: L.pop()
    return "".join(l+"\r\n" for l in L).encode()
def data(h,tagline): return ("".join(ch(n,h[n]) for n in SIGNED)+ch("dkim-signature",tagline).rstrip("\r\n")).encode()
def dkim_sign(h,body):
    t=f"v=1; a=rsa-sha256; c=relaxed/relaxed; d=hospital.test; s=s1; h={':'.join(SIGNED)}; bh={base64.b64encode(hashlib.sha256(cb(body)).digest()).decode()}; b="
    return t+base64.b64encode(dk.sign(data(h,t),padding.PKCS1v15(),hashes.SHA256())).decode()
def dkim_verify(h,body):
    sig=h.get("dkim-signature")
    if not sig: return "none",None,"no signature"
    tags=dict(x.strip().split("=",1) for x in sig.split(";"))
    rec=DNS.get(f"{tags['s']}._domainkey.{tags['d']}",{}).get("TXT")
    if not rec: return "fail",tags["d"],"no public key in DNS"
    if base64.b64encode(hashlib.sha256(cb(body)).digest()).decode()!=tags["bh"]: return "fail",tags["d"],"body hash mismatch"
    k=ser.load_der_public_key(base64.b64decode(rec.split("p=")[1]))
    try: k.verify(base64.b64decode(tags["b"]),data(h,sig[:sig.index("; b=")+4]),padding.PKCS1v15(),hashes.SHA256()); return "pass",tags["d"],"body hash and header signature match"
    except Exception: return "fail",tags["d"],"header signature mismatch"
def dmarc(h,s,k):
    fd=h["from"].split("@")[1].strip(">"); rec=DNS.get("_dmarc."+org(fd),{}).get("TXT")
    if not rec: return "none","no policy",fd,False,False
    sa=s[0]=="pass" and org(s[1])==org(fd); ka=k[0]=="pass" and org(k[1])==org(fd)
    pol=re.search(r"p=(\w+)",rec).group(1)
    return ("pass","deliver") [0] if (sa or ka) else "fail", "deliver" if (sa or ka) else pol, fd, sa, ka
h={"from":"reports@hospital.test","to":"doctor@clinic.test","subject":"Lab report 77","date":"Sat, 02 Jan 2027 09:00:00 +0530"}
body="Dear Doctor,\nReport 77 is ready. HbA1c 7.9.\n"
signed=dict(h,**{"dkim-signature":dkim_sign(h,body)})
msgs=[("M1 legitimate","192.0.2.10","reports@hospital.test",signed,body,"pass"),
 ("M2 spoofed, unauthorised server","203.0.113.99","reports@hospital.test",h,"Send money today.\n","fail"),
 ("M3 mailing list modifies","198.51.100.20","bounce@list.test",dict(signed,subject="[staff] Lab report 77"),body+"-- staff mailing list\n","fail"),
 ("M4 SPF passes for another domain","203.0.113.66","x@attacker.test",h,"Pay this invoice.\n","fail"),
 ("M5 plain forwarding, unchanged","198.51.100.20","reports@hospital.test",signed,body,"pass")]
rows=[]
for n,ip,env,hd,b,pred in msgs:
    s=spf(ip,env); k=dkim_verify(hd,b); m=dmarc(hd,s,k)
    log(f"\n[{n}] predicted DMARC: {pred}\n  SPF  : ip={ip} envelope domain={s[1]} evidence={s[2]} -> {s[0]}\n  DKIM : d={k[1]} {k[2]} -> {k[0]}\n  DMARC: visible From={m[2]} SPF aligned={m[3]} DKIM aligned={m[4]} -> {m[0]}, action {m[1]}")
    rows.append([n,pred,s[0],k[0],m[0],m[1]])
open(os.path.join(outdir("Task05"),"message_m1.eml"),"w").write("".join(f"{a}: {v}\n" for a,v in signed.items())+"\n"+body)
table("Task05","outcomes","Outcome table",["message","predicted","SPF","DKIM","DMARC","action"],rows,[.38,.12,.1,.1,.1,.1])
flow("Task05","checks.png","Three checks",["SPF: sending IP vs\nenvelope domain","DKIM: signature vs\nkey in DNS","DMARC: alignment with\nvisible From","Policy: none,\nquarantine, reject"])
