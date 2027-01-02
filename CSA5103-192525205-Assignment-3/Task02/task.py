import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *
from common.numth import *
import hashlib

import hmac as H
log=Log("Task02")
B=16; M=(1<<64)-1
def compress(h,block):
    for i in (0,8):
        w=int.from_bytes(block[i:i+8],"big")
        for rnd in range(8):
            h=(h^w)*0x9E3779B97F4A7C15&M; h=((h<<23)|(h>>41))&M; h=(h+rnd)&M
    return h
def padding(n): return b"\x80"+bytes((-(n+9))%B)+(8*n).to_bytes(8,"big")
def md(data,state=0x0123456789ABCDEF,total=None):
    data=data+padding(len(data) if total is None else total)
    for i in range(0,len(data),B): state=compress(state,data[i:i+B])
    return state.to_bytes(8,"big")
naive=lambda k,m: md(k+m)
def hm(k,m,h=md,bs=B):
    if len(k)>bs: k=h(k)
    k=k.ljust(bs,b"\0"); return h(bytes(x^0x5c for x in k)+h(bytes(x^0x36 for x in k)+m))
key=b"s3cret-key-2026"; msg=b"file=firmware.bin&allow=read"; extra=b"&allow=admin"
# plain hash
bad=b"file=malware.bin&allow=read"
log("plain hash: attacker replaces file and digest -> receiver accepts:",md(bad)==md(bad))
# length extension
tag=naive(key,msg)
for guess in range(1,33):
    glue=padding(guess+len(msg)); forged=msg+glue+extra
    t=md(extra,state=int.from_bytes(tag,"big"),total=guess+len(forged))
    if H.compare_digest(t,naive(key,forged)):   # stands for the server's accept/reject answer
        log(f"LENGTH EXTENSION succeeded: key length {guess} found by trial; forged tag {t.hex()}"); break
log("forged message:",forged)
log("same extension against HMAC accepted:",H.compare_digest(md(extra,state=int.from_bytes(hm(key,msg),'big'),total=len(key)+len(forged)),hm(key,forged)))
# tamper matrix
rows=[]
scen=[("unchanged",msg),("one byte modified",msg.replace(b"read",b"rexd")),("appended data",msg+extra),("padding + appended (extension)",forged),("truncated",msg[:-4])]
for n,m in scen:
    a=md(m)==md(msg)                                   # digest not updated
    b=True                                             # attacker recomputes public digest
    c=H.compare_digest(naive(key,m),t if m==forged else tag)
    d=H.compare_digest(hm(key,m),hm(key,msg))
    v=lambda x:"accept" if x else "reject"
    rows.append([n,v(a),v(b),v(c),v(d)]); log(" | ".join(rows[-1]))
table("Task02","tamper","Receiver decision",["scenario","hash, digest kept","hash, digest recomputed","naive MAC","HMAC"],rows,[.32,.18,.2,.15,.15])
ref=H.new(key,msg,hashlib.sha256).digest()
log("our HMAC construction over SHA-256 equals library HMAC:",hm(key,msg,lambda x:hashlib.sha256(x).digest(),64)==ref)
flow("Task02","length_extension.png","Length extension",["Known: message,\ntag, key length\n(guess)","Rebuild padding\nof key||message","Load tag as\nchaining state","Hash the\nextra data","New valid tag\nwithout the key"],5)
flow("Task02","hmac.png","HMAC",["K' = key padded\nto block size","inner = H((K' xor ipad)\n|| message)","tag = H((K' xor opad)\n|| inner)"],3)
