"""ECB, CBC, CFB (full block), OFB and CTR for any cipher with enc/dec and bs."""
def xor(a,b): return bytes(x^y for x,y in zip(a,b))
def pad(d,n): k=n-len(d)%n; return d+bytes([k])*k
def unpad(d): return d[:-d[-1]]
def blocks(d,n): return [d[i:i+n] for i in range(0,len(d),n)]
def encrypt(c,mode,data,iv=bytes(8)):
    n=c.bs;out=[];prev=iv
    if mode in('ECB','CBC'): data=pad(data,n)
    for i,p in enumerate(blocks(data,n)):
        if mode=='ECB': x=c.enc(p)
        elif mode=='CBC': x=prev=c.enc(xor(p,prev))
        elif mode=='CFB': x=prev=xor(p,c.enc(prev))
        elif mode=='OFB': prev=c.enc(prev);x=xor(p,prev)
        else: x=xor(p,c.enc(((int.from_bytes(iv,'big')+i)%(1<<(8*n))).to_bytes(n,'big')))
        out.append(x)
    return b''.join(out)
def decrypt(c,mode,data,iv=bytes(8),strip=True):
    if mode in('OFB','CTR'): return encrypt(c,mode,data,iv)
    out=[];prev=iv
    for x in blocks(data,c.bs):
        if mode=='ECB': out.append(c.dec(x))
        elif mode=='CBC': out.append(xor(c.dec(x),prev))
        else: out.append(xor(x,c.enc(prev)))
        prev=x
    r=b''.join(out)
    return unpad(r) if strip and mode in('ECB','CBC') else r
