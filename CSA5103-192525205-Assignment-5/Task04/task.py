import os,sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.util import *

import ssl, socket, threading, json, shutil, subprocess, re, warnings, ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from common.pki import *
warnings.filterwarnings("ignore",category=DeprecationWarning)
log=Log("Task04"); H=os.path.dirname(os.path.abspath(__file__)); W=H+"/work"; shutil.rmtree(W,ignore_errors=True); os.makedirs(W); os.chdir(W)
(root,rk),(inter,ik)=hierarchy(); save("root.pem",root)
def leaf(fn,cn,usage,**kw):
    k=key(); c=issue(name(cn),k.public_key(),inter,ik,usage=usage,**kw); save(fn+".key",k)
    open(fn+".pem","wb").write(c.public_bytes(ser.Encoding.PEM)+inter.public_bytes(ser.Encoding.PEM)); return c
leaf("server","localhost",EKU.SERVER_AUTH,dns="localhost"); leaf("client","clinic-07",EKU.CLIENT_AUTH,email="clinic07@hospital.test")
leaf("expired","localhost",EKU.SERVER_AUTH,dns="localhost",nb=NOW-D(60),na=NOW-D(30))
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        peer=self.connection.getpeercert() or {}
        cn=dict(x[0] for x in peer.get("subject",())).get("commonName")
        if self.path=="/status": code,body=200,{"status":"ok"}
        elif self.path=="/patient/2041":
            if cn=="clinic-07": code,body=200,{"id":"P-2041","note":"test record","client":cn}
            else: code,body=403,{"error":"forbidden"}
        else: code,body=404,{"error":"not found"}
        data=json.dumps(body).encode(); self.send_response(code)
        for k,v in [("Content-Type","application/json"),("Content-Length",str(len(data))),("Strict-Transport-Security","max-age=31536000; includeSubDomains"),("Content-Security-Policy","default-src 'none'"),("X-Content-Type-Options","nosniff"),("Cache-Control","no-store")]: self.send_header(k,v)
        self.end_headers(); self.wfile.write(data)
class Quiet(ThreadingHTTPServer):
    def handle_error(self,*a): pass
def serve(cert="server",lo=ssl.TLSVersion.TLSv1_2,hi=None,ciphers=None):
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.minimum_version=lo
    if hi: c.maximum_version=hi
    if ciphers: c.set_ciphers(ciphers)
    c.load_cert_chain(cert+".pem",cert+".key"); c.load_verify_locations("root.pem"); c.verify_mode=ssl.CERT_OPTIONAL
    class S(Quiet):
        def get_request(s):
            sock,addr=s.socket.accept(); sock.settimeout(5); return c.wrap_socket(sock,server_side=True,do_handshake_on_connect=False),addr
    s=S(("127.0.0.1",0),Handler); threading.Thread(target=s.serve_forever,daemon=True).start(); return s,s.server_address[1]
def client(port,path,host="localhost",cert=True,lo=ssl.TLSVersion.TLSv1_2,ciphers=None,show=False):
    c=ssl.create_default_context(cafile="root.pem"); c.minimum_version=lo
    if ciphers: c.set_ciphers(ciphers)
    if cert: c.load_cert_chain("client.pem","client.key")
    try:
        with socket.create_connection(("127.0.0.1",port),5) as raw, c.wrap_socket(raw,server_hostname=host) as s:
            if show: log("negotiated:",s.version(),s.cipher()[0])
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            res=b""
            while True:
                d=s.recv(4096)
                if not d: break
                res+=d
            return True,res.decode()
    except (ssl.SSLError,OSError) as e: return False,getattr(e,"verify_message",None) or getattr(e,"reason",None) or str(e)
srv,port=serve()
log("TASK 4.1 normal calls")
ok,res=client(port,"/status",cert=False,show=True); log(res.replace("\r",""))
ok,res=client(port,"/patient/2041",show=True); log(res.split("\r\n")[0],res.split("\r\n\r\n")[1])
def s_client(*extra):
    return subprocess.run(["openssl","s_client","-connect",f"127.0.0.1:{port}","-servername","localhost","-CAfile","root.pem","-verify_hostname","localhost","-cert","client.pem","-key","client.key","-cert_chain","inter.pem",*extra],input="Q\n",capture_output=True,text=True,timeout=20).stdout
save("inter.pem",inter)
out=s_client("-showcerts")
log("\nSERVER CHAIN AND CLIENT-SIDE VALIDATION")
for l in out.splitlines():
    if re.match(r"\s*(depth|verify|\d s:|\s+i:|Verif|Server Temp Key|Peer signature type|New,)",l): log(" ",l.strip())
log("checks: chain to SVD Lab Root CA, signatures, validity dates, CA constraints, serverAuth usage, hostname = localhost")
msg=s_client("-msg","-tls1_3")
L=[l for l in msg.splitlines() if re.match(r"(>>>|<<<) ",l) and ("Handshake" in l or "ChangeCipher" in l or "ApplicationData" in l.replace(" ",""))]
log("\nTASK 4.2 HANDSHAKE MESSAGES (openssl -msg; >>> client sends, <<< server sends)")
for l in L[:14]: log(" ",l.replace("TLS 1.3, ","").replace("TLS 1.0, ",""))
sequence("Task04","handshake.png","TLS 1.3 handshake",["Client","Server"],[(0,1,"ClientHello + key share (clear)"),(1,0,"ServerHello + key share (clear)"),(1,0,"EncryptedExtensions, CertificateRequest"),(1,0,"Certificate, CertificateVerify, Finished (encrypted)"),(0,1,"Certificate, CertificateVerify, Finished (encrypted)"),(0,1,"application data (encrypted)")])
log("\nTASK 4.3 predictions first, then execution")
rows=[]
def case(n,pred,res,why): rows.append([n,pred,res,why]); log(f"[{n}] predicted: {pred} | observed: {res} ({why})")
s2,p2=serve("expired"); ok,r=client(p2,"/status"); case("(a) expired server certificate","fail at certificate validation","connected" if ok else "failed",r.split("\r\n")[0] if ok else r)
ok,r=client(port,"/status",host="127.0.0.1"); case("(b) connect using IP address","fail at name check","connected" if ok else "failed",r.split("\r\n")[0] if ok else r)
s3,p3=serve(lo=ssl.TLSVersion.TLSv1,hi=ssl.TLSVersion.TLSv1,ciphers="DEFAULT:@SECLEVEL=0"); ok,r=client(p3,"/status"); case("(c) server limited to TLS 1.0","fail at version negotiation","connected" if ok else "failed",r.split("\r\n")[0] if ok else r)
ok,r=client(port,"/patient/2041",cert=False); case("(d) no client certificate","handshake ok, HTTP 403","connected" if ok else "failed",r.split("\r\n")[0] if ok else r)
table("Task04","predictions","Predictions and results",["change","prediction","observed","reason / status"],rows,[.27,.25,.1,.38])
log("\nTASK 4.4 downgrade experiment (localhost only)")
weak=dict(lo=ssl.TLSVersion.TLSv1,ciphers="AES128-SHA:@SECLEVEL=0")
def weak_client(p):
    c=ssl.create_default_context(cafile="root.pem"); c.minimum_version=ssl.TLSVersion.TLSv1; c.maximum_version=ssl.TLSVersion.TLSv1; c.set_ciphers("AES128-SHA:@SECLEVEL=0")
    try:
        with socket.create_connection(("127.0.0.1",p),5) as raw, c.wrap_socket(raw,server_hostname="localhost") as s: return f"CONNECTED with {s.version()} {s.cipher()[0]}"
    except (ssl.SSLError,OSError) as e: return "REFUSED: "+str(getattr(e,"reason",e))
s4,p4=serve(lo=ssl.TLSVersion.TLSv1,ciphers="DEFAULT:AES128-SHA:@SECLEVEL=0"); log("weak server, weak-only client:",weak_client(p4))
log("fixed server, weak-only client:",weak_client(port))
for s in (srv,s2,s3,s4): s.shutdown(); s.server_close()
os.chdir(H); shutil.rmtree(W)
