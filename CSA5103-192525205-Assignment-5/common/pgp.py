"""PGP-style engine: sign -> compress -> AES-256-GCM once -> RSA-OAEP wrap per recipient -> base64.
Library primitives; message format, ordering and checks are our own. Lab use only."""
import os, json, base64, zlib, hashlib, struct
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
PSS = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
MAGIC = b"SVD-PGP1"; MAX_PLAIN = 10_000_000

class PgpError(Exception):
    def __init__(self, code, msg): super().__init__(msg); self.code = code

def new_key(): return rsa.generate_private_key(65537, 3072)
def key_id(pub):
    return hashlib.sha256(pub.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).digest()[:8]
def _tlv(*parts): return b"".join(struct.pack(">I", len(p)) + p for p in parts)
def _untlv(b, n):
    out, i = [], 0
    for _ in range(n):
        if i + 4 > len(b): raise PgpError(2, "malformed message")
        ln = struct.unpack(">I", b[i:i+4])[0]; i += 4
        if i + ln > len(b): raise PgpError(2, "malformed message")
        out.append(b[i:i+ln]); i += ln
    if i != len(b): raise PgpError(2, "trailing data")
    return out

def protect(message, signer_priv, recipient_pubs, trace=None):
    if not recipient_pubs: raise PgpError(2, "no recipients")
    sig = signer_priv.sign(message, PSS, hashes.SHA256())
    body = _tlv(key_id(signer_priv.public_key()), sig, message)
    comp = zlib.compress(body, 9)
    ks, nonce = AESGCM.generate_key(256), os.urandom(12)
    packets = b"".join(key_id(p) + p.encrypt(ks, OAEP) for p in recipient_pubs)
    head = MAGIC + struct.pack(">H", len(recipient_pubs))
    ct = AESGCM(ks).encrypt(nonce, comp, head + packets)          # header and key packets are authenticated
    blob = head + _tlv(packets, nonce, ct)
    text = base64.b64encode(blob)
    if trace is not None:
        trace.update(session_key_id=hashlib.sha256(b"id" + ks).hexdigest()[:16], plain=len(message), signature=len(sig),
                     before_compress=len(body), after_compress=len(comp), key_packets=len(packets), ciphertext=len(ct),
                     binary=len(blob), base64=len(text), public_ops=1 + len(recipient_pubs), symmetric_ops=1,
                     parts=(head, packets, nonce, ct))
    return text

def unprotect(text, my_priv, trusted, trace=None):
    """trusted: {key_id: (owner name, public key)} - only keys the receiver has validated."""
    try: blob = base64.b64decode(text, validate=True)
    except Exception: raise PgpError(2, "bad base64 encoding")
    if blob[:8] != MAGIC or len(blob) < 10: raise PgpError(2, "not a protected message")
    head, n = blob[:10], struct.unpack(">H", blob[8:10])[0]
    packets, nonce, ct = _untlv(blob[10:], 3)
    mine, size = key_id(my_priv.public_key()), 8 + 384
    if n == 0 or len(packets) != n * size: raise PgpError(2, "bad key packet list")
    for i in range(n):
        p = packets[i*size:(i+1)*size]
        if p[:8] == mine: break
    else: raise PgpError(3, "you are not a recipient of this message")
    try: ks = my_priv.decrypt(p[8:], OAEP)
    except Exception: raise PgpError(4, "session key cannot be decrypted")
    try: comp = AESGCM(ks).decrypt(nonce, ct, head + packets)
    except Exception: raise PgpError(5, "integrity check failed: message or header altered")
    d = zlib.decompressobj(); body = d.decompress(comp, MAX_PLAIN)
    if not d.eof or d.unconsumed_tail: raise PgpError(2, "compressed data too large or truncated")
    signer_id, sig, message = _untlv(body, 3)
    if signer_id not in trusted: raise PgpError(6, "signer key " + signer_id.hex() + " is not in your validated key ring")
    owner, pub = trusted[signer_id]
    try: pub.verify(sig, message, PSS, hashes.SHA256())
    except Exception: raise PgpError(7, "signature verification failed")
    if trace is not None:
        trace.update(checks=["encoding", "header", "recipient", "session key", "GCM tag", "size limit", "signer trusted", "signature"],
                     session_key_id=hashlib.sha256(b"id" + ks).hexdigest()[:16], signer=owner, signer_id=signer_id.hex())
    return message, owner
