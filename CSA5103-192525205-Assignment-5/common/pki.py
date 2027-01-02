"""Test certificate authority helpers (keys are generated at run time, never stored in source)."""
import datetime as dt, ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as EKU
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
NOW = dt.datetime.now(dt.timezone.utc); D = lambda n: dt.timedelta(days=n)
def key(): return rsa.generate_private_key(65537, 3072)
def name(cn, email=None):
    a = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if email: a.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))
    return x509.Name(a)
def issue(subject, pub, issuer_cert, issuer_key, ca=False, email=None, dns=None, usage=None, nb=None, na=None, pathlen=None):
    iname = issuer_cert.subject if issuer_cert else subject
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(iname).public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(nb or NOW - D(1)).not_valid_after(na or NOW + D(90))
         .add_extension(x509.BasicConstraints(ca, pathlen if ca else None), True)
         .add_extension(x509.KeyUsage(not ca, False, not ca, False, False, ca, ca, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False))
    if email: b = b.add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), False)
    if dns: b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), False)
    if usage: b = b.add_extension(x509.ExtendedKeyUsage([usage]), False)
    return b.sign(issuer_key, hashes.SHA256())
def crl(ca_cert, ca_key, serials):
    b = x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject).last_update(NOW - D(1)).next_update(NOW + D(7))
    for s in serials: b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(NOW - D(1)).build())
    return b.sign(ca_key, hashes.SHA256())
def save(path, obj):
    if hasattr(obj, "private_bytes"):
        data = obj.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        with open(path, "wb", opener=lambda p, f: __import__("os").open(p, f, 0o600)) as fh: fh.write(data)
    else: open(path, "wb").write(obj.public_bytes(ser.Encoding.PEM))
    return path
def hierarchy():
    rk, ik = key(), key()
    root = issue(name("SVD Lab Root CA"), rk.public_key(), None, rk, True, pathlen=1, na=NOW + D(900))
    inter = issue(name("SVD Lab Issuing CA"), ik.public_key(), root, rk, True, pathlen=0, na=NOW + D(400))
    return (root, rk), (inter, ik)
