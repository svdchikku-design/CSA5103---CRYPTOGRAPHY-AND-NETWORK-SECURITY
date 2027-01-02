#!/usr/bin/env python3
"""Command-line front end: keygen NAME | send -s NAME -r NAME[,NAME] IN OUT | receive -u NAME -t NAME[,NAME] IN"""
import sys, os, argparse
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.pgp import *
from common.pki import save
W = os.path.join(os.path.dirname(os.path.abspath(__file__)), "work")
def priv(n): return ser.load_pem_private_key(open(f"{W}/{n}.key", "rb").read(), None)
def pub(n): return ser.load_pem_public_key(open(f"{W}/{n}.pub", "rb").read())
def main(argv=None):
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("name")
    s = sub.add_parser("send"); s.add_argument("-s", required=True); s.add_argument("-r", required=True); s.add_argument("infile"); s.add_argument("outfile")
    r = sub.add_parser("receive"); r.add_argument("-u", required=True); r.add_argument("-t", required=True); r.add_argument("infile")
    a = ap.parse_args(argv); os.makedirs(W, exist_ok=True)
    try:
        if a.cmd == "keygen":
            k = new_key(); save(f"{W}/{a.name}.key", k)
            open(f"{W}/{a.name}.pub", "wb").write(k.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
            print("key id", key_id(k.public_key()).hex())
        elif a.cmd == "send":
            t = {}; text = protect(open(a.infile, "rb").read(), priv(a.s), [pub(n) for n in a.r.split(",")], t)
            open(a.outfile, "wb").write(text)
            for k, v in t.items():
                if k != "parts": print(f"{k}: {v}")
        else:
            trusted = {key_id(pub(n)): (n, pub(n)) for n in a.t.split(",")}
            t = {}; m, who = unprotect(open(a.infile, "rb").read(), priv(a.u), trusted, t)
            print("checks passed:", ", ".join(t["checks"])); print("signature: VALID, signer:", who, t["signer_id"]); print("message:", m[:200].decode(errors="replace"))
        return 0
    except PgpError as e:
        print(f"ERROR {e.code}: {e}", file=sys.stderr); return e.code
    except OSError as e:
        print(f"ERROR 1: {e.strerror}", file=sys.stderr); return 1
if __name__ == "__main__": sys.exit(main())
