import hashlib
def trunc(data, k): return int.from_bytes(hashlib.sha256(data).digest(), "big") >> (256-k)
