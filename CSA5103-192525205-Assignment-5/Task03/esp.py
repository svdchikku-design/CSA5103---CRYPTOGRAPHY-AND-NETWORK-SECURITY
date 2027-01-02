"""ESP-like tunnel-mode processor (simulation, AES-256-GCM). Lab use only."""
import os, struct, socket
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
W = 32; SEQ_MAX = 2**32 - 1
def checksum(b):
    s = sum(struct.unpack(f">{len(b)//2}H", b))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF
def ipv4(src, dst, proto, payload, ttl=64):
    h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20+len(payload), 1, 0, ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack(">H", checksum(h)) + h[12:] + payload
class SA:
    def __init__(self, spi, key, salt, src, dst):
        self.spi, self.key, self.salt, self.src, self.dst = spi, key, salt, src, dst
        self.seq = 0; self.highest = 0; self.bitmap = 0
def send(sa, inner):
    if sa.seq >= SEQ_MAX: raise OverflowError("sequence space exhausted: rekey required")
    sa.seq += 1
    iv = struct.pack(">Q", sa.seq)
    pad = (-(len(inner)+2)) % 4
    plain = inner + bytes(range(1, pad+1)) + bytes([pad, 4])
    hdr = struct.pack(">II", sa.spi, sa.seq)
    return ipv4(sa.src, sa.dst, 50, hdr + iv + AESGCM(sa.key).encrypt(sa.salt + iv, plain, hdr))
def receive(sad, packet, log):
    """Returns inner packet or None. The peer gets no reply or reason; details go only to the local log."""
    esp = packet[20:]
    if len(esp) < 32: log.append("DROP malformed"); return None
    spi, seq = struct.unpack(">II", esp[:8])
    sa = sad.get(spi)
    if sa is None: log.append(f"DROP spi=0x{spi:08x} unknown SPI"); return None
    try: plain = AESGCM(sa.key).decrypt(sa.salt + esp[8:16], esp[16:], esp[:8])
    except Exception: log.append(f"DROP spi=0x{spi:08x} seq={seq} ICV failure"); return None
    if seq == 0: log.append("DROP seq=0"); return None
    if seq > sa.highest:
        sa.bitmap = ((sa.bitmap << (seq - sa.highest)) | 1) & ((1 << W) - 1); sa.highest = seq
    else:
        d = sa.highest - seq
        if d >= W: log.append(f"DROP seq={seq} older than window (d={d})"); return None
        if sa.bitmap >> d & 1: log.append(f"DROP seq={seq} replay (d={d})"); return None
        sa.bitmap |= 1 << d
    log.append(f"ACCEPT spi=0x{spi:08x} seq={seq} highest={sa.highest} window={sa.bitmap:0{W}b} ICV=ok")
    return plain[:-(plain[-2]+2)]
