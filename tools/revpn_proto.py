"""
Independent Python implementation of ReVPN's wire protocol v2, used by the
load generator and the server tests. See engine/secure.hpp for the format.
Needs the `cryptography` package (sudo apt install python3-cryptography).
"""
import base64
import hashlib
import hmac
import os
import socket
import struct
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

F_INIT, F_RESP, F_CTL, F_DATA = 0x41, 0x42, 0x43, 0x44
IN_KEEP, IN_REGISTER, IN_WELCOME, IN_PEERS, IN_RELAY, IN_DATA = range(6)
PEER_ENT = struct.Struct("<32s4s4sHiB")


def raw_pub(priv):
    return priv.public_key().public_bytes_raw()


def dh(priv, pub):
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


def nonce(n):
    return b"\0" * 4 + struct.pack("<Q", n)


def hkdf2(ck, ikm):
    prk = hmac.digest(ck, ikm, "sha256")
    a = hmac.digest(prk, b"\x01", "sha256")
    return a, hmac.digest(prk, a + b"\x02", "sha256")


def mac1(responder_pub, data):
    k = hashlib.blake2b(b"ReVPN v2 mac1", key=responder_pub, digest_size=32).digest()
    return hashlib.blake2b(data, key=k, digest_size=16).digest()


class Noise:
    """Initiator side of Noise_IK_25519_ChaChaPoly_SHA256."""

    def __init__(self, priv, rs):
        self.h = self.ck = b"Noise_IK_25519_ChaChaPoly_SHA256"
        self.s, self.rs = priv, rs
        self.mix_hash(b"ReVPN wire protocol v2")
        self.mix_hash(rs)

    def mix_hash(self, d):
        self.h = hashlib.sha256(self.h + d).digest()

    def mix_key(self, ikm):
        self.ck, self.k = hkdf2(self.ck, ikm)

    def enc(self, pt):
        c = ChaCha20Poly1305(self.k).encrypt(nonce(0), pt, self.h)
        self.mix_hash(c)
        return c

    def dec(self, ct):
        p = ChaCha20Poly1305(self.k).decrypt(nonce(0), ct, self.h)
        self.mix_hash(ct)
        return p

    def write1(self, payload):
        self.e = X25519PrivateKey.generate()
        out = raw_pub(self.e)
        self.mix_hash(out)
        self.mix_key(dh(self.e, self.rs))
        out += self.enc(raw_pub(self.s))
        self.mix_key(dh(self.s, self.rs))
        return out + self.enc(payload)

    def read2(self, msg):
        re = msg[:32]
        self.mix_hash(re)
        self.mix_key(dh(self.e, re))
        self.mix_key(dh(self.s, re))
        return self.dec(msg[32:])

    def split(self):
        return hkdf2(self.ck, b"")


class Client:
    def __init__(self, server, server_pub, priv=None, stamp=None):
        self.server, self.server_pub = server, server_pub
        self.priv = priv or X25519PrivateKey.generate()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1" if server[0].startswith("127.") else "0.0.0.0", 0))
        self.idx = struct.unpack("<I", os.urandom(4))[0] or 1
        self.ctr = 0
        self.stamp = stamp

    @property
    def pub_b64(self):
        return base64.b64encode(raw_pub(self.priv)).decode()

    def init_packet(self):
        self.noise = Noise(self.priv, self.server_pub)
        stamp = self.stamp or time.time_ns() // 1000
        p = bytes([F_INIT]) + self.noise.write1(struct.pack("<QI", stamp, self.idx))
        return p + mac1(self.server_pub, p)

    def finish(self, resp):
        assert resp[0] == F_RESP and struct.unpack("<I", resp[1:5])[0] == self.idx
        self.ridx = struct.unpack("<I", self.noise.read2(resp[5:]))[0]
        self.tx, self.rx = (ChaCha20Poly1305(k) for k in self.noise.split())

    def connect(self, timeout=1.0, tries=5):
        for _ in range(tries):
            self.sock.sendto(self.init_packet(), self.server)
            r = self.recv_raw(timeout)
            if r and r[0] == F_RESP:
                self.finish(r)
                return True
        return False

    def seal(self, pt, ctr=None):
        c = self.ctr if ctr is None else ctr
        if ctr is None:
            self.ctr += 1
        return struct.pack("<BIQ", F_DATA, self.ridx, c) + self.tx.encrypt(nonce(c), pt, None)

    def send(self, pt):
        self.sock.sendto(self.seal(pt), self.server)

    def register(self):
        self.send(bytes([IN_REGISTER]) + struct.pack("<i", 0))

    def open(self, pkt):
        c = struct.unpack("<Q", pkt[5:13])[0]
        return self.rx.decrypt(nonce(c), pkt[13:], None)

    def recv_raw(self, timeout):
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(65536)
        except (TimeoutError, socket.timeout):
            return None

    def recv_all(self, timeout=0.4):
        """Every decrypted message that arrives until `timeout` of silence."""
        out = []
        while (r := self.recv_raw(timeout)) is not None:
            if r[0] == F_DATA:
                out.append(self.open(r))
        return out


def relay(dst_ip, frame):
    return bytes([IN_RELAY]) + socket.inet_aton(dst_ip) + frame


def server_key(text):
    return base64.b64decode(text)
