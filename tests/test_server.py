#!/usr/bin/env python3
"""Attacks a real ReVPN-engine server over loopback. No root needed.
Usage: test_server.py <path to ReVPN-engine>"""
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import revpn_proto as rp  # noqa: E402

ENGINE = os.path.abspath(sys.argv[1])
FRAME = bytes([rp.F_DATA]) + b"opaque end-to-end frame"


class Server:
    def __init__(self, n_clients=0):
        self.dir = tempfile.mkdtemp(prefix="revpn-test-")
        self.key, self.auth = self.dir + "/k", self.dir + "/auth"
        self.pub = rp.server_key(subprocess.check_output(
            [ENGINE, "--mode", "pubkey", "--key-file", self.key], stderr=subprocess.DEVNULL, text=True))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        self.addr = ("127.0.0.1", s.getsockname()[1])
        s.close()
        self.clients = [rp.Client(self.addr, self.pub) for _ in range(n_clients)]
        self.allow(self.clients)
        self.start()

    def allow(self, clients):
        tmp = self.auth + ".new"
        with open(tmp, "w") as f:
            for c in clients:
                f.write(f"{c.pub_b64} 10.9.0.{self.clients.index(c) + 2} c{self.clients.index(c)}\n")
        os.replace(tmp, self.auth)

    def start(self):
        self.log = open(self.dir + "/log", "a")
        self.p = subprocess.Popen([ENGINE, "--mode", "server", "--bind", f"127.0.0.1:{self.addr[1]}",
                                   "--workers", "2", "--key-file", self.key, "--authorized", self.auth],
                                  stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)
        for _ in range(50):
            if "Worker 1" in self.text():
                break
            time.sleep(0.05)
        time.sleep(0.1)

    def text(self):
        return open(self.dir + "/log").read()

    def online(self):  # clients that ever registered
        return len(re.findall(r"\+ Client", self.text()))

    def stop(self):
        alive = self.p.poll() is None
        self.p.terminate()
        self.p.wait(5)
        return alive

    def up(self, *ids):
        for i in ids:
            assert self.clients[i].connect(), "authorized client could not connect"
            self.clients[i].register()
        for i in ids:
            self.clients[i].recv_all(0.2)


def got(msgs, kind):
    return [m for m in msgs if m[0] == kind]


def t_register_and_relay(s):
    """authorized clients connect, get the peer list, and can relay"""
    a, b = s.clients[:2]
    assert a.connect()
    a.register()
    m = a.recv_all()
    w = got(m, rp.IN_WELCOME)
    assert w and w[0][1:5] == socket.inet_aton("10.9.0.2")
    ents = [rp.PEER_ENT.unpack_from(x, 1) for x in got(m, rp.IN_PEERS)]
    assert any(e[0] == rp.raw_pub(b.priv) and e[5] == 0 for e in ents)
    s.up(1)
    a.recv_all(0.1)
    a.send(rp.relay("10.9.0.3", FRAME))
    r = got(b.recv_all(), rp.IN_RELAY)
    assert r == [rp.relay("10.9.0.2", FRAME)], r   # source filled in by the server


def t_unknown_device(s):
    """a valid handshake from a key that isn't listed gets silence"""
    x = rp.Client(s.addr, s.pub)
    assert not x.connect(timeout=0.3, tries=3)
    assert "Rejected unknown device " + x.pub_b64 in s.text()


def t_wrong_server_key(s):
    """a client expecting another server never gets a session"""
    c = s.clients[0]
    c.server_pub = rp.raw_pub(rp.X25519PrivateKey.generate())
    assert not c.connect(timeout=0.3, tries=2)
    c.server_pub = s.pub


def t_v1_packets(s):
    """every protocol v1 packet is ignored, even from a connected address"""
    s.up(0, 1)
    a, b = s.clients[:2]
    ip = socket.inet_aton
    reg = struct.pack("<BI4sH4s35s", 1, 7, ip("10.9.0.3"), 0, b"\0" * 4, b"\0" * 35)
    data = struct.pack("<B4s4sH", 0x20, ip("10.9.0.2"), ip("10.9.0.3"), 40) + b"E" * 40
    for p in (reg, data, b"\x21" + data[1:] + b"\0" * 8, b"\x03" + b"\0" * 10, b"\x05" + b"\0" * 4):
        a.sock.sendto(p, s.addr)
    assert a.recv_raw(0.3) is None and b.recv_raw(0.1) is None


def t_replay(s):
    """replayed data and replayed handshakes do nothing"""
    s.up(0, 1)
    a, b = s.clients[:2]
    pkt = a.seal(rp.relay("10.9.0.3", FRAME))
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.sock.sendto(pkt, s.addr)
    for _ in range(5):
        other.sendto(pkt, s.addr)
    assert len(got(b.recv_all(), rp.IN_RELAY)) == 1
    init = a.init_packet()
    a.sock.sendto(init, s.addr)
    assert a.recv_raw(0.5)[0] == rp.F_RESP
    other.settimeout(0.4)
    other.sendto(init, s.addr)
    try:
        assert not other.recv(999), "replayed handshake was answered"
    except TimeoutError:
        pass
    # ...and the live session, and where its traffic goes, are unaffected
    b.send(rp.relay("10.9.0.2", FRAME))
    assert len(got(a.recv_all(), rp.IN_RELAY)) == 1


def t_unconfirmed_handshake(s):
    """traffic only moves to a new key/address once the client proves it has the key"""
    s.up(0, 1)
    a, b = s.clients[:2]
    thief = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    thief.sendto(a.init_packet(), s.addr)       # captured and sent from elsewhere first
    thief.settimeout(0.5)
    assert thief.recv(999)[0] == rp.F_RESP      # useless without a's private key
    b.send(rp.relay("10.9.0.2", FRAME))
    assert len(got(a.recv_all(), rp.IN_RELAY)) == 1


def t_source_spoofing(s):
    """a client can't pick its relay source, relay to itself, or nest odd frames"""
    s.up(0, 1)
    a, b = s.clients[:2]
    a.send(rp.relay("10.9.0.2", FRAME))
    a.send(rp.relay("10.9.0.99", FRAME))
    a.send(rp.relay("10.9.0.3", b"\x01not a v2 frame"))
    a.send(rp.relay("10.9.0.3", b""))
    a.send(bytes([rp.IN_RELAY]))
    a.send(b"")
    a.send(bytes([rp.IN_REGISTER]))
    a.send(b"\xff" * 50)
    assert not got(a.recv_all(), rp.IN_RELAY) and not got(b.recv_all(0.1), rp.IN_RELAY)


def t_roaming(s):
    """a client that changes address keeps its session"""
    s.up(0, 1)
    a, b = s.clients[:2]
    a.sock.close()
    a.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.sock.bind(("127.0.0.1", 0))
    a.register()
    assert got(a.recv_all(), rp.IN_WELCOME)
    b.send(rp.relay("10.9.0.2", FRAME))
    assert got(a.recv_all(), rp.IN_RELAY)


def t_rekey(s):
    """a second handshake replaces the key without losing late packets"""
    s.up(0, 1)
    a, b = s.clients[:2]
    late = a.seal(rp.relay("10.9.0.3", FRAME))
    a.idx += 1
    a.ctr = 0
    assert a.connect()
    a.register()
    assert got(a.recv_all(), rp.IN_WELCOME)
    a.sock.sendto(late, s.addr)
    a.send(rp.relay("10.9.0.3", FRAME))
    assert len(got(b.recv_all(), rp.IN_RELAY)) == 2


def t_revocation(s):
    """removing a device cuts it off without a restart; adding one lets it in"""
    s.up(0, 1)
    a, b = s.clients[:2]
    s.allow([b])
    time.sleep(3)
    a.register()
    assert not a.recv_all(0.4), "revoked client still served"
    a.idx += 1
    assert not a.connect(timeout=0.3, tries=2)
    b.recv_all(0.1)
    b.register()
    assert not got(b.recv_all(), rp.IN_PEERS), "revoked client still announced"
    s.allow([a, b])
    time.sleep(3)
    assert a.connect()


def t_garbage(s):
    """random and mutated packets neither crash nor disturb the server"""
    s.up(0, 1)
    a, b = s.clients[:2]
    x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    good = [a.init_packet(), a.seal(rp.relay("10.9.0.3", FRAME), ctr=1 << 40)]
    for i in range(6000):
        if i % 3:
            p = bytearray(good[i % 2])
            p[os.urandom(1)[0] % len(p)] ^= 1 + os.urandom(1)[0] % 255
            p = p[:1 + int.from_bytes(os.urandom(2), "little") % len(p)] if i % 5 == 0 else p
        else:
            p = bytes([0x40 + i % 6]) + os.urandom(i % 1500)
        x.sendto(p, s.addr)
        if i % 200 == 0:
            time.sleep(0.01)
    time.sleep(0.3)
    a.recv_all(0.1)
    b.recv_all(0.1)
    a.send(rp.relay("10.9.0.3", FRAME))
    assert len(got(b.recv_all(), rp.IN_RELAY)) == 1


def t_flood_limit(s):
    """one address can't make the server do unlimited key exchanges"""
    x = rp.Client(s.addr, s.pub, priv=s.clients[0].priv)
    pkts = [x.init_packet() for _ in range(600) if not time.sleep(0.00001)]
    for p in pkts:
        x.sock.sendto(p, s.addr)
    n = 0
    while x.recv_raw(0.4):
        n += 1
    assert 50 <= n <= 200, n


def run(t):
    s = Server(2)
    err = None
    try:
        t(s)
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}"
    if not s.stop() and not err:
        err = "server died"
    return t, err, s.dir


tests = [v for k, v in list(globals().items()) if k.startswith("t_")]
with ThreadPoolExecutor(len(tests)) as ex:
    res = list(ex.map(run, tests))
for t, err, d in res:
    print(("FAIL " if err else "ok   ") + t.__doc__ + (f"\n       {err}   (log: {d}/log)" if err else ""))
bad = sum(1 for r in res if r[1])
print(f"server: {len(res)} tests, {bad} failed")
sys.exit(1 if bad else 0)
