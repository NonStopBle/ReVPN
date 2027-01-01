#!/usr/bin/env python3
"""
Synthetic ReVPN client used only for load-testing the relay server.

It performs the real handshake and sends real encrypted frames at a fixed
rate/size/duration (see revpn_proto.py) — no TUN device, no root required.
This lets `ReVPN.sh --stress` hammer the relay path on a single machine with
many "clients" that a TUN-based test could never spin up locally.
"""
import argparse
import base64
import os
import sys
import time

import revpn_proto as rp


def vpn_ip_for(i):  # same formula as stress_test.sh
    return f"10.250.{(i // 250) % 250}.{i % 250 + 2}"


def make_keys(folder, count):
    with open(os.path.join(folder, "authorized_keys"), "w") as auth:
        for i in range(count):
            k = rp.X25519PrivateKey.generate()
            fd = os.open(os.path.join(folder, f"client_{i}.key"), os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(k.private_bytes_raw())
            auth.write(f"{base64.b64encode(rp.raw_pub(k)).decode()} {vpn_ip_for(i)} c{i}\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--make-keys", metavar="DIR", help="create keys for --count clients and exit")
    ap.add_argument("--count", type=int, default=0)
    ap.add_argument("--server", help="ip:port of the ReVPN server")
    ap.add_argument("--server-key")
    ap.add_argument("--key-file")
    ap.add_argument("--dst-vpn", help="VPN IP of the peer to send to")
    ap.add_argument("--duration", type=float, default=10.0)
    ap.add_argument("--rate", type=float, default=500.0, help="packets/sec")
    ap.add_argument("--size", type=int, default=512, help="payload bytes")
    args = ap.parse_args()
    if args.make_keys:
        make_keys(args.make_keys, args.count)
        return

    ip, port = args.server.rsplit(":", 1)
    with open(args.key_file, "rb") as f:
        priv = rp.X25519PrivateKey.from_private_bytes(f.read())
    c = rp.Client((ip, int(port)), rp.server_key(args.server_key), priv=priv)
    if not c.connect(timeout=2):
        sys.exit("no answer from the server")
    c.register()
    c.sock.setblocking(False)

    # The server must see a v2 frame to relay it, but can't look inside
    pkt = rp.relay(args.dst_vpn, bytes([rp.F_DATA]) + os.urandom(max(0, args.size - 1)))
    interval = 1.0 / args.rate if args.rate > 0 else 0
    t_end = time.time() + args.duration
    t_reg = t_next = time.time()
    sent = 0
    while time.time() < t_end:
        try:
            c.send(pkt)
            sent += 1
        except (BlockingIOError, OSError):
            pass
        if time.time() - t_reg > 5:  # stay registered (server TTL is 30s)
            c.register()
            t_reg = time.time()
        try:  # drain inbound traffic so the receive buffer doesn't fill up
            while True:
                c.sock.recv(65536)
        except (BlockingIOError, OSError):
            pass
        if interval:
            t_next += interval
            dt = t_next - time.time()
            if dt > 0:
                time.sleep(dt)
    print(sent)


if __name__ == "__main__":
    main()
