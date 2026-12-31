#!/usr/bin/env python3
"""Minimal SOCKS5 forwarder for the Windows CI reverse-chain test.

Stands in for the Aether SOCKS5 leg in the TUN part of the test
(the real Aether leg is proven separately in the same CI step by a
WARP trace through the real aether.exe SOCKS5, because a mock
Windscribe proxy on loopback cannot be reached from inside WARP).
Accepts SOCKS5 CONNECT (IPv4/domain) and relays to the target.

Usage: socks5_forwarder.py <port>
"""

import socket
import struct
import sys
import threading


def relay(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (src, dst):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def recv_exact(sock, count):
    buf = b""
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def handle(client):
    try:
        client.settimeout(30)
        ver, nmethods = recv_exact(client, 2)
        if ver != 0x05:
            return
        recv_exact(client, nmethods)
        client.sendall(b"\x05\x00")
        ver, cmd, _rsv, atyp = recv_exact(client, 4)
        if ver != 0x05 or cmd != 0x01:
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        if atyp == 0x01:
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif atyp == 0x03:
            length = recv_exact(client, 1)[0]
            host = recv_exact(client, length).decode()
        elif atyp == 0x04:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = struct.unpack(">H", recv_exact(client, 2))[0]
        upstream = socket.create_connection((host, port), timeout=20)
        client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        client.settimeout(None)
        upstream.settimeout(None)
        thread = threading.Thread(target=relay, args=(upstream, client), daemon=True)
        thread.start()
        relay(client, upstream)
        thread.join(timeout=5)
    except (OSError, ConnectionError):
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def main():
    port = int(sys.argv[1])
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(64)
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
