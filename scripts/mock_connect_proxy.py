#!/usr/bin/env python3
"""Mock HTTP CONNECT proxy for the Windows CI traffic test.

Stands in for a Windscribe HTTPS-proxy server (without TLS/auth
secrets): sing-box's `http` outbound is pointed at this proxy with
TLS disabled in the CI-only config copy, while the shipped route /
DNS / TUN rules stay exactly as generated. Every CONNECT target is
appended to the log file so CI can prove traffic really went
through the proxy (not direct, not just a probe).

Usage: mock_connect_proxy.py <port> <log-file> <ready-file>
"""

import base64
import socket
import sys
import threading

EXPECTED_AUTH = "Basic " + base64.b64encode(b"user:secret").decode()


def log(path, line):
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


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


def handle(client, log_path):
    try:
        client.settimeout(30)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = client.recv(4096)
            if not chunk:
                return
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        method, target = lines[0].split(" ")[:2]
        auth = next(
            (ln.split(":", 1)[1].strip() for ln in lines[1:]
             if ln.lower().startswith("proxy-authorization:")),
            "",
        )
        if method != "CONNECT":
            log(log_path, f"REJECT method={method} target={target}")
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            return
        host, _, port = target.rpartition(":")
        log(log_path, f"CONNECT {target} auth={'ok' if auth == EXPECTED_AUTH else 'bad'}")
        if auth != EXPECTED_AUTH:
            client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            return
        # This process is in the CI config's process_path direct rule,
        # so its egress/DNS bypass the TUN like a remote proxy would.
        upstream = socket.create_connection((host, int(port)), timeout=20)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if rest:
            upstream.sendall(rest)
        client.settimeout(None)
        upstream.settimeout(None)
        thread = threading.Thread(target=relay, args=(upstream, client), daemon=True)
        thread.start()
        relay(client, upstream)
        thread.join(timeout=5)
    except (OSError, ValueError) as exc:
        log(log_path, f"ERROR {exc}")
    finally:
        try:
            client.close()
        except OSError:
            pass


def main():
    port, log_path, ready_path = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(64)
    with open(ready_path, "w", encoding="utf-8") as fh:
        fh.write("ready\n")
    while True:
        client, _ = server.accept()
        threading.Thread(target=handle, args=(client, log_path), daemon=True).start()


if __name__ == "__main__":
    main()
