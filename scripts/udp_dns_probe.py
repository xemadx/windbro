#!/usr/bin/env python3
"""Real UDP DNS probe for CI: sends one DNS query over UDP to the
given resolver and prints the round-trip. Used through the TUN to
prove UDP really rides the tunnel (calls/games path)."""

import socket
import sys
import time


def main() -> int:
    server = sys.argv[1] if len(sys.argv) > 1 else "1.1.1.1"
    query = bytearray([0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
    for label in (b"example", b"com"):
        query.append(len(label))
        query.extend(label)
    query.extend([0, 0, 1, 0, 1])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(15)
    started = time.monotonic()
    sock.sendto(bytes(query), (server, 53))
    data, _addr = sock.recvfrom(2048)
    elapsed_ms = (time.monotonic() - started) * 1000
    if len(data) < 12 or data[0] != 0x42 or data[1] != 0x42 or not data[2] & 0x80:
        print(f"bad DNS answer: {data[:16]!r}", file=sys.stderr)
        return 1
    answers = int.from_bytes(data[6:8], "big")
    print(f"udp dns ok server={server} answers={answers} rtt_ms={elapsed_ms:.0f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
