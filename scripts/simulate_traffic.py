"""
Safe Localhost (127.0.0.1) Traffic Simulator CLI for SentinelAI NIDS.

Generates controlled, authorized loopback traffic ONLY on `127.0.0.1` so students
and examiners can verify live Scapy packet capture and real-time intrusion alerts
without sending any traffic to external hosts or networks.

Usage:
    .venv\\Scripts\\python.exe scripts\\simulate_traffic.py --mode portscan
    .venv\\Scripts\\python.exe scripts\\simulate_traffic.py --mode all
"""

import argparse
import socket
import threading
import time


def simulate_normal() -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def _server():
        for _ in range(5):
            try:
                srv.settimeout(1.5)
                conn, _ = srv.accept()
                conn.recv(256)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                conn.close()
            except Exception:
                break
        srv.close()

    t = threading.Thread(target=_server, daemon=True)
    t.start()
    count = 0
    for i in range(5):
        c = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        c.sendall(f"GET /ping/{i} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode("utf-8"))
        c.recv(128)
        c.close()
        count += 1
        time.sleep(0.05)
    t.join(timeout=2.0)
    print(f"[NORMAL] Exchanged {count} legitimate HTTP loopback requests on 127.0.0.1:{port}")
    return count


def simulate_portscan() -> int:
    count = 0
    for port in range(38100, 38116):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.03)
        try:
            s.connect_ex(("127.0.0.1", port))
            count += 1
        finally:
            s.close()
    print(f"[PORTSCAN] Probed {count} distinct localhost TCP ports (127.0.0.1:38100-38115)")
    return count


def simulate_bruteforce() -> int:
    count = 0
    for _ in range(12):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.03)
        try:
            s.connect_ex(("127.0.0.1", 22))
            count += 1
        finally:
            s.close()
    print(f"[BRUTEFORCE] Generated {count} rapid SSH port-22 connection attempts on 127.0.0.1:22")
    return count


def simulate_dos() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"SAFE_LOCALHOST_DOS_TEST_DGRAM" * 3
    count = 0
    try:
        for _ in range(80):
            s.sendto(payload, ("127.0.0.1", 39888))
            count += 1
    finally:
        s.close()
    print(f"[DOS] Sent {count} rapid UDP burst datagrams to 127.0.0.1:39888")
    return count


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe Localhost Traffic Generator (127.0.0.1 only)")
    parser.add_argument(
        "--mode",
        choices=["normal", "portscan", "bruteforce", "dos", "all"],
        default="all",
        help="Type of controlled localhost traffic to generate",
    )
    args = parser.parse_args()

    if args.mode in ("normal", "all"):
        simulate_normal()
    if args.mode in ("portscan", "all"):
        simulate_portscan()
    if args.mode in ("bruteforce", "all"):
        simulate_bruteforce()
    if args.mode in ("dos", "all"):
        simulate_dos()
