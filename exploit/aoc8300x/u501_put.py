#!/usr/bin/env python3
"""u501_put.py - envia arquivo para a TV pelo u501sh (TCP 2223).
Uso: python3 u501_put.py <tv> <remoto> <local> [porta]
"""
import socket, sys, os
def main():
    if len(sys.argv) < 4:
        print("uso: u501_put.py <tv> <remoto> <local> [porta]", file=sys.stderr); return 2
    host, remote, local = sys.argv[1], sys.argv[2], sys.argv[3]
    port = int(sys.argv[4]) if len(sys.argv) > 4 else 2223
    data = open(local, "rb").read()
    s = socket.create_connection((host, port), timeout=15)
    s.settimeout(15)
    try: s.recv(1024)
    except Exception: pass
    s.sendall(("PUT %s %d\n" % (remote, len(data))).encode())
    s.sendall(data)
    print(s.recv(256).decode("utf-8", "replace").strip())
    s.close()
    return 0
if __name__ == "__main__": sys.exit(main())
