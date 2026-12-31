#!/usr/bin/env python3
"""u501_exec.py - roda um comando no u501sh (TCP 2223) e imprime a saida.
Uso: python3 u501_exec.py <tv> '<comando>' [porta]
"""
import socket, sys
def main():
    if len(sys.argv) < 3:
        print("uso: u501_exec.py <tv> '<comando>' [porta]", file=sys.stderr); return 2
    host, cmd = sys.argv[1], sys.argv[2]
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 2223
    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(2)
    try: s.recv(1024)
    except Exception: pass
    s.sendall(("EXEC " + cmd + "\n").encode())
    buf = b""
    while b"__U501SH_RC=" not in buf:
        try: d = s.recv(65536)
        except socket.timeout: continue
        if not d: break
        buf += d
    print(buf.decode("utf-8", "replace"))
    s.close()
    return 0
if __name__ == "__main__": sys.exit(main())
