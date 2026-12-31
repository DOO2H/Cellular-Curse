#!/usr/bin/env python3
"""Parallel HTTP range downloader mimicking a PS5 (N connections, repeated ranges).
Usage: parallel_dl.py URL CONNS SECONDS [IDLE_CONNS]
Prints per-10s throughput timeline (MB/s) and totals. Loops over the file until SECONDS elapsed.
"""
import socket, sys, threading, time, re
from urllib.parse import urlparse

url = sys.argv[1]
conns = int(sys.argv[2])
duration = float(sys.argv[3])
idle = int(sys.argv[4]) if len(sys.argv) > 4 else 0
CHUNK = 32 * 1024 * 1024

pu = urlparse(url)
host = pu.hostname
port = pu.port or 80
path = pu.path + (("?" + pu.query) if pu.query else "")

def resolve(h):
    return socket.gethostbyname(h)

ip = resolve(host)

def head_size():
    s = socket.create_connection((ip, port), 10)
    s.sendall(f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while True:
        d = s.recv(4096)
        if not d:
            break
        data += d
    s.close()
    m = re.search(rb"Content-Length: (\d+)", data, re.I)
    return int(m.group(1))

size = head_size()
lock = threading.Lock()
total = [0]
buckets = {}
errors = [0]
t0 = time.monotonic()
stop_at = t0 + duration

def worker(idx):
    off = (idx * CHUNK) % max(size - CHUNK, 1)
    while time.monotonic() < stop_at:
        try:
            s = socket.create_connection((ip, port), 10)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            end = min(off + CHUNK, size) - 1
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nRange: bytes={off}-{end}\r\nConnection: close\r\n\r\n".encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = s.recv(65536)
                if not d:
                    break
                buf += d
            hdr, _, rest = buf.partition(b"\r\n\r\n")
            if b" 206 " not in hdr.split(b"\r\n")[0] and b" 200 " not in hdr.split(b"\r\n")[0]:
                errors[0] += 1
            n = len(rest)
            with lock:
                total[0] += n
                b = int((time.monotonic() - t0) // 10)
                buckets[b] = buckets.get(b, 0) + n
            while time.monotonic() < stop_at:
                d = s.recv(262144)
                if not d:
                    break
                with lock:
                    total[0] += d.__len__()
                    b = int((time.monotonic() - t0) // 10)
                    buckets[b] = buckets.get(b, 0) + len(d)
            s.close()
            off = (end + 1) % max(size - CHUNK, 1)
        except Exception:
            errors[0] += 1
            time.sleep(0.2)

def idle_worker():
    # Mimic background keep-alive connections: open, request tiny range, hold open.
    socks = []
    try:
        s = socket.create_connection((ip, port), 10)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-0\r\n\r\n".encode())
        s.settimeout(1)
        try:
            s.recv(4096)
        except Exception:
            pass
        socks.append(s)
        while time.monotonic() < stop_at:
            time.sleep(0.5)
    except Exception:
        errors[0] += 1
    for s in socks:
        s.close()

threads = [threading.Thread(target=idle_worker) for _ in range(idle)]
for t in threads:
    t.start()
if idle:
    time.sleep(1.5)
    t0 = time.monotonic()
    stop_at = t0 + duration
workers = [threading.Thread(target=worker, args=(i,)) for i in range(conns)]
for t in workers:
    t.start()
for t in workers:
    t.join()
elapsed = time.monotonic() - t0
line = []
for b in range(int(duration // 10)):
    line.append(f"{b*10}-{(b+1)*10}s:{buckets.get(b,0)/10/1e6:.1f}")
print(f"ip={ip} size={size} conns={conns} idle={idle} total_MB={total[0]/1e6:.1f} avg_MBps={total[0]/elapsed/1e6:.2f} errors={errors[0]}")
print("timeline_MBps " + " ".join(line))
