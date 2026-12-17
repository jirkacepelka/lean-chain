#!/usr/bin/env python3
"""
1-Hour Concurrent 3-Node Endurance Runner for LeanChain ($LEAN):
  - ZimaOS Archive Node   (192.168.0.98:19001, GUI :18080)
  - ZimaOS Stateless Node (192.168.0.98:19002, GUI :18081)
  - Local PC Stateless    (127.0.0.1:19003)

Usage:
  python stress_3nodes.py                        # Default: 60 minutes
  python stress_3nodes.py --duration-minutes 60  # Explicit duration
"""
import argparse
import concurrent.futures
import json
import socket
import struct
import time
import urllib.request

NODES = [
    ("ZimaOS-Archive",   "192.168.0.98", 19001, "http://192.168.0.98:18080/api/status"),
    ("ZimaOS-Stateless", "192.168.0.98", 19002, "http://192.168.0.98:18081/api/status"),
    ("PC-Stateless",     "127.0.0.1",    19003, None),
]


def rpc(host: str, port: int, cmd: str) -> str:
    data = cmd.encode("utf-8")
    with socket.create_connection((host, port), timeout=30.0) as s:
        s.sendall(struct.pack(">I", len(data)) + data)
        hdr = b""
        while len(hdr) < 4:
            c = s.recv(4 - len(hdr))
            if not c:
                raise RuntimeError("EOF")
            hdr += c
        n = struct.unpack(">I", hdr)[0]
        body = b""
        while len(body) < n:
            c = s.recv(n - len(body))
            if not c:
                raise RuntimeError("EOF")
            body += c
        return body.decode("utf-8")


def get_ram_mb(status_url):
    if not status_url:
        return None
    try:
        with urllib.request.urlopen(status_url, timeout=5) as u:
            d = json.loads(u.read().decode())
            return d.get("sys", {}).get("ram_mb")
    except Exception:
        return None


def parse_disk_mb(resp: str) -> str:
    for tok in resp.split():
        if tok.startswith("DISK_MB="):
            return tok.split("=", 1)[1]
    return "?"


def hammer(name: str, host: str, port: int, status_url, duration_secs: float, checkpoint_every: int):
    try:
        _ = rpc(host, port, "STATUS")
    except Exception as ex:
        return (name, f"UNREACHABLE ({ex})")

    t0 = time.perf_counter()
    deadline = t0 + duration_secs
    last_log = t0
    blocks = 0
    txs = 0
    bloom_fp = 0

    while time.perf_counter() < deadline:
        r = rpc(host, port, "BATCH 1000")
        if r.startswith("OK"):
            blocks += 1
            txs += 1000
            if blocks % checkpoint_every == 0:
                rpc(host, port, "CHECKPOINT")
        elif "duplicateNullifier" in r:
            bloom_fp += 1
        else:
            return (name, f"ERROR at block {blocks}: {r}")

        now = time.perf_counter()
        if now - last_log >= 30.0:
            last_log = now
            dt = now - t0
            ram = get_ram_mb(status_url)
            ram_s = f" | RAM={ram} MB" if ram is not None else ""
            disk_s = f" | Disk={parse_disk_mb(r)} MB" if r.startswith("OK") else ""
            fp_s = f" | BloomFP={bloom_fp}" if bloom_fp > 0 else ""
            print(f"[{dt/60:5.1f}m] [{name:16s}] {txs:>10,} TXs | {int(txs/dt):>6,} TPS{ram_s}{disk_s}{fp_s}", flush=True)

    # Final checkpoint
    try:
        rpc(host, port, "CHECKPOINT")
    except Exception:
        pass
    dt = time.perf_counter() - t0
    st1 = rpc(host, port, "STATUS")
    ram = get_ram_mb(status_url)
    ram_s = f" | RAM={ram} MB" if ram is not None else ""
    fp_s = f" | BloomFP={bloom_fp}" if bloom_fp > 0 else ""
    return (name, f"{txs:,} TXs in {dt:.1f}s ({int(txs/dt):,} TPS){ram_s}{fp_s}\n    {st1}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration-minutes", type=float, default=60.0, help="Test duration in minutes (default: 60)")
    ap.add_argument("--checkpoint-every", type=int, default=100)
    args = ap.parse_args()

    secs = args.duration_minutes * 60.0
    print(f"=== Starting {args.duration_minutes:.1f}-minute 3-node endurance test ===", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(NODES)) as ex:
        futs = [ex.submit(hammer, *n, secs, args.checkpoint_every) for n in NODES]
        for f in futs:
            name, res = f.result()
            print(f"\n[DONE {name}] {res}", flush=True)


if __name__ == "__main__":
    main()
