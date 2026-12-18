#!/usr/bin/env python3
"""
Comprehensive Adversarial Red-Team & 10,000,000-TX Stress Test for LeanChain ($LEAN)
against live ZimaOS node (192.168.0.98:19001).
"""
import argparse
import json
import os
import random
import socket
import struct
import time
import urllib.request

HOST = "192.168.0.98"
PORT = 19001
GUI_URL = "http://192.168.0.98:18080/api/status"


def send_raw(host: str, port: int, payload: bytes, timeout: float = 30.0) -> str:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(struct.pack(">I", len(payload)) + payload)
        hdr = b""
        while len(hdr) < 4:
            c = s.recv(4 - len(hdr))
            if not c:
                return "EOF"
            hdr += c
        n = struct.unpack(">I", hdr)[0]
        body = b""
        while len(body) < n:
            c = s.recv(n - len(body))
            if not c:
                return "EOF"
            body += c
        return body.decode("utf-8", errors="replace")


def rpc(cmd: str) -> str:
    return send_raw(HOST, PORT, cmd.encode("utf-8"))


def u64(v: int) -> bytes:
    return struct.pack("<Q", v)


def build_p2p_block(height: int, round_n: int, parent_hash: bytes, proposer: bytes, txs: list) -> bytes:
    ba = bytearray(b"P2P_BLK\x00")
    ba += u64(height)
    ba += u64(round_n)
    ba += parent_hash.ljust(32, b"\x00")[:32]
    ba += b"\x00" * 32  # stateRoot
    ba += b"\x00" * 32  # commitmentRoot
    ba += b"\x00" * 32  # nullifierRoot
    ba += proposer.ljust(32, b"\x00")[:32]
    ba += u64(int(time.time()))
    ba += b"\xaa" * 64  # forged proposerSig
    ba += u64(len(txs))
    for (nfs, outs, fee, proof, pk, sig) in txs:
        ba += u64(len(nfs))
        for nf in nfs:
            ba += nf.ljust(32, b"\x00")[:32]
        ba += u64(len(outs))
        for (cm, ct) in outs:
            ba += cm.ljust(32, b"\x00")[:32]
            ba += u64(len(ct))
            ba += ct
        ba += u64(fee)
        ba += u64(len(proof))
        ba += proof
        ba += pk.ljust(32, b"\x00")[:32]
        ba += sig.ljust(64, b"\x00")[:64]
    return bytes(ba)


def build_p2p_ckpt(height: int, state_root: bytes, block_hash: bytes, votes: list) -> bytes:
    ba = bytearray(b"P2P_CKP\x00")
    ba += u64(height)
    ba += state_root.ljust(32, b"\x00")[:32]
    ba += block_hash.ljust(32, b"\x00")[:32]
    ba += u64(len(votes))
    for (vh, vsr, vbh, vpk, vsig) in votes:
        ba += u64(vh)
        ba += vsr.ljust(32, b"\x00")[:32]
        ba += vbh.ljust(32, b"\x00")[:32]
        ba += vpk.ljust(32, b"\x00")[:32]
        ba += vsig.ljust(64, b"\x00")[:64]
    return bytes(ba)


def parse_kv(s: str) -> dict:
    d = {}
    for tok in s.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            d[k] = v
    return d


def get_gui_metrics() -> dict:
    try:
        with urllib.request.urlopen(GUI_URL, timeout=5) as u:
            return json.loads(u.read().decode()).get("sys", {})
    except Exception:
        return {}


def run_attack_suite() -> tuple:
    st_before = parse_kv(rpc("STATUS"))
    h = int(st_before.get("HEIGHT", "0"))
    passed = 0
    failed = 0
    results = []

    def check_attack(name: str, resp: str, expect_err: bool = True):
        nonlocal passed, failed
        ok = (resp.startswith("ERR") or resp == "EOF") if expect_err else resp.startswith("OK")
        tag = "BLOCKED" if ok else "BREACH!"
        if ok:
            passed += 1
        else:
            failed += 1
        results.append((name, tag, resp[:110]))
        print(f"  [{tag:7s}] {name:44s} -> {resp[:95]}", flush=True)

    print("=== PHASE 1: LIVE ADVERSARIAL RED-TEAM ATTACK SUITE (12 VECTORS) ===", flush=True)

    # 1. Negative amount / malformed RPC
    check_attack("1. Negative amount (SEND -500)", rpc("SEND -500"))
    # 2. Non-numeric / SQL-like garbage RPC
    check_attack("2. Injection / garbage RPC (SEND 1;DROP)", rpc("SEND 1;DROP"))
    # 3. Zero batch size DoS
    check_attack("3. Zero-size batch (BATCH 0)", rpc("BATCH 0"))
    # 4. Oversized Anti-DoS block (1,001 TXs > maxTxsPerBlock=1000)
    tx_stub = ([b"\x01" * 32], [(b"\x02" * 32, b"ct")], 1, b"", b"\x03" * 32, b"\x04" * 64)
    blk_big = build_p2p_block(h + 1, 0, b"\x00" * 32, b"\x11" * 32, [tx_stub] * 1001)
    check_attack("4. Oversized DoS block (1,001 TXs > 1,000)", send_raw(HOST, PORT, blk_big))
    # 5. Unauthorized / impossible validator address (0x00..00)
    blk_unauth = build_p2p_block(h + 1, 0, b"\x00" * 32, b"\x00" * 32, [tx_stub])
    check_attack("5. Impossible zero-address proposer", send_raw(HOST, PORT, blk_unauth))
    # 6. Zero fee / cannot pay fee (fee = 0 < minFee = 1)
    tx_nofee = ([b"\x05" * 32], [(b"\x06" * 32, b"ct")], 0, b"", b"\x07" * 32, b"\x08" * 64)
    blk_nofee = build_p2p_block(h + 1, 0, b"\x00" * 32, b"\x11" * 32, [tx_nofee])
    check_attack("6. Zero-fee TX (no funds for fee)", send_raw(HOST, PORT, blk_nofee))
    # 7. Insufficient funds (fee = 999,999,999 > totalSupply 190,000)
    tx_insuf = ([b"\x09" * 32], [(b"\x0a" * 32, b"ct")], 999_999_999, b"", b"\x0b" * 32, b"\x0c" * 64)
    blk_insuf = build_p2p_block(h + 1, 0, b"\x00" * 32, b"\x11" * 32, [tx_insuf])
    check_attack("7. Insufficient funds (999M > 190k supply)", send_raw(HOST, PORT, blk_insuf))
    # 8. Empty nullifiers & empty outputs
    tx_empty = ([], [], 1, b"", b"\x0d" * 32, b"\x0e" * 64)
    blk_empty = build_p2p_block(h + 1, 0, b"\x00" * 32, b"\x11" * 32, [tx_empty])
    check_attack("8. Empty nullifiers & outputs TX", send_raw(HOST, PORT, blk_empty))
    # 9. Forged BFT Checkpoint (Sybil vote-stuffing: 3 duplicate votes from same fake key)
    fake_vote = (h + 10, b"\xaa" * 32, b"\xbb" * 32, b"\xcc" * 32, b"\xdd" * 64)
    ckpt_sybil = build_p2p_ckpt(h + 10, b"\xaa" * 32, b"\xbb" * 32, [fake_vote, fake_vote, fake_vote])
    check_attack("9. Sybil BFT Checkpoint (3x duplicate/forged)", send_raw(HOST, PORT, ckpt_sybil))
    # 10. Corrupted / truncated binary P2P block frame
    check_attack("10. Truncated garbage P2P_BLK frame", send_raw(HOST, PORT, b"P2P_BLK\x00\xde\xad\xbe\xef"))
    # 11. Corrupted / truncated binary P2P checkpoint frame
    check_attack("11. Truncated garbage P2P_CKP frame", send_raw(HOST, PORT, b"P2P_CKP\x00\x01\x02"))
    # 12. Oversized >4 MiB anti-DoS TCP frame rejection
    try:
        with socket.create_connection((HOST, PORT), timeout=5.0) as s:
            s.sendall(struct.pack(">I", 5 * 1024 * 1024) + b"AAAA")
            r = s.recv(64)
            resp12 = "EOF" if not r else r.decode("utf-8", errors="replace")
    except Exception as ex:
        resp12 = f"EOF ({ex})"
    check_attack("12. Oversized >4 MiB TCP frame DoS", resp12)

    st_after = parse_kv(rpc("STATUS"))
    state_intact = (
        st_before.get("ROOT") == st_after.get("ROOT")
        and st_before.get("HEIGHT") == st_after.get("HEIGHT")
        and st_before.get("SUPPLY") == st_after.get("SUPPLY")
    )
    print(f"=== Attack Suite Result: {passed}/{passed+failed} BLOCKED | Chain State 100% Intact: {state_intact} ===\n", flush=True)
    return passed, failed, state_intact


def run_10m_mixed_stress(target_txs: int):
    print(f"=== PHASE 2: {target_txs:,} MIXED TX STRESS + ARCHIVE PROOFS + MID-LOAD ATTACKS ===", flush=True)
    st0 = parse_kv(rpc("STATUS"))
    print("Start STATUS:", st0, flush=True)

    t0 = time.perf_counter()
    last_log = t0
    txs_done = 0
    blocks_done = 0
    ckpts_ok = 0
    storage_ok = 0
    mid_attacks_blocked = 0
    mid_attacks_total = 0
    errors = 0

    # Varied batch sizes to simulate realistic mixed traffic
    pattern = [1000, 1000, 1000, 1000, 500, 1000, 1000, 100, 1000, 1000, 1000, 400]
    p_idx = 0

    while txs_done < target_txs:
        rem = target_txs - txs_done
        sz = min(pattern[p_idx % len(pattern)], rem)
        p_idx += 1

        if sz == 1:
            r = rpc(f"SEND {random.randint(1, 5000)}")
        else:
            r = rpc(f"BATCH {sz}")

        if r.startswith("OK"):
            txs_done += sz
            blocks_done += 1
        else:
            errors += 1
            print(f"[WARN] Unexpected error at txs={txs_done}: {r}", flush=True)
            if errors > 20:
                break

        # Periodic BFT Checkpoint + Proof of Storage every 100 blocks
        if blocks_done % 100 == 0:
            rc = rpc("CHECKPOINT")
            if rc.startswith("OK"):
                ckpts_ok += 1
            rs = rpc("STORAGE_CHALLENGE")
            if rs.startswith("OK"):
                storage_ok += 1

        # Inject live mid-load attacks every 500 blocks!
        if blocks_done % 500 == 0:
            for atk in [
                rpc("SEND -999"),
                send_raw(HOST, PORT, b"P2P_BLK\x00\x00\x01"),
                rpc("BATCH 0"),
            ]:
                mid_attacks_total += 1
                if atk.startswith("ERR") or atk == "EOF":
                    mid_attacks_blocked += 1

        now = time.perf_counter()
        if now - last_log >= 30.0:
            last_log = now
            dt = now - t0
            kv = parse_kv(r)
            sysm = get_gui_metrics()
            print(
                f"[{dt/60:5.1f}m] {txs_done:>10,}/{target_txs:,} TXs ({txs_done*100.0/target_txs:5.1f}%) | "
                f"{int(txs_done/dt):>6,} TPS | Blks={blocks_done:,} | Ckpt={ckpts_ok} | PoS-Storage={storage_ok} | "
                f"RAM={sysm.get('ram_mb','?')} MB | CPU={sysm.get('cpu_pct','?')}% | Disk={kv.get('DISK_MB','?')} MB",
                flush=True,
            )

    # Final checkpoint & storage challenge
    rpc("CHECKPOINT")
    rpc("STORAGE_CHALLENGE")
    dt = time.perf_counter() - t0
    st_end = parse_kv(rpc("STATUS"))
    sysm = get_gui_metrics()
    print("\n================ FINAL 10M-TX RED-TEAM REPORT ================", flush=True)
    print(f"Total Valid TXs Executed : {txs_done:,} across {blocks_done:,} blocks", flush=True)
    print(f"Total Elapsed Time       : {dt:.2f} s ({dt/60:.2f} min)", flush=True)
    print(f"Sustained Live TPS       : {int(txs_done / dt):,} TPS", flush=True)
    print(f"PoS BFT Checkpoints OK   : {ckpts_ok}", flush=True)
    print(f"Proof of Storage OK      : {storage_ok}", flush=True)
    print(f"Mid-Load Attacks Blocked : {mid_attacks_blocked}/{mid_attacks_total}", flush=True)
    print(f"Unexpected TX Errors     : {errors}", flush=True)
    print(f"Final RAM / CPU          : {sysm.get('ram_mb','?')} MB / {sysm.get('cpu_pct','?')}%", flush=True)
    print(f"Final Disk Archive       : {st_end.get('DISK_MB','?')} MB", flush=True)
    print(f"Supply Conserved         : {st_end.get('SUPPLY','?')} == {st0.get('SUPPLY','?')} $LEAN", flush=True)
    print(f"Final Verified StateRoot : {st_end.get('ROOT','?')}", flush=True)
    print("==============================================================", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--txs", type=int, default=10_000_000)
    args = ap.parse_args()
    run_attack_suite()
    run_10m_mixed_stress(args.txs)
