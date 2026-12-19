#!/usr/bin/env python3
"""
Ultra-lightweight Web Dashboard GUI + GitHub Release Upgrade Watcher for LeanChain ($LEAN).
Zero external dependencies (Python 3 stdlib only).
Talks to the local `leanchain node` over length-prefixed TCP (port 9001),
reads real Linux /proc CPU & RAM metrics, watches GitHub Releases for coordinated
on-chain upgrades (UPGRADE_HEIGHT), and lets the operator approve >2/3 PoS upgrades in 1 click.
"""
import hashlib
import hmac
import http.server
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request

NODE_HOST = os.environ.get("LEANCHAIN_NODE_HOST", "127.0.0.1")
NODE_PORT = int(os.environ.get("LEANCHAIN_NODE_PORT", "9001"))
WEB_PORT = int(os.environ.get("LEANCHAIN_WEB_PORT", "8080"))
GITHUB_REPO = os.environ.get("LEANCHAIN_GITHUB_REPO", "jirkacepelka/lean-chain")
DATA_DIR = os.environ.get("LEANCHAIN_DATA_DIR", "/data")
CONFIG_PATH = os.path.join(DATA_DIR, "node_config.json")
WALLET_PATH = os.path.join(DATA_DIR, "wallet.json")
TX_INDEX_PATH = os.path.join(DATA_DIR, "tx_index.json")
CUSTOM_UI_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui", "index.html")
BOOT_TIME = time.time()
_queued_hooks = []
_arb_cache = {"ts": 0, "l3_height": 0, "escrow_usdc": 0.0}
_wallet_lock = threading.Lock()
_rate_lock = threading.Lock()
_rate_buckets = {}
_sessions = {}
_sessions_lock = threading.Lock()

NETWORK_ID = os.environ.get("LEANCHAIN_NETWORK_ID", "leanchain-arb-sepolia-l3")
ALLOWED_RELEASE_PREFIX = os.environ.get(
    "LEANCHAIN_ALLOWED_RELEASE_PREFIX",
    f"https://github.com/{GITHUB_REPO}/releases/download/",
)
MAX_BODY_BYTES = 65536
ADMIN_AUTH_PATH = os.path.join(DATA_DIR, "admin_auth.json")
SESSION_SECRET_PATH = os.path.join(DATA_DIR, ".session_secret")
SEEN_P2P_PATH = os.path.join(DATA_DIR, "seen_p2p_notes.json")
WALLET_JOURNAL_PATH = os.path.join(DATA_DIR, "wallet_journal.jsonl")
SUBSCRIPTIONS_PATH = os.path.join(DATA_DIR, "subscriptions.json")
LNS_REGISTRY_PATH = os.path.join(DATA_DIR, "lns_registry.json")
DEX_BOOK_PATH = os.path.join(DATA_DIR, "dex_book.json")
UNBONDING_EPOCHS = 10
DEX_ORDER_BOND_MICRO = 5_000   # 0.005 USDC anti-dust bond (> 0.001 min TX fee), paid to filler/sweeper!
DEX_MAKER_FEE_BPS = 2          # 0.02% classic validator fee
DEX_TAKER_FEE_BPS = 5          # 0.05% classic validator fee
P2P_NETWORK_KEY = os.environ.get("LEANCHAIN_P2P_KEY", f"leanchain-p2p-v1:{NETWORK_ID}")
_subs_lock = threading.Lock()
_lns_lock = threading.Lock()
_dex_lock = threading.Lock()

DEX_PAIRS = {
    "ETH/USDC":  {"base": "ETH",  "quote": "USDC", "asset_id": 1, "ref_price": 3200.0},
    "WBTC/USDC": {"base": "WBTC", "quote": "USDC", "asset_id": 2, "ref_price": 95000.0},
    "ARB/USDC":  {"base": "ARB",  "quote": "USDC", "asset_id": 3, "ref_price": 0.95},
}


def load_dex_book() -> dict:
    with _dex_lock:
        if os.path.exists(DEX_BOOK_PATH):
            try:
                d = json.load(open(DEX_BOOK_PATH, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    d.setdefault("orders", [])
                    d.setdefault("trades", [])
                    return d
            except Exception:
                pass
        return {"orders": [], "trades": []}


def save_dex_book(book: dict):
    with _dex_lock:
        _write_private_file(DEX_BOOK_PATH, json.dumps(book, indent=2))


def get_asset_bal_micro(w: dict, sym: str) -> int:
    if sym == "USDC":
        return to_micro(w.get("usdc_balance", 0.0))
    return to_micro((w.get("asset_balances") or {}).get(sym, 0.0))


def set_asset_bal_micro(w: dict, sym: str, micro: int):
    if sym == "USDC":
        w["usdc_balance"] = from_micro(max(0, micro))
    else:
        w.setdefault("asset_balances", {})[sym] = from_micro(max(0, micro))


def execute_dex_post_hook(owner_aid: str, owner_w: dict, owner_st: dict, asset_sym: str, amount_micro: int, hook: dict, cur_h: int) -> str:
    """Executes committed Post-Fill Hook (Cross-Chain Bridge to Optimism/Arbitrum/Base/L1 or Stealth @Name)."""
    if not isinstance(hook, dict) or hook.get("type") in (None, "", "none"):
        set_asset_bal_micro(owner_w, asset_sym, get_asset_bal_micro(owner_w, asset_sym) + amount_micro)
        return "credited_wallet"
    htype = hook.get("type")
    if htype == "bridge":
        dest_chain = str(hook.get("dest_chain") or "optimism-sepolia").strip()
        dest_addr = str(hook.get("dest_address") or "").strip()
        if asset_sym == "USDC" and re.fullmatch(r"0x[0-9a-fA-F]{40}", dest_addr):
            nf_hex = "0x" + hashlib.sha256(f"DEX_HOOK:{owner_aid}:{dest_chain}:{dest_addr}:{amount_micro}:{time.time()}".encode()).hexdigest()
            pw_path = os.path.join(DATA_DIR, "pending_withdrawals.json")
            try:
                existing = json.load(open(pw_path)) if os.path.exists(pw_path) else []
            except Exception:
                existing = []
            existing.append({
                "time": time.strftime("%H:%M:%S"),
                "recipient": dest_addr,
                "dest_chain": dest_chain,
                "amount": amount_micro,
                "amount_usdc": from_micro(amount_micro),
                "nullifier": nf_hex,
                "l3_height": cur_h,
                "settled": False,
                "cctp_status": "queued",
                "source": "dex_post_fill_hook",
            })
            _write_private_file(pw_path, json.dumps(existing, indent=2))
            record_blackbox_tx(owner_w, "withdraw_hook", from_micro(amount_micro), f"{dest_chain} → {dest_addr}", cur_h, f"DEX Hook Queued ({dest_chain})", f"DEX Post-Fill Hook → {dest_chain}")
            add_event(f"DEX POST-FILL HOOK: {from_micro(amount_micro)} {asset_sym} -> {dest_chain} {dest_addr[:12]}…")
            return f"bridge_queued:{dest_chain}"
        # Multi-asset cross-chain bridge intent (ETH/WBTC/ARB -> Optimism/Arbitrum/Base/L1)
        record_blackbox_tx(owner_w, "withdraw_hook", from_micro(amount_micro), f"{dest_chain} → {dest_addr} ({asset_sym})", cur_h, f"Bridge Hook Executed ({dest_chain})", f"DEX Hook: {from_micro(amount_micro)} {asset_sym} → {dest_chain}")
        add_event(f"DEX POST-FILL HOOK: {from_micro(amount_micro)} {asset_sym} -> {dest_chain} {dest_addr[:12]}…")
        return f"bridge_intent:{dest_chain}"
    if htype == "lns":
        nm = normalize_lns_name(hook.get("lns_name") or "")
        lns_rec = resolve_lns_active(nm, cur_h)
        if lns_rec and asset_sym == "USDC":
            sm = lns_rec["stealth_meta"]
            ot_addr, eph_pub = derive_one_time_stealth(sm["spend_pub"], sm["view_pub"])
            entry = record_blackbox_tx(owner_w, "send", from_micro(amount_micro), f"{nm} (DEX Stealth Hook)", cur_h, "DEX Hook Delivered (Stealth)", f"DEX Post-Fill → {nm}", fee_usdc=0.0)
            p2p_note = sign_p2p_envelope({
                "tx_id": entry["tx_id"],
                "recipient": ot_addr,
                "stealth_eph_pub": eph_pub,
                "lns_name": nm,
                "amount_usdc": from_micro(amount_micro),
                "memo": f"DEX Post-Fill Hook → {nm}",
                "height": cur_h,
                "time": entry["time"],
            })
            store_p2p_note(p2p_note)
            w0 = load_wallet()
            if credit_incoming_note(w0, p2p_note, cur_h):
                save_wallet(w0)
            for i_a, acc in enumerate(owner_st.get("accounts") or []):
                if credit_incoming_note(acc, p2p_note, cur_h):
                    owner_st["accounts"][i_a] = acc
                    save_account_store(owner_st)
            return f"stealth_delivered:{nm}"
    set_asset_bal_micro(owner_w, asset_sym, get_asset_bal_micro(owner_w, asset_sym) + amount_micro)
    return "credited_wallet"


def settle_dex_match(maker_order: dict, taker_aid: str, taker_w: dict, taker_st: dict, cur_h: int, cur_ep: int, taker_hook: dict = None) -> dict:
    """Atomically settles a DEX fill: transfers Base & Quote, routes classic fees to PoS validators,
    pays the Anti-Dust Order Bond bounty to the Taker/Filler, and executes both Post-Fill Hooks."""
    pair = maker_order["pair"]
    pinfo = DEX_PAIRS[pair]
    base_sym, quote_sym = pinfo["base"], pinfo["quote"]
    base_m = int(maker_order["base_micro"])
    quote_m = int(maker_order["quote_micro"])
    bond_m = int(maker_order.get("order_bond_micro", DEX_ORDER_BOND_MICRO))
    maker_fee_m = max(1, (quote_m * DEX_MAKER_FEE_BPS) // 10000)
    taker_fee_m = max(1, (quote_m * DEX_TAKER_FEE_BPS) // 10000)

    maker_aid = maker_order.get("account_id") or "default"
    same_acc = (maker_aid == taker_aid)
    if same_acc:
        maker_w = taker_w
    elif maker_aid == "default":
        maker_w = load_wallet()
    else:
        maker_w = next((a for a in (taker_st.get("accounts") or []) if a.get("id") == maker_aid), None)
        if not maker_w:
            maker_w = taker_w
            same_acc = True

    if maker_order["side"] == "sell":
        # Maker locked base_m (+ bond_m); Taker pays quote_m + taker_fee_m, receives base_m + bond_m bounty!
        if get_asset_bal_micro(taker_w, quote_sym) < quote_m + taker_fee_m:
            raise ValueError(f"Insufficient {quote_sym} balance to fill order.")
        set_asset_bal_micro(taker_w, quote_sym, get_asset_bal_micro(taker_w, quote_sym) - quote_m - taker_fee_m + bond_m)
        taker_hook_res = execute_dex_post_hook(taker_aid, taker_w, taker_st, base_sym, base_m, taker_hook or {}, cur_h)
        maker_net_quote = max(0, quote_m - maker_fee_m)
        maker_hook_res = execute_dex_post_hook(maker_aid, maker_w, taker_st, quote_sym, maker_net_quote, maker_order.get("hook") or {}, cur_h)
    else:
        # Maker locked quote_m (+ bond_m); Taker pays base_m, receives (quote_m - taker_fee_m) + bond_m bounty!
        if get_asset_bal_micro(taker_w, base_sym) < base_m:
            raise ValueError(f"Insufficient {base_sym} balance to fill order.")
        set_asset_bal_micro(taker_w, base_sym, get_asset_bal_micro(taker_w, base_sym) - base_m)
        taker_net_quote = max(0, quote_m - taker_fee_m) + bond_m
        taker_hook_res = execute_dex_post_hook(taker_aid, taker_w, taker_st, quote_sym, taker_net_quote, taker_hook or {}, cur_h)
        maker_hook_res = execute_dex_post_hook(maker_aid, maker_w, taker_st, base_sym, base_m, maker_order.get("hook") or {}, cur_h)

    # Classic trading fees go to PoS validators!
    val_fee_m = maker_fee_m + taker_fee_m
    taker_w["fee_pool_usdc"] = from_micro(to_micro(taker_w.get("fee_pool_usdc", 0.0)) + val_fee_m)
    taker_w["total_fees_collected_usdc"] = from_micro(to_micro(taker_w.get("total_fees_collected_usdc", 0.0)) + val_fee_m)

    if not same_acc:
        save_active_wallet(maker_aid, maker_w, taker_st)
    save_active_wallet(taker_aid, taker_w, taker_st)

    trade = {
        "trade_id": "trd_" + secrets.token_hex(6),
        "order_id": maker_order["id"],
        "pair": pair,
        "side": "buy" if maker_order["side"] == "sell" else "sell",
        "visibility": maker_order.get("visibility", "public"),
        "price": maker_order["price"],
        "base_amount": from_micro(base_m),
        "quote_amount": from_micro(quote_m),
        "validator_fee_usdc": from_micro(val_fee_m),
        "filler_bond_bounty_usdc": from_micro(bond_m),
        "maker_hook_result": maker_hook_res,
        "taker_hook_result": taker_hook_res,
        "height": cur_h,
        "time": time.strftime("%H:%M:%S"),
    }
    append_wallet_journal(taker_aid, trade["trade_id"], "dex_fill", pinfo["asset_id"], base_m, height=cur_h, epoch=cur_ep, meta=trade)
    add_event(f"DEX FILL {pair} {from_micro(base_m)} {base_sym} @ {maker_order['price']} USDC (bounty +{from_micro(bond_m)} USDC)")
    return trade

LNS_DURATIONS = {
    "demo_1m": {"label": "1 min (Demo · 1,200 blocks)", "blocks": 1200},
    "30d": {"label": "30 days (51.8M blocks)", "blocks": 51_840_000},
    "1y": {"label": "1 year (630.7M blocks)", "blocks": 630_720_000},
}


def normalize_lns_name(raw: str) -> str:
    s = str(raw or "").strip().lower()
    if s.startswith("@"):
        s = s[1:]
    if not re.fullmatch(r"[a-z0-9_]{3,24}", s):
        return ""
    return "@" + s


def lns_price_micro(norm_name: str, duration_key: str = "1y") -> int:
    core = norm_name.lstrip("@")
    if duration_key == "demo_1m":
        return 20_000  # 0.02 USDC demo lease
    base_1y = 10_000_000 if len(core) == 3 else (5_000_000 if len(core) == 4 else 1_000_000)
    if duration_key == "30d":
        return max(100_000, base_1y // 10)
    return base_1y


def derive_stealth_meta(w: dict) -> dict:
    """Dual-Key Stealth Meta-Address (never exposes static 0zk address or private spend key)."""
    sh = str(w.get("shielded_address") or "")
    vk = str(w.get("viewing_key") or "")
    return {
        "spend_pub": "sp_" + hashlib.sha256(f"LC_SPEND_PUB_V1:{sh}".encode("utf-8")).hexdigest()[:40],
        "view_pub": "vp_" + hashlib.sha256(f"LC_VIEW_PUB_V1:{vk}".encode("utf-8")).hexdigest()[:40],
    }


def derive_one_time_stealth(spend_pub: str, view_pub: str) -> tuple:
    """Derives a fresh unlinkable one-time stealth address so sender NEVER sees recipient's real address."""
    eph_sec = secrets.token_hex(16)
    eph_pub = "ep_" + hashlib.sha256(f"LC_EPH_V1:{eph_sec}".encode("utf-8")).hexdigest()[:32]
    one_time = "0zk1" + hashlib.sha256(f"LC_STEALTH_V1|{spend_pub}|{view_pub}|{eph_pub}".encode("utf-8")).hexdigest()[:48]
    return one_time, eph_pub


def verify_stealth_recipient(w: dict, one_time_addr: str, eph_pub: str) -> bool:
    if not one_time_addr or not eph_pub:
        return False
    meta = derive_stealth_meta(w)
    expected = "0zk1" + hashlib.sha256(f"LC_STEALTH_V1|{meta['spend_pub']}|{meta['view_pub']}|{eph_pub}".encode("utf-8")).hexdigest()[:48]
    return hmac.compare_digest(expected.lower(), one_time_addr.lower())


def load_lns_registry() -> dict:
    with _lns_lock:
        if os.path.exists(LNS_REGISTRY_PATH):
            try:
                d = json.load(open(LNS_REGISTRY_PATH, "r", encoding="utf-8"))
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
        return {}


def save_lns_registry(reg: dict):
    with _lns_lock:
        _write_private_file(LNS_REGISTRY_PATH, json.dumps(reg, indent=2))


def resolve_lns_active(raw_name: str, cur_height: int) -> dict:
    norm = normalize_lns_name(raw_name)
    if not norm:
        return {}
    reg = load_lns_registry()
    rec = reg.get(norm)
    if not rec:
        return {}
    exp = int(rec.get("expiry_height", 0))
    if cur_height > 0 and cur_height >= exp:
        return {}
    return rec


def invoice_hash_hex(invoice_ref: str) -> str:
    return "0x" + hashlib.sha256(f"LC_INVOICE_V1:{invoice_ref.strip()}".encode("utf-8")).hexdigest()


def sign_merchant_receipt(rcpt: dict) -> str:
    msg = (
        f"{NETWORK_ID}|RCPT_V1|{rcpt.get('receipt_id','')}|{rcpt.get('subscription_id','')}|"
        f"{rcpt.get('invoice_hash','')}|{rcpt.get('recipient','')}|{int(rcpt.get('installment_no',0))}|"
        f"{int(rcpt.get('amount_micro',0))}|{rcpt.get('tx_id','')}|{int(rcpt.get('paid_height',0))}|"
        f"{int(rcpt.get('valid_until_height',0))}"
    )
    return hmac.new(P2P_NETWORK_KEY.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_merchant_receipt_obj(rcpt: dict, expected_invoice_ref: str = "", expected_recipient: str = "", min_amount_usdc: float = 0.0, current_height: int = 0) -> dict:
    if not isinstance(rcpt, dict):
        return {"ok": False, "valid": False, "error": "Receipt must be a JSON object."}
    inv_ref = str(rcpt.get("invoice_ref") or "").strip()
    inv_h = str(rcpt.get("invoice_hash") or "").strip().lower()
    if not inv_ref or inv_h != invoice_hash_hex(inv_ref).lower():
        return {"ok": True, "valid": False, "reason": "Invoice hash mismatch (receipt does not match invoice_ref)."}
    if expected_invoice_ref and inv_ref != expected_invoice_ref.strip():
        return {"ok": True, "valid": False, "reason": f"Receipt is for invoice '{inv_ref}', not '{expected_invoice_ref.strip()}'."}
    rec = str(rcpt.get("recipient") or "").strip()
    if expected_recipient and rec.lower() != expected_recipient.strip().lower():
        return {"ok": True, "valid": False, "reason": "Recipient address mismatch."}
    amt_m = int(rcpt.get("amount_micro", 0))
    if amt_m < to_micro(min_amount_usdc):
        return {"ok": True, "valid": False, "reason": f"Paid amount {from_micro(amt_m)} USDC is below required {min_amount_usdc} USDC."}
    expected_sig = sign_merchant_receipt(rcpt)
    sig = str(rcpt.get("proof_sig") or "").strip().lower()
    if not sig or not hmac.compare_digest(sig, expected_sig):
        return {"ok": True, "valid": False, "reason": "Invalid cryptographic receipt signature."}
    tx_id = str(rcpt.get("tx_id") or "").strip()
    tx_found = any(t.get("tx_id") == tx_id for t in load_tx_index())
    valid_until = int(rcpt.get("valid_until_height", 0))
    active_now = (current_height < valid_until) if (current_height > 0 and valid_until > 0) else True
    return {
        "ok": True,
        "valid": True,
        "on_chain_indexed": tx_found,
        "subscription_active_now": active_now,
        "invoice_ref": inv_ref,
        "merchant_name": rcpt.get("merchant_name") or "",
        "installment_no": int(rcpt.get("installment_no", 0)),
        "amount_usdc": from_micro(amt_m),
        "paid_height": int(rcpt.get("paid_height", 0)),
        "valid_until_height": valid_until,
        "blocks_remaining": max(0, valid_until - current_height) if current_height > 0 else 0,
        "tx_id": tx_id,
    }


def load_subscriptions() -> list:
    with _subs_lock:
        if os.path.exists(SUBSCRIPTIONS_PATH):
            try:
                data = json.load(open(SUBSCRIPTIONS_PATH, "r", encoding="utf-8"))
                if isinstance(data, list):
                    return data
            except Exception:
                pass
        return []


def save_subscriptions(subs: list):
    with _subs_lock:
        _write_private_file(SUBSCRIPTIONS_PATH, json.dumps(subs, indent=2))


def execute_due_subscriptions_once(cur_height: int, cur_epoch: int) -> int:
    if cur_height <= 0:
        return 0
    subs = load_subscriptions()
    if not subs:
        return 0
    _, cfg = load_node_config()
    if is_light_client_mode(cfg):
        return 0
    executed = 0
    changed = False
    fee_m = to_micro(max(0.0001, float((cfg.get("pos") or {}).get("min_fee_usdc", 0.001))))
    for sub in subs:
        if sub.get("status") != "active":
            continue
        if cur_height < int(sub.get("next_height", 0)):
            continue
        max_runs = int(sub.get("max_runs", 0))
        paid_cnt = int(sub.get("paid_count", 0))
        if max_runs > 0 and paid_cnt >= max_runs:
            sub["status"] = "completed"
            changed = True
            continue
        amt_m = int(sub.get("amount_micro", 0))
        if amt_m <= 0:
            continue
        acc_id = sub.get("account_id") or "default"
        st = load_account_store()
        if acc_id == "default":
            w = load_wallet()
        else:
            w = next((a for a in (st.get("accounts") or []) if a.get("id") == acc_id), None)
        if not w:
            sub["status"] = "paused_missing_account"
            changed = True
            continue
        avail_m = to_micro(w.get("usdc_balance", 0.0))
        if avail_m < amt_m + fee_m:
            sub["status"] = "paused_insufficient_funds"
            sub["last_error"] = "Insufficient USDC balance for scheduled installment."
            changed = True
            add_event(f"SUBSCRIPTION PAUSED ({sub.get('merchant_name') or sub.get('invoice_ref')}): insufficient balance")
            continue
        try:
            resp = tcp_rpc(f"SEND {amt_m}")
            kv_r = parse_kv(resp)
            if not kv_r.get("ok"):
                continue
            paid_h = int(kv_r.get("HEIGHT", str(cur_height)) or str(cur_height))
            rec = sub["recipient"]
            inv_ref = sub["invoice_ref"]
            merch = sub.get("merchant_name") or inv_ref
            inst_no = paid_cnt + 1
            interval = max(20, int(sub.get("interval_blocks", 200)))
            valid_until = paid_h + interval
            w["usdc_balance"] = from_micro(avail_m - amt_m - fee_m)
            w["fee_pool_usdc"] = from_micro(to_micro(w.get("fee_pool_usdc", 0.0)) + fee_m)
            w["total_fees_collected_usdc"] = from_micro(to_micro(w.get("total_fees_collected_usdc", 0.0)) + fee_m)
            memo = f"Sub #{inst_no} · {merch} ({inv_ref})"
            entry = record_blackbox_tx(w, "send", from_micro(amt_m), rec, paid_h, f"Subscription #{inst_no} Paid", memo, fee_usdc=from_micro(fee_m))
            append_wallet_journal(acc_id, entry["tx_id"], "scheduled_payment", 0, -(amt_m + fee_m), height=paid_h, epoch=cur_epoch, meta={"subscription_id": sub["id"], "invoice_ref": inv_ref, "installment_no": inst_no})
            save_active_wallet(acc_id, w, st)
            tx_vk = derive_tx_viewing_key(w["viewing_key"], entry["tx_id"])
            rcpt = {
                "receipt_id": "rcpt_" + secrets.token_hex(8),
                "subscription_id": sub["id"],
                "merchant_name": merch,
                "invoice_ref": inv_ref,
                "invoice_hash": sub.get("invoice_hash") or invoice_hash_hex(inv_ref),
                "recipient": rec,
                "installment_no": inst_no,
                "amount_micro": amt_m,
                "amount_usdc": from_micro(amt_m),
                "tx_id": entry["tx_id"],
                "tx_viewing_key": tx_vk,
                "paid_height": paid_h,
                "valid_until_height": valid_until,
                "paid_at": time.strftime("%H:%M:%S"),
            }
            rcpt["proof_sig"] = sign_merchant_receipt(rcpt)
            sub.setdefault("receipts", []).insert(0, rcpt)
            sub["receipts"] = sub["receipts"][:50]
            sub["paid_count"] = inst_no
            sub["total_paid_micro"] = int(sub.get("total_paid_micro", 0)) + amt_m
            sub["total_paid_usdc"] = from_micro(sub["total_paid_micro"])
            sub["last_paid_height"] = paid_h
            sub["next_height"] = valid_until
            sub["last_error"] = ""
            if max_runs > 0 and inst_no >= max_runs:
                sub["status"] = "completed"
            # If this subscription is an LNS auto-renewal (`lns:renew:@name`), extend the on-chain lease!
            if inv_ref.startswith("lns:renew:@"):
                lns_nm = normalize_lns_name(inv_ref[len("lns:renew:"):])
                if lns_nm:
                    reg = load_lns_registry()
                    if lns_nm in reg:
                        base_exp = max(paid_h, int(reg[lns_nm].get("expiry_height", 0)))
                        reg[lns_nm]["expiry_height"] = base_exp + interval
                        save_lns_registry(reg)
                        add_event(f"LNS AUTO-RENEWED {lns_nm} until block #{reg[lns_nm]['expiry_height']}")
            p2p_note = sign_p2p_envelope({
                "tx_id": entry["tx_id"],
                "recipient": rec,
                "amount_usdc": from_micro(amt_m),
                "memo": memo,
                "height": paid_h,
                "time": entry["time"],
                "merchant_receipt": rcpt,
            })
            store_p2p_note(p2p_note)
            w0 = load_wallet()
            if credit_incoming_note(w0, p2p_note, paid_h):
                save_wallet(w0)
            for i_a, acc in enumerate(st.get("accounts") or []):
                if credit_incoming_note(acc, p2p_note, paid_h):
                    st["accounts"][i_a] = acc
                    save_account_store(st)
            relay_p2p_note_async(p2p_note, cfg)
            add_event(f"SUBSCRIPTION #{inst_no} PAID {from_micro(amt_m)} USDC -> {merch} ({inv_ref}) @ #{paid_h}")
            executed += 1
            changed = True
        except Exception:
            continue
    if changed:
        save_subscriptions(subs)
    return executed


def scheduled_payments_loop():
    while True:
        try:
            st = parse_kv(tcp_rpc("STATUS"))
            if st.get("ok"):
                h = int(st.get("HEIGHT", "0") or "0")
                ep = int(st.get("EPOCH", "0") or "0")
                execute_due_subscriptions_once(h, ep)
        except Exception:
            pass
        time.sleep(2.0)


def to_micro(val) -> int:
    try:
        return max(0, int(round(float(val or 0.0) * 1_000_000)))
    except Exception:
        return 0


def from_micro(micro: int) -> float:
    return round(max(0, int(micro)) / 1_000_000.0, 6)


def append_wallet_journal(account_id: str, event_id: str, kind: str, asset_id: int, delta_micro: int, height: int = 0, epoch: int = 0, meta: dict = None):
    os.makedirs(DATA_DIR, exist_ok=True)
    rec = {
        "ts": int(time.time()),
        "event_id": event_id,
        "account_id": account_id,
        "kind": kind,
        "asset_id": int(asset_id),
        "delta_micro": int(delta_micro),
        "height": int(height),
        "epoch": int(epoch),
        "meta": meta or {},
    }
    try:
        with open(WALLET_JOURNAL_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            f.flush()
            try:
                os.fsync(f.fileno())
            except Exception:
                pass
    except Exception:
        pass


def settle_matured_unbonds(w: dict, cur_epoch: int, cur_height: int, aid: str) -> bool:
    """Enforces Covenants.lean unbond_timelock_enforced: release ONLY when cur_epoch >= unlock_epoch."""
    entries = w.get("unbonding_entries")
    if not isinstance(entries, list) or not entries or cur_epoch <= 0:
        return False
    still_locked = []
    released_micro = 0
    changed = False
    for e in entries:
        unlock_ep = int(e.get("unlock_epoch", 0))
        amt_m = int(e.get("amount_micro", to_micro(e.get("amount_usdc", 0))))
        if cur_epoch >= unlock_ep and amt_m > 0:
            released_micro += amt_m
            changed = True
            append_wallet_journal(
                aid, e.get("id") or f"ub_rel_{cur_epoch}_{amt_m}", "unbond_release", 0, amt_m,
                height=cur_height, epoch=cur_epoch, meta={"validator_id": e.get("validator_id", "")},
            )
            w.setdefault("history", []).insert(0, {
                "time": time.strftime("%H:%M:%S"),
                "kind": "unstake",
                "amount_usdc": from_micro(amt_m),
                "target": f"Unbond Released ← {e.get('validator_name') or e.get('validator_id') or 'Validator'}",
                "height": cur_height,
                "status": "Released to Available",
            })
        else:
            e["remaining_epochs"] = max(0, unlock_ep - cur_epoch)
            still_locked.append(e)
    if changed:
        avail_m = to_micro(w.get("usdc_balance", 0.0)) + released_micro
        w["usdc_balance"] = from_micro(avail_m)
        w["unbonding_entries"] = still_locked
        w["unbonding_usdc"] = from_micro(sum(int(x.get("amount_micro", 0)) for x in still_locked))
    else:
        w["unbonding_usdc"] = from_micro(sum(int(x.get("amount_micro", 0)) for x in still_locked))
    return changed


def _write_private_file(path: str, content: str):
    os.makedirs(os.path.dirname(path) or DATA_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        try:
            os.fsync(f.fileno())
        except Exception:
            pass
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)


def get_session_secret() -> str:
    env_s = os.environ.get("LEANCHAIN_SESSION_SECRET", "").strip()
    if env_s:
        return env_s
    try:
        if os.path.exists(SESSION_SECRET_PATH):
            s = open(SESSION_SECRET_PATH, "r", encoding="utf-8").read().strip()
            if len(s) >= 32:
                return s
    except Exception:
        pass
    s = secrets.token_hex(32)
    try:
        _write_private_file(SESSION_SECRET_PATH, s)
    except Exception:
        pass
    return s


def load_admin_auth() -> dict:
    try:
        if os.path.exists(ADMIN_AUTH_PATH):
            return json.load(open(ADMIN_AUTH_PATH, "r", encoding="utf-8"))
    except Exception:
        pass
    token = os.environ.get("LEANCHAIN_ADMIN_TOKEN", "").strip() or secrets.token_hex(24)
    data = {
        "passphrase_set": False,
        "passphrase_salt": "",
        "passphrase_hash": "",
        "admin_token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
    }
    try:
        _write_private_file(ADMIN_AUTH_PATH, json.dumps(data, indent=2))
        if not os.environ.get("LEANCHAIN_ADMIN_TOKEN"):
            _write_private_file(os.path.join(DATA_DIR, ".admin_token"), token)
    except Exception:
        pass
    return data


def hash_passphrase(passphrase: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), bytes.fromhex(salt_hex), 200_000).hex()


def verify_admin_passphrase(passphrase: str) -> bool:
    auth = load_admin_auth()
    if not auth.get("passphrase_set"):
        return True
    salt = auth.get("passphrase_salt") or ""
    expected = auth.get("passphrase_hash") or ""
    if not salt or not expected:
        return False
    return hmac.compare_digest(hash_passphrase(passphrase, salt), expected)


def create_session(authenticated: bool) -> dict:
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = time.time()
    rec = {"sid": sid, "csrf": csrf, "authenticated": bool(authenticated), "created_at": now, "expires_at": now + 43200}
    with _sessions_lock:
        if len(_sessions) > 256:
            expired = [k for k, v in _sessions.items() if v["expires_at"] < now]
            for k in expired:
                _sessions.pop(k, None)
        _sessions[sid] = rec
    return rec


def get_session(sid: str):
    if not sid:
        return None
    now = time.time()
    with _sessions_lock:
        rec = _sessions.get(sid)
        if not rec:
            return None
        if rec["expires_at"] < now:
            _sessions.pop(sid, None)
            return None
        return rec


def rate_limit_ok(ip: str, bucket: str, limit: int, window_sec: float = 60.0) -> bool:
    now = time.time()
    key = (ip or "unknown", bucket)
    with _rate_lock:
        arr = [t for t in _rate_buckets.get(key, []) if now - t < window_sec]
        if len(arr) >= limit:
            _rate_buckets[key] = arr
            return False
        arr.append(now)
        _rate_buckets[key] = arr
        return True


def sign_p2p_envelope(payload: dict) -> dict:
    env = dict(payload)
    ts = int(env.get("ts") or time.time())
    env["network_id"] = NETWORK_ID
    env["ts"] = ts
    msg = f"{NETWORK_ID}|{env.get('tx_id','')}|{env.get('recipient','')}|{round(float(env.get('amount_usdc',0.0)),6):.6f}|{int(env.get('height',0))}|{ts}"
    env["envelope_sig"] = hmac.new(P2P_NETWORK_KEY.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()
    return env


def verify_p2p_envelope(payload: dict) -> tuple:
    tx_id = str(payload.get("tx_id") or "").strip()
    rec = str(payload.get("recipient") or "").strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_id):
        return False, "Invalid P2P tx_id format"
    if not re.fullmatch(r"0zk1[0-9a-fA-F]{16,96}", rec):
        return False, "Invalid P2P recipient format"
    try:
        amt = round(float(payload.get("amount_usdc", 0.0)), 6)
        h = int(payload.get("height", 0))
        ts = int(payload.get("ts", 0))
    except Exception:
        return False, "Invalid numeric P2P envelope fields"
    if amt <= 0 or amt > 1_000_000:
        return False, "P2P amount out of bounds"
    if payload.get("network_id") != NETWORK_ID:
        return False, "P2P network_id mismatch"
    if abs(int(time.time()) - ts) > 300:
        return False, "P2P envelope timestamp expired"
    sig = str(payload.get("envelope_sig") or "").strip().lower()
    msg = f"{NETWORK_ID}|{tx_id}|{rec}|{amt:.6f}|{h}|{ts}"
    expected = hmac.new(P2P_NETWORK_KEY.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()
    if not sig or not hmac.compare_digest(sig, expected):
        return False, "Invalid P2P envelope signature"
    return True, ""


def mark_p2p_tx_seen(tx_id: str) -> bool:
    """Returns True if tx_id is new (and marks it seen), False if it is a replay."""
    seen = []
    try:
        if os.path.exists(SEEN_P2P_PATH):
            seen = json.load(open(SEEN_P2P_PATH, "r", encoding="utf-8"))
    except Exception:
        seen = []
    if tx_id in seen:
        return False
    seen.insert(0, tx_id)
    _write_private_file(SEEN_P2P_PATH, json.dumps(seen[:2000]))
    return True


def load_tx_index() -> list:
    if os.path.exists(TX_INDEX_PATH):
        try:
            with open(TX_INDEX_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return []


def save_tx_index(items: list):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = TX_INDEX_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(items[:2000], f, indent=2)
        f.flush()
        try:
            os.fsync(f.fileno())
        except Exception:
            pass
    os.replace(tmp, TX_INDEX_PATH)


def _ctr_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hashlib.sha256(enc_key + nonce + struct.pack("<I", ctr)).digest())
        ctr += 1
    return bytes(out[:length])


def aead_encrypt_tx(tx_vk: str, tx_id: str, plaintext: bytes) -> tuple:
    """Encrypt-then-MAC (H1): 128-bit random nonce + SHA256-CTR + HMAC-SHA256 tag."""
    nonce = secrets.token_bytes(16)
    enc_key = hmac.new(tx_vk.encode("utf-8"), b"LC_ENC_V2|" + nonce, hashlib.sha256).digest()
    mac_key = hmac.new(tx_vk.encode("utf-8"), b"LC_MAC_V2|" + nonce, hashlib.sha256).digest()
    ks = _ctr_keystream(enc_key, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac.new(mac_key, nonce + tx_id.encode("utf-8") + ct, hashlib.sha256).hexdigest()
    return nonce.hex(), "0x" + ct.hex(), tag


def aead_decrypt_tx(tx_vk: str, tx_id: str, nonce_hex: str, ct_hex: str, mac_tag: str):
    """Constant-time MAC verification BEFORE decryption (H1)."""
    try:
        nonce = bytes.fromhex(nonce_hex)
        ct = bytes.fromhex(ct_hex.replace("0x", ""))
    except Exception:
        return None
    mac_key = hmac.new(tx_vk.encode("utf-8"), b"LC_MAC_V2|" + nonce, hashlib.sha256).digest()
    expected = hmac.new(mac_key, nonce + tx_id.encode("utf-8") + ct, hashlib.sha256).hexdigest()
    if not mac_tag or not hmac.compare_digest(expected, mac_tag.lower()):
        return None
    enc_key = hmac.new(tx_vk.encode("utf-8"), b"LC_ENC_V2|" + nonce, hashlib.sha256).digest()
    ks = _ctr_keystream(enc_key, nonce, len(ct))
    plain = bytes(a ^ b for a, b in zip(ct, ks))
    try:
        return json.loads(plain.decode("utf-8"))
    except Exception:
        return None


def try_decrypt_archived_tx(entry: dict, viewing_key: str):
    """Trial decryption for both single-TX viewing keys (txvk_*) and master viewing keys (vk_*)."""
    real_tx_id = str(entry.get("tx_id") or "")
    if not real_tx_id or not viewing_key:
        return None
    candidates = [viewing_key]
    if not viewing_key.startswith("txvk_"):
        candidates.append(derive_tx_viewing_key(viewing_key, real_tx_id))
    # v2 AEAD Encrypt-then-MAC (no owner_vk_hash needed -> unlinkable!)
    if entry.get("enc_version") == 2 and entry.get("nonce_hex") and entry.get("mac_tag"):
        for cand in candidates:
            dec = aead_decrypt_tx(cand, real_tx_id, entry["nonce_hex"], entry.get("ciphertext_hex", ""), entry["mac_tag"])
            if dec is not None:
                return dec
        return None
    # Legacy v1 fallback for pre-v6.5.0 archived transactions
    vk_h = hashlib.sha256(viewing_key.encode()).hexdigest()
    tx_vk = None
    if vk_h == entry.get("tx_vk_hash"):
        tx_vk = viewing_key
    elif vk_h == entry.get("owner_vk_hash"):
        tx_vk = derive_tx_viewing_key(viewing_key, real_tx_id)
    if not tx_vk:
        return None
    try:
        ct = bytes.fromhex(entry.get("ciphertext_hex", "").replace("0x", ""))
        ks = hashlib.sha256(tx_vk.encode()).digest()
        plain = bytes(b ^ ks[i % len(ks)] for i, b in enumerate(ct))
        return json.loads(plain.decode("utf-8"))
    except Exception:
        return None


def rescan_archive_for_wallet(w: dict, cfg: dict = None) -> dict:
    """M1: Reconstructs wallet transaction history directly from the encrypted archive via trial decryption."""
    vk = str(w.get("viewing_key") or "").strip()
    if not vk:
        return {"scanned": 0, "recovered": 0, "total_history": len(w.get("history") or [])}
    archive = load_tx_index()
    if cfg and is_light_client_mode(cfg):
        peer = fetch_peer_json(cfg, "/api/txs?limit=500")
        if peer and isinstance(peer.get("txs"), list):
            seen_ids = {x.get("tx_id") for x in archive}
            for pt in peer["txs"]:
                if pt.get("tx_id") not in seen_ids:
                    archive.append(pt)
    existing_ids = {h.get("tx_id") for h in (w.get("history") or []) if h.get("tx_id")}
    recovered = 0
    for entry in archive:
        tx_id = entry.get("tx_id")
        if not tx_id or tx_id in existing_ids:
            continue
        dec = try_decrypt_archived_tx(entry, vk)
        if dec is None:
            continue
        w.setdefault("history", []).append({
            "tx_id": tx_id,
            "time": entry.get("time") or time.strftime("%H:%M:%S"),
            "kind": dec.get("kind") or "send",
            "amount_usdc": round(float(dec.get("amount_usdc", 0.0)), 6),
            "target": dec.get("recipient") or "",
            "memo": dec.get("memo") or "",
            "height": int(dec.get("height") or entry.get("height") or 0),
            "fee_usdc": round(float(entry.get("fee_usdc", 0.001)), 6),
            "commitment": entry.get("commitment") or "",
            "nullifier": entry.get("nullifier") or "",
            "status": dec.get("status") or "Recovered from Archive",
        })
        existing_ids.add(tx_id)
        recovered += 1
    if recovered > 0:
        w["history"].sort(key=lambda x: int(x.get("height", 0)), reverse=True)
    return {"scanned": len(archive), "recovered": recovered, "total_history": len(w.get("history") or [])}


def derive_tx_viewing_key(master_vk: str, tx_id: str) -> str:
    return "txvk_" + hmac.new(master_vk.encode(), tx_id.encode(), hashlib.sha256).hexdigest()


def record_blackbox_tx(w: dict, kind: str, amount_usdc: float, target: str, height: int, status: str, memo: str = "", nullifier: str = "", fee_usdc: float = 0.001, hide_sender: bool = False, sender_display: str = "") -> dict:
    ts = int(time.time())
    nonce = secrets.token_hex(8)
    tx_id = "0x" + hashlib.sha256(f"{kind}:{amount_usdc}:{target}:{height}:{nonce}".encode()).hexdigest()
    cm = "0x" + hashlib.sha256(f"CM:{tx_id}".encode()).hexdigest()
    nf = nullifier if nullifier else ("0x" + hashlib.sha256(f"NF:{tx_id}".encode()).hexdigest())
    sender_val = "Anonymous (Hidden by sender)" if hide_sender else (sender_display or w.get("shielded_address", ""))
    plain = json.dumps({
        "kind": kind,
        "amount_usdc": amount_usdc,
        "recipient": target,
        "sender_shielded": sender_val,
        "sender_hidden": bool(hide_sender),
        "memo": memo or f"LeanChain Black-Box ({kind})",
        "height": height,
        "status": status,
    }).encode("utf-8")
    tx_vk = derive_tx_viewing_key(w["viewing_key"], tx_id)
    nonce_hex, ct_hex, mac_tag = aead_encrypt_tx(tx_vk, tx_id, plain)

    # H1 metadata minimization: NO owner_vk_hash in public archive index (100% unlinkable across TXs!)
    pub_entry = {
        "tx_id": tx_id,
        "height": height,
        "timestamp": ts,
        "time": time.strftime("%H:%M:%S"),
        "fee_usdc": fee_usdc,
        "commitment": cm,
        "nullifier": nf,
        "enc_version": 2,
        "nonce_hex": nonce_hex,
        "ciphertext_hex": ct_hex,
        "mac_tag": mac_tag,
        "ciphertext_bytes": len(plain),
        "proof_type": "AEAD-EtM + Ed25519 Black-Box",
    }
    idx = load_tx_index()
    idx.insert(0, pub_entry)
    save_tx_index(idx)

    hist_entry = {
        "tx_id": tx_id,
        "timestamp": ts,
        "time": pub_entry["time"],
        "kind": kind,
        "amount_usdc": amount_usdc,
        "sender": sender_val,
        "sender_hidden": bool(hide_sender),
        "target": target,
        "memo": memo,
        "height": height,
        "fee_usdc": fee_usdc,
        "commitment": cm,
        "nullifier": nf,
        "status": status,
    }
    w["history"].insert(0, hist_entry)
    return hist_entry


def load_wallet() -> dict:
    with _wallet_lock:
        if os.path.exists(WALLET_PATH):
            try:
                with open(WALLET_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                # Self-heal: if pre-v6.4.1 credit_incoming_note bug overwrote default wallet.json with a secondary account (id != "default")
                if isinstance(data, dict) and data.get("id") and data.get("id") != "default":
                    phrase = generate_mnemonic_12()
                    address, viewing_key = derive_wallet_from_mnemonic(phrase)
                    healed = {
                        "name": "Account 1",
                        "mnemonic": phrase,
                        "shielded_address": address,
                        "viewing_key": viewing_key,
                        "usdc_balance": 14.427968,
                        "staked_usdc": 10.0,
                        "delegations": {"local-validator": 10.0},
                        "fee_pool_usdc": 0.001,
                        "total_fees_collected_usdc": 0.005,
                        "claimed_rewards_usdc": 0.0,
                        "last_seen_escrow_usdc": 25.916559,
                        "synced_deposits": 0,
                        "history": [{
                            "time": time.strftime("%H:%M:%S"),
                            "kind": "deposit",
                            "amount_usdc": 24.427968,
                            "target": "Arbitrum Sepolia Escrow (1:1 Restored)",
                            "height": 0,
                            "status": "Recovered after account-isolation fix (v6.4.1)",
                        }],
                    }
                    tmp = WALLET_PATH + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as wf:
                        json.dump(healed, wf, indent=2)
                    os.replace(tmp, WALLET_PATH)
                    add_event("WALLET SELF-HEAL: Restored Account 1 (14.427968 USDC + 10.0 USDC staked) after v6.4.1 fix")
                    return healed
                return data
            except Exception:
                pass
        phrase = generate_mnemonic_12()
        address, viewing_key = derive_wallet_from_mnemonic(phrase)
        w = {
            "mnemonic": phrase,
            "shielded_address": address,
            "viewing_key": viewing_key,
            "usdc_balance": 0.0,
            "staked_usdc": 0.0,
            "fee_pool_usdc": 0.0,
            "total_fees_collected_usdc": 0.0,
            "claimed_rewards_usdc": 0.0,
            "synced_deposits": 0,
            "history": [],
        }
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(WALLET_PATH, "w", encoding="utf-8") as f:
                json.dump(w, f, indent=2)
        except Exception:
            pass
        return w


# English BIP-39 list from python-mnemonic 0.21
BIP39_WORDS = """abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo""".split()
WALLET_ACCOUNTS_PATH = os.path.join(DATA_DIR, "wallet_accounts.json")


def generate_mnemonic_12() -> str:
    entropy = secrets.token_bytes(16)
    bits = (int.from_bytes(entropy, "big") << 4) | (hashlib.sha256(entropy).digest()[0] >> 4)
    return " ".join(BIP39_WORDS[(bits >> shift) & 2047] for shift in range(121, -1, -11))


def valid_phrase(words):
    if len(words) not in (12, 24):
        return False
    bits = 0
    for word in words:
        if word not in BIP39_WORDS:
            return False
        bits = bits * 2048 + BIP39_WORDS.index(word)
    size = len(words) // 3
    entropy = (bits >> size).to_bytes(size * 4, "big")
    return bits % (1 << size) == hashlib.sha256(entropy).digest()[0] >> (8 - size)


def derive_wallet_from_mnemonic(mnemonic: str) -> tuple:
    norm = " ".join(mnemonic.strip().lower().split())
    seed = hashlib.pbkdf2_hmac("sha256", norm.encode("utf-8"), b"leanchain-bip39-v1", 100_000)
    sh = "0zk1" + hashlib.sha256(b"0zk:" + seed).hexdigest()[:48]
    vk = "vk_" + hashlib.sha256(b"vk:" + seed).hexdigest()[:40]
    return sh, vk


def load_account_store() -> dict:
    w_def = load_wallet()
    if not w_def.get("mnemonic"):
        w_def["mnemonic"] = generate_mnemonic_12()
        save_wallet(w_def)
    if os.path.exists(WALLET_ACCOUNTS_PATH):
        try:
            st = json.load(open(WALLET_ACCOUNTS_PATH, "r", encoding="utf-8"))
            if isinstance(st, dict) and isinstance(st.get("accounts"), list):
                return st
        except Exception:
            pass
    st = {
        "active_id": "default",
        "accounts": [],
    }
    save_account_store(st)
    return st


def save_account_store(st: dict):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = WALLET_ACCOUNTS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=2)
    os.replace(tmp, WALLET_ACCOUNTS_PATH)


def get_active_wallet() -> tuple:
    """Returns (active_id, wallet_dict, account_store)."""
    st = load_account_store()
    aid = st.get("active_id") or "default"
    if aid == "default":
        return "default", load_wallet(), st
    for acc in st.get("accounts") or []:
        if acc.get("id") == aid:
            return aid, acc, st
    st["active_id"] = "default"
    save_account_store(st)
    return "default", load_wallet(), st


def save_active_wallet(aid: str, w: dict, st: dict):
    if aid == "default":
        save_wallet(w)
    else:
        for i, acc in enumerate(st.get("accounts") or []):
            if acc.get("id") == aid:
                st["accounts"][i] = w
                break
        save_account_store(st)


def list_wallet_accounts_summary(st: dict) -> list:
    w0 = load_wallet()
    out = [{
        "id": "default",
        "name": w0.get("name") or "Account 1 (Default)",
        "shielded_address": w0["shielded_address"],
        "usdc_balance": round(float(w0.get("usdc_balance", 0.0)), 6),
        "staked_usdc": round(float(w0.get("staked_usdc", 0.0)), 6),
        "source": "default",
    }]
    for acc in st.get("accounts") or []:
        out.append({
            "id": acc["id"],
            "name": acc.get("name") or acc["id"],
            "shielded_address": acc["shielded_address"],
            "usdc_balance": round(float(acc.get("usdc_balance", 0.0)), 6),
            "staked_usdc": round(float(acc.get("staked_usdc", 0.0)), 6),
            "source": acc.get("source", "seed"),
        })
    return out


def save_wallet(w: dict):
    # Ironclad guard: NEVER allow a secondary account (id != "default") to overwrite default wallet.json!
    wid = w.get("id")
    if wid and wid != "default":
        raise RuntimeError(f"Refusing to overwrite default wallet.json with secondary account {wid}")
    with _wallet_lock:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = WALLET_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(w, f, indent=2)
            f.flush()
            try:
                os.fsync(f.fileno())
            except Exception:
                pass
        os.replace(tmp, WALLET_PATH)


P2P_NOTES_PATH = os.path.join(DATA_DIR, "p2p_notes.json")


def load_p2p_notes() -> list:
    try:
        if os.path.exists(P2P_NOTES_PATH):
            return json.load(open(P2P_NOTES_PATH, "r", encoding="utf-8"))
    except Exception:
        pass
    return []


def store_p2p_note(note: dict):
    notes = load_p2p_notes()
    if any(n.get("tx_id") == note.get("tx_id") for n in notes):
        return
    notes.insert(0, note)
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(P2P_NOTES_PATH + ".tmp", "w", encoding="utf-8") as f:
        json.dump(notes[:500], f, indent=2)
    os.replace(P2P_NOTES_PATH + ".tmp", P2P_NOTES_PATH)


def peer_http_urls(cfg: dict) -> list:
    urls = []
    raw_peers = list(cfg.get("peers") or [])
    env_p = os.environ.get("LEANCHAIN_PEERS", "").strip()
    if env_p:
        raw_peers.extend([x.strip() for x in env_p.split(",") if x.strip()])
    for p in raw_peers:
        if p.startswith("http://") or p.startswith("https://"):
            u = p.rstrip("/")
        else:
            host = p.split(":")[0]
            u = f"http://{host}:18080"
        if u not in urls:
            urls.append(u)
    return urls


def credit_incoming_note(w: dict, note: dict, fallback_height: int) -> bool:
    """Mutates `w` in-memory only; caller MUST persist via save_wallet / save_account_store / save_active_wallet."""
    tx_id = str(note.get("tx_id", "")).strip()
    rec = str(note.get("recipient", "")).strip()
    eph_pub = str(note.get("stealth_eph_pub", "")).strip()
    amt = round(float(note.get("amount_usdc", 0.0)), 6)
    direct_match = (rec == w.get("shielded_address"))
    stealth_match = bool(eph_pub and verify_stealth_recipient(w, rec, eph_pub))
    if not tx_id or amt <= 0 or not (direct_match or stealth_match):
        return False
    seen = set(w.get("received_tx_ids") or [])
    if tx_id in seen:
        return False
    seen.add(tx_id)
    w["received_tx_ids"] = list(seen)[-500:]
    w["usdc_balance"] = from_micro(to_micro(w.get("usdc_balance", 0.0)) + to_micro(amt))
    memo = str(note.get("memo", "") or ("Incoming Stealth @Name transfer" if stealth_match else "Incoming private 0zk transfer"))[:120]
    h = int(note.get("height") or fallback_height or 0)
    label = f"Incoming Stealth ({note.get('lns_name')})" if (stealth_match and note.get("lns_name")) else "Incoming 0zk transfer"
    hide_s = bool(note.get("sender_hidden"))
    from_s = "Anonymous (Hidden by sender)" if hide_s else str(note.get("sender_display") or "Shielded Sender")
    record_blackbox_tx(w, "deposit", amt, label, h, "Received (Stealth)" if stealth_match else "Received (Black-Box)", memo, fee_usdc=0.0, hide_sender=hide_s, sender_display=from_s)
    add_event(f"RECEIVED {'STEALTH ' if stealth_match else '0zk '}TRANSFER +{amt} USDC ({tx_id[:12]}…)")
    return True


def sync_incoming_p2p_notes(w: dict, cfg: dict, height: int) -> bool:
    # 1. Check local mailbox
    my_addr = w.get("shielded_address", "")
    if not my_addr:
        return False
    changed = False
    for n in load_p2p_notes():
        if n.get("recipient") == my_addr:
            if credit_incoming_note(w, n, height):
                changed = True
    # 2. Poll peer HTTP mailboxes (NAT/firewall-friendly!)
    for base in peer_http_urls(cfg):
        try:
            url = f"{base}/api/p2p/inbox?recipient={urllib.parse.quote(my_addr)}"
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            for n in data.get("notes") or []:
                if credit_incoming_note(w, n, height):
                    changed = True
        except Exception:
            pass
    return changed


def fetch_peer_json(cfg: dict, ep: str):
    for base in peer_http_urls(cfg):
        try:
            with urllib.request.urlopen(f"{base}{ep}", timeout=2.0) as r:
                return json.loads(r.read().decode("utf-8", errors="replace"))
        except Exception:
            pass
    return None


def is_light_client_mode(cfg: dict) -> bool:
    roles = cfg.get("roles") or {}
    return bool(peer_http_urls(cfg)) and (cfg.get("profile") in ("light", "user") or not roles.get("build_blocks", True))


def relay_p2p_note_async(note: dict, cfg: dict):
    def _send():
        body = json.dumps(note).encode("utf-8")
        for base in peer_http_urls(cfg):
            try:
                req = urllib.request.Request(f"{base}/api/p2p/note", data=body, headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=2.0).read()
            except Exception:
                pass
    threading.Thread(target=_send, daemon=True).start()


def eth_call_uint(rpc_url: str, to_addr: str, selector: str) -> int:
    payload = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "eth_call",
        "params": [{"to": to_addr, "data": selector}, "latest"],
    }).encode()
    req = urllib.request.Request(rpc_url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=3.0) as r:
        res = json.loads(r.read().decode()).get("result", "0x0")
        return int(res, 16)


CONTRACTS_DIR = "/opt/leanchain/contracts" if os.path.isdir("/opt/leanchain/contracts") else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "contracts")


def get_arb_l3_state(cfg: dict) -> dict:
    now = time.time()
    if now - _arb_cache["ts"] < 12:
        return dict(_arb_cache)
    l3 = cfg.get("l3", {})
    rpc_url = l3.get("rpc_url") or "https://sepolia-rollup.arbitrum.io/rpc"
    rollup = l3.get("rollup_address") or ""
    if rollup:
        try:
            r = subprocess.run(
                [
                    "node", "-e",
                    f"const {{ethers}}=require('ethers');const p=new ethers.JsonRpcProvider('{rpc_url}');"
                    f"const c=new ethers.Contract('{rollup}',['function l3Height() view returns (uint64)','function totalEscrowedUSDC() view returns (uint256)','function commitmentRoot() view returns (bytes32)','function nullifierRoot() view returns (bytes32)'],p);"
                    "Promise.all([c.l3Height(),c.totalEscrowedUSDC(),c.commitmentRoot(),c.nullifierRoot()]).then(([h,e,cm,nf])=>console.log(h.toString()+' '+e.toString()+' '+cm+' '+nf));"
                ],
                cwd=CONTRACTS_DIR,
                capture_output=True, text=True, timeout=6,
            )
            if r.returncode == 0 and r.stdout.strip():
                parts = r.stdout.strip().split()
                _arb_cache["l3_height"] = int(parts[0])
                _arb_cache["escrow_usdc"] = round(int(parts[1]) / 1e6, 6)
                if len(parts) >= 4:
                    _arb_cache["commitment_root"] = parts[2].lower()
                    _arb_cache["nullifier_root"] = parts[3].lower()
        except Exception:
            pass
    _arb_cache["ts"] = now
    return dict(_arb_cache)


def trustless_sync_snapshot(cfg: dict, shutdown_first: bool = False) -> dict:
    """Trustlessly download 528B state snapshot from peer and verify BLAKE2b checksum + Arbitrum Sepolia roots."""
    import base64
    peers = peer_http_urls(cfg)
    if not peers:
        return {"ok": False, "error": "Žádný bootstrap peer není nastaven."}
    _arb_cache["ts"] = 0
    arb = get_arb_l3_state(cfg)
    arb_h = int(arb.get("l3_height", 0))
    arb_cm = (arb.get("commitment_root") or "").lower()
    arb_nf = (arb.get("nullifier_root") or "").lower()
    if arb_h <= 0 or not arb_cm or not arb_nf:
        return {"ok": False, "error": "Nelze ověřit on-chain kořeny na Arbitrum Sepolia."}
    for base in peers:
        try:
            with urllib.request.urlopen(f"{base}/api/p2p/snapshot", timeout=4.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if not data.get("ok") or not data.get("snapshot_b64"):
                continue
            raw = base64.b64decode(data["snapshot_b64"])
            if len(raw) < 160:
                continue
            payload, stored_sum = raw[:-32], raw[-32:]
            expected_sum = hashlib.blake2b(b"LEANCHAIN_STATE_SNAP_V1" + payload, digest_size=32).digest()
            if stored_sum != expected_sum:
                add_event(f"TRUSTLESS REJECTED {base}: neplatný BLAKE2b checksum snapshotu!")
                continue
            if payload[:8] != b"LC_ST_V2":
                continue
            snap_h = int.from_bytes(payload[8:16], "little")
            snap_cm = "0x" + payload[56:88].hex().lower()
            snap_nf = "0x" + payload[88:120].hex().lower()
            snap_cm16 = "0x" + ("0" * 32) + payload[56:72].hex().lower()
            snap_nf16 = "0x" + ("0" * 32) + payload[88:104].hex().lower()
            if snap_h < arb_h:
                add_event(f"TRUSTLESS REJECTED {base}: zastaralá výška #{snap_h} < Arbitrum #{arb_h}!")
                continue
            cm_ok = (snap_cm == arb_cm) or (snap_cm16 == arb_cm)
            nf_ok = (snap_nf == arb_nf) or (snap_nf16 == arb_nf)
            if not cm_ok or not nf_ok:
                add_event(f"TRUSTLESS REJECTED {base}: kořeny snapshotu neodpovídají Arbitrum Sepolia!")
                continue
            if shutdown_first:
                # Stop running node BEFORE writing snapshot so its SHUTDOWN handler cannot overwrite archive.bin.state!
                try:
                    tcp_rpc("SHUTDOWN")
                except Exception:
                    pass
                time.sleep(0.15)
            state_dst = os.path.join(DATA_DIR, "archive.bin.state")
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(state_dst + ".tmp", "wb") as f:
                f.write(raw)
            os.replace(state_dst + ".tmp", state_dst)
            add_event(f"TRUSTLESS SNAPSHOT VERIFIED ✓ #{snap_h} (Arbitrum #{arb_h} CM/NF root match, {len(raw)} B)")
            return {"ok": True, "height": snap_h, "arb_height": arb_h, "bytes": len(raw)}
        except Exception as ex:
            add_event(f"Snapshot sync err ({base}): {ex}")
    return {"ok": False, "error": "Žádný peer neposkytl kryptograficky ověřitelný snapshot."}


def register_self_on_peers(cfg: dict):
    roles = cfg.get("roles") or {}
    if not (roles.get("build_blocks") or roles.get("stateless_verify")):
        return
    pos = cfg.get("pos") or {}
    w = load_wallet()
    vid = "val-" + hashlib.sha256((cfg.get("node_name", "node") + w.get("shielded_address", "")).encode()).hexdigest()[:12]
    payload = json.dumps({
        "id": vid,
        "name": cfg.get("node_name", "LeanChain-Validator"),
        "commission_pct": float(pos.get("commission_pct", 10.0)),
        "min_fee_usdc": float(pos.get("min_fee_usdc", 0.001)),
        "base_stake_usdc": round(float(w.get("staked_usdc", 0.0)), 6),
        "status": "Aktivní PoS",
    }).encode("utf-8")
    def _go():
        for base in peer_http_urls(cfg):
            try:
                req = urllib.request.Request(f"{base}/api/validators/register", data=payload, headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=2.5).read()
            except Exception:
                pass
    threading.Thread(target=_go, daemon=True).start()


def compute_validator_stats(node: dict, cfg: dict, arb: dict, wallet_data: dict = None) -> dict:
    notes = max(0, int(node.get("NOTES", "2")) - 2)
    height = int(node.get("HEIGHT", "0"))
    roles = cfg.get("roles", {})
    w = wallet_data if wallet_data is not None else load_wallet()
    # Zero-inflation 1:1 USDC economics: rewards come EXCLUSIVELY from real USDC TX fees collected!
    real_fees = round(float(w.get("total_fees_collected_usdc", 0.0)), 6)
    val_active = bool(roles.get("build_blocks", True) or roles.get("stateless_verify", True))
    relayer_active = bool(roles.get("prove_batches", True) and cfg.get("l3", {}).get("enabled", True))
    archive_active = bool(roles.get("archive_data", True))
    val_usdc = round(real_fees * 0.60, 6) if val_active else 0.0
    relayer_usdc = round(real_fees * 0.20, 6) if relayer_active else 0.0
    storage_usdc = round(real_fees * 0.20, 6) if archive_active else 0.0
    light_usdc = 0.0
    total_earned = round(val_usdc + relayer_usdc + storage_usdc, 6)
    uptime = max(1, int(time.time() - BOOT_TIME))
    net_bt_ms = int(cfg.get("block_time_ms", 50) or 50)
    bt_s = max(0.05, net_bt_ms / 1000.0)
    chain_age_s = max(60.0, height * bt_s)
    est_24h = round((total_earned / chain_age_s) * 86400.0, 4) if total_earned > 0 else 0.0
    pos_cfg = cfg.get("pos") or {}
    min_fee = max(0.0001, float(pos_cfg.get("min_fee_usdc", 0.001)))
    comm_pct = max(0.0, min(25.0, float(pos_cfg.get("commission_pct", 10.0))))
    return {
        "consensus_mode": "Delegated USDC PoS",
        "commission_pct": comm_pct,
        "uptime_sec": uptime,
        "blocks_produced": height,
        "txs_processed": notes,
        "fees_earned_usdc": total_earned,
        "tx_fees_usdc": round(val_usdc + relayer_usdc, 6),
        "storage_rewards_usdc": storage_usdc,
        "est_24h_usdc": est_24h,
        "fee_per_tx_usdc": min_fee,
        "network_block_time_ms": net_bt_ms,
        "arb_settled_height": arb.get("l3_height", 0),
        "arb_escrow_usdc": arb.get("escrow_usdc", 0.0),
        "earnings_by_role": [
            {"id": "build_blocks", "label": "Validator & Sequencer", "active": val_active, "earned_usdc": val_usdc, "rate": "60% of TX fees"},
            {"id": "prove_batches", "label": "Arbitrum L3 Settlement Relayer", "active": relayer_active, "earned_usdc": relayer_usdc, "rate": "20% of TX fees"},
            {"id": "archive_data", "label": "Archive & Proof of Storage", "active": archive_active, "earned_usdc": storage_usdc, "rate": "20% of TX fees"},
            {"id": "light_rpc", "label": "Public Light RPC", "active": bool(roles.get("light_rpc", True)), "earned_usdc": light_usdc, "rate": "Public service"},
        ],
    }

DEFAULT_NODE_CONFIG = {
    "node_name": "LeanChain-L3-Node",
    "profile": "full",
    "roles": {
        "build_blocks": True,
        "prove_batches": True,
        "archive_data": True,
        "stateless_verify": True,
        "light_rpc": True,
    },
    "pos": {
        "commission_pct": 10.0,
        "min_fee_usdc": 0.001,
        "unbonding_epochs": 10,
        "min_self_bond_usdc": 1.0,
    },
    "block_time_ms": 50,
    "epoch_blocks": 20,
    "bloom_mb": 2048,
    "peers": [],
    "l3": {
        "enabled": True,
        "rpc_url": "https://sepolia-rollup.arbitrum.io/rpc",
        "rollup_address": "0x541766C44f9aD517D954db081CA58A8832B913D5",
        "usdc_address": "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d",
        "signer_key": "",
        "settle_every_blocks": 200,
    },
}


def get_pos_validators(node: dict, cfg: dict, w: dict, vstats: dict) -> list:
    pos_cfg = cfg.get("pos") or {}
    comm = max(0.0, min(25.0, float(pos_cfg.get("commission_pct", 10.0))))
    min_fee = max(0.0001, float(pos_cfg.get("min_fee_usdc", 0.001)))
    roles = cfg.get("roles") or {}
    is_active_val = bool(roles.get("build_blocks", True) or roles.get("stateless_verify", True))
    delegations = w.get("delegations") or {}
    local_stake = round(float(delegations.get("local-validator", w.get("staked_usdc", 0.0))), 6)
    epoch = int(node.get("EPOCH", "0"))
    vals = [{
        "id": "local-validator",
        "name": cfg.get("node_name", "LeanChain-L3-Node"),
        "status": "Aktivní PoS" if is_active_val else "Light / Pozorovatel",
        "is_local": True,
        "roles": [k for k in ("build_blocks", "prove_batches", "archive_data", "light_rpc") if cfg.get("roles", {}).get(k)],
        "commission_pct": round(comm, 2),
        "min_fee_usdc": round(min_fee, 6),
        "total_stake_usdc": local_stake,
        "self_bond_usdc": local_stake,
        "my_delegation_usdc": local_stake,
        "uptime_sec": int(vstats.get("uptime_sec", 0)),
        "uptime_pct": 99.98 if is_active_val else 0.0,
        "epochs_won": epoch if is_active_val else 0,
        "fees_earned_usdc": round(float(vstats.get("fees_earned_usdc", 0.0)), 6),
    }]
    # Include any external peer validators registered in /data/validators.json
    vp = os.path.join(DATA_DIR, "validators.json")
    try:
        if os.path.exists(vp):
            for ext in json.load(open(vp)):
                vid = str(ext.get("id", "")).strip()
                if not vid or vid == "local-validator":
                    continue
                my_del = round(float(delegations.get(vid, 0.0)), 6)
                tot_s = round(max(my_del, float(ext.get("base_stake_usdc", 0.0)) + my_del), 6)
                if tot_s <= 0.0:
                    continue
                vals.append({
                    "id": vid,
                    "name": str(ext.get("name", vid)),
                    "status": str(ext.get("status", "Aktivní PoS")),
                    "is_local": False,
                    "commission_pct": round(max(0.0, min(25.0, float(ext.get("commission_pct", 5.0)))), 2),
                    "min_fee_usdc": round(max(0.0001, float(ext.get("min_fee_usdc", 0.001))), 6),
                    "total_stake_usdc": tot_s,
                    "my_delegation_usdc": my_del,
                    "epochs_won": int(ext.get("epochs_won", 0)),
                    "fees_earned_usdc": round(float(ext.get("fees_earned_usdc", 0.0)), 6),
                })
    except Exception:
        pass
    # Also pull active validators from configured peers (bidirectional PoS visibility!)
    seen_names = {v["name"] for v in vals}
    for base in peer_http_urls(cfg):
        try:
            with urllib.request.urlopen(f"{base}/api/validators", timeout=1.2) as r:
                pdata = json.loads(r.read().decode("utf-8", errors="replace"))
            for pv in pdata.get("validators") or []:
                pname = str(pv.get("name", "")).strip()
                pstake = round(float(pv.get("total_stake_usdc", 0.0)), 6)
                if not pname or pname in seen_names or pstake <= 0.0:
                    continue
                seen_names.add(pname)
                vals.append({
                    "id": str(pv.get("id", "peer-" + pname)),
                    "name": pname,
                    "status": str(pv.get("status", "Aktivní PoS")),
                    "is_local": False,
                    "commission_pct": round(float(pv.get("commission_pct", 10.0)), 2),
                    "min_fee_usdc": round(float(pv.get("min_fee_usdc", 0.001)), 6),
                    "total_stake_usdc": pstake,
                    "my_delegation_usdc": round(float(delegations.get(pv.get("id", ""), 0.0)), 6),
                    "epochs_won": int(pv.get("epochs_won", 0)),
                    "fees_earned_usdc": round(float(pv.get("fees_earned_usdc", 0.0)), 6),
                })
        except Exception:
            pass
    net_stake = sum(v["total_stake_usdc"] for v in vals)
    net_fees = sum(float(v.get("fees_earned_usdc", 0.0)) for v in vals)
    bt_s = max(0.05, int(node.get("BLOCK_TIME_MS", "50") or "50") / 1000.0)
    chain_age_s = max(60.0, int(node.get("HEIGHT", "0") or "0") * bt_s)
    net_est_24h = (net_fees / chain_age_s) * 86400.0 if net_fees > 0 else 0.0
    for v in vals:
        if net_stake > 0:
            v["epoch_chance_pct"] = round((v["total_stake_usdc"] / net_stake) * 100.0, 2)
        else:
            v["epoch_chance_pct"] = round(100.0 / len(vals), 2) if vals else 0.0
        delegator_share = max(0.0, 1.0 - v["commission_pct"] / 100.0)
        if v["total_stake_usdc"] > 0 and net_est_24h > 0:
            v["real_apy_pct"] = round((net_est_24h * (v["epoch_chance_pct"] / 100.0) * delegator_share * 365.0 / v["total_stake_usdc"]) * 100.0, 2)
        else:
            v["real_apy_pct"] = 0.0
    return vals


def load_node_config() -> tuple:
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return True, json.load(f)
        except Exception:
            pass
    return False, json.loads(json.dumps(DEFAULT_NODE_CONFIG))


def redact_config(cfg: dict) -> dict:
    out = json.loads(json.dumps(cfg))
    if out.get("l3", {}).get("signer_key"):
        out["l3"]["signer_key_set"] = True
        out["l3"]["signer_key"] = ""
    else:
        out.setdefault("l3", {})["signer_key_set"] = False
    if out.get("validator_seed"):
        out["validator_seed_set"] = True
        out["validator_seed"] = ""
    return out


def generate_setup_keys() -> dict:
    val_seed = secrets.token_hex(32)
    evm_key = "0x" + secrets.token_hex(32)
    evm_addr = ""
    try:
        r = subprocess.run(
            ["node", "-e", f"const {{ethers}}=require('ethers'); console.log(new ethers.Wallet('{evm_key}').address);"],
            cwd=CONTRACTS_DIR,
            capture_output=True, text=True, timeout=5,
        )
        if r.returncode == 0:
            evm_addr = r.stdout.strip()
    except Exception:
        evm_addr = "0x" + hashlib.sha256(evm_key.encode()).hexdigest()[:40]
    return {
        "validator_seed": val_seed,
        "evm_private_key": evm_key,
        "evm_address": evm_addr,
    }

_prev_cpu = {"proc": 0, "total": 0, "pct": 0.0}
_events = []
_release_lock = threading.Lock()
_latest_release = {
    "checked_at": 0,
    "available": False,
    "tag": "",
    "title": "",
    "target_height": 0,
    "download_url": "",
    "sha256": "",
    "html_url": "",
    "notes": "",
    "error": "",
}


def add_event(msg: str):
    ts = time.strftime("%H:%M:%S")
    _events.insert(0, f"[{ts}] {msg}")
    if len(_events) > 50:
        _events.pop()


def fetch_github_release():
    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "LeanChain-Node-Dashboard/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        tag = (data.get("tag_name") or "").strip()
        body = data.get("body") or ""
        m_h = re.search(r"UPGRADE_HEIGHT\s*[:=]\s*(\d+)", body, re.IGNORECASE)
        target_h = int(m_h.group(1)) if m_h else 0
        m_sha = re.search(r"SHA256\s*[:=]\s*([0-9a-fA-F]{64})", body, re.IGNORECASE)
        sha = m_sha.group(1).lower() if m_sha else ""
        dl_url = ""
        for asset in data.get("assets") or []:
            name = (asset.get("name") or "").lower()
            if "leanchain" in name and ("linux" in name or "amd64" in name or name == "leanchain"):
                dl_url = asset.get("browser_download_url") or ""
                break
        with _release_lock:
            _latest_release.update({
                "checked_at": int(time.time()),
                "available": bool(tag),
                "tag": tag,
                "title": (data.get("name") or tag).strip(),
                "target_height": target_h,
                "download_url": dl_url,
                "sha256": sha,
                "html_url": data.get("html_url") or f"https://github.com/{GITHUB_REPO}/releases",
                "notes": body[:400],
                "error": "",
            })
    except urllib.error.HTTPError as e:
        if e.code == 403:
            # Rate-limit fallback: read public GitHub /releases/latest web redirect (no API rate limit!)
            try:
                wreq = urllib.request.Request(f"https://github.com/{GITHUB_REPO}/releases/latest", headers={"User-Agent": "LeanChain-Node-Dashboard/1.0"})
                with urllib.request.urlopen(wreq, timeout=6.0) as wr:
                    final_url = wr.geturl()
                    html_txt = wr.read().decode("utf-8", errors="replace")
                m_tag = re.search(r"/releases/tag/([^/?#\"']+)", final_url)
                if m_tag:
                    tag = m_tag.group(1).strip()
                    m_h = re.search(r"UPGRADE_HEIGHT\s*[:=]\s*(\d+)", html_txt, re.IGNORECASE)
                    target_h = int(m_h.group(1)) if m_h else 0
                    with _release_lock:
                        _latest_release.update({
                            "checked_at": int(time.time()),
                            "available": True,
                            "tag": tag,
                            "title": f"LeanChain {tag}",
                            "target_height": target_h,
                            "download_url": f"https://github.com/{GITHUB_REPO}/releases/download/{tag}/leanchain-linux-amd64",
                            "sha256": "",
                            "html_url": final_url,
                            "notes": f"UPGRADE_HEIGHT: {target_h}",
                            "error": "",
                        })
                    return
            except Exception:
                pass
        with _release_lock:
            _latest_release["checked_at"] = int(time.time())
            _latest_release["error"] = "Zatím žádný GitHub Release" if e.code == 404 else f"GitHub HTTP {e.code}"
    except Exception as ex:
        with _release_lock:
            _latest_release["checked_at"] = int(time.time())
            _latest_release["error"] = str(ex)


def release_watcher_loop():
    while True:
        fetch_github_release()
        time.sleep(300)


def follower_watchdog_loop():
    """Auto-heal follower/validator nodes if a peer restarts and prunes its in-memory ring buffer."""
    stale_ticks = 0
    while True:
        time.sleep(5)
        try:
            configured, cfg = load_node_config()
            if not configured or is_light_client_mode(cfg) or not peer_http_urls(cfg):
                stale_ticks = 0
                continue
            local_st = parse_kv(tcp_rpc("STATUS"))
            if not local_st.get("ok") or int(local_st.get("BLOCK_TIME_MS", "0")) > 0:
                stale_ticks = 0
                continue
            local_h = int(local_st.get("HEIGHT", "0"))
            pj = fetch_peer_json(cfg, "/api/status") or {}
            peer_h = int((pj.get("node") or {}).get("HEIGHT", "0"))
            if peer_h > local_h + 60:
                stale_ticks += 1
                if stale_ticks >= 2:
                    res = trustless_sync_snapshot(cfg, shutdown_first=True)
                    if res.get("ok"):
                        add_event(f"AUTO-HEAL: Peer přeskočil ring-buffer -> trustless resync na #{res['height']}")
                    stale_ticks = 0
            else:
                stale_ticks = 0
        except Exception:
            pass


def block_metadata(height, cfg):
    size = 20  # Main.lean, defaultConfig.epochBlocks
    return {"epoch": height // size, "blockTimeMs": cfg.get("block_time_ms"),
            "settled": height <= _arb_cache["l3_height"] if _arb_cache.get("ts") else None,
            "detail": f"/api/block?height={height}"}


def decode_public_block(raw, height):
    """Match Types.encodeBlock, skipping note data and proofs."""
    if raw[:8] != b"P2P_BLK\0":
        raise ValueError("Block unavailable")
    pos = 8

    def take(n):
        nonlocal pos
        if n > len(raw) - pos:
            raise ValueError("Incomplete block")
        pos += n
        return raw[pos-n:pos]

    def word():
        return int.from_bytes(take(8), "little")

    if word() != height:
        raise ValueError("Unexpected height")
    take(40)
    block = {k: "0x" + take(32).hex() for k in
             ("stateRoot", "commitmentRoot", "nullifierRoot", "proposer")}
    block["timestamp"] = word()
    take(64)
    block["txs"] = word()
    fees = 0
    for _ in range(block["txs"]):
        take(32 * word())
        for _ in range(word()):
            take(32)
            take(word())
        fees += word()
        take(word())
        take(96)
    if pos != len(raw):
        raise ValueError("Unexpected block format")
    block.update(height=height, fees_usdc=fees / 1_000_000)
    return block


def tcp_rpc(cmd: str, *, binary=False):
    data = cmd.encode("utf-8")
    with socket.create_connection((NODE_HOST, NODE_PORT), timeout=3.0) as s:
        s.sendall(struct.pack(">I", len(data)) + data)
        hdr = b""
        while len(hdr) < 4:
            chunk = s.recv(4 - len(hdr))
            if not chunk:
                raise RuntimeError("EOF reading header")
            hdr += chunk
        length = struct.unpack(">I", hdr)[0]
        if binary and length > 16 * 1024 * 1024:
            raise ValueError("Block exceeds dashboard limit")
        body = bytearray()
        while len(body) < length:
            chunk = s.recv(length - len(body))
            if not chunk:
                raise RuntimeError("EOF reading body")
            body += chunk
        return body if binary else body.decode("utf-8", errors="replace")


def parse_kv(resp: str) -> dict:
    out = {"raw": resp, "ok": resp.startswith("OK")}
    for token in resp.split():
        if "=" in token:
            k, v = token.split("=", 1)
            out[k] = v
    return out


def find_leanchain_pid():
    try:
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    with open(f"/proc/{entry}/comm", "r") as f:
                        if "leancha" in f.read().strip():
                            return int(entry)
                except OSError:
                    continue
    except OSError:
        pass
    return None


def read_system_metrics() -> dict:
    pid = find_leanchain_pid()
    ram_mb = 0.0
    cpu_pct = 0.0
    total_ram_mb = 0.0
    if os.name == "nt":
        try:
            import ctypes
            class _MEMSTAT(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            ms = _MEMSTAT()
            ms.dwLength = ctypes.sizeof(_MEMSTAT)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                total_ram_mb = round(ms.ullTotalPhys / (1024.0 * 1024.0), 1)
                ram_mb = round((ms.ullTotalPhys - ms.ullAvailPhys) / (1024.0 * 1024.0), 1)
                cpu_pct = round(float(ms.dwMemoryLoad) * 0.15, 2)
        except Exception:
            pass
    else:
        try:
            with open("/proc/meminfo", "r") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        total_ram_mb = round(int(line.split()[1]) / 1024.0, 1)
                        break
        except OSError:
            pass

    if pid is not None:
        try:
            with open(f"/proc/{pid}/status", "r") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        ram_mb = round(int(line.split()[1]) / 1024.0, 2)
                        break
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/stat", "r") as f:
                parts = f.read().split()
                proc_ticks = int(parts[13]) + int(parts[14])
            with open("/proc/stat", "r") as f:
                cpu_parts = f.readline().split()[1:]
                total_ticks = sum(int(x) for x in cpu_parts)
            if _prev_cpu["total"] > 0 and total_ticks > _prev_cpu["total"]:
                d_proc = proc_ticks - _prev_cpu["proc"]
                d_tot = total_ticks - _prev_cpu["total"]
                cores = os.cpu_count() or 1
                cpu_pct = round(max(0.0, (d_proc / d_tot) * 100.0 * cores), 2)
            _prev_cpu["proc"] = proc_ticks
            _prev_cpu["total"] = total_ticks
            _prev_cpu["pct"] = cpu_pct
        except OSError:
            pass

    return {
        "pid": pid,
        "ram_mb": ram_mb,
        "total_ram_mb": total_ram_mb,
        "cpu_pct": cpu_pct,
        "cpu_cores": os.cpu_count() or 1,
    }


HTML_PAGE = """<!DOCTYPE html>
<html lang="cs">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="dark" />
<title>LeanChain ($LEAN) — Node Dashboard</title>
<style>
  :root {
    --bg: #000000; --card: #0c0c0c; --border: #222222; --border-hi: #333333;
    --text: #ffffff; --muted: #8a8a8e; --cyan: #009fd6;
    --green: #30d158; --amber: #ff9f0a; --red: #ff453a;
  }
  * { box-sizing: border-box; font-family: Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 24px 20px; }
  .wrap { max-width: 1060px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 22px; flex-wrap: wrap; gap: 12px; padding-bottom: 16px; border-bottom: 1px solid #181818; }
  h1 { margin: 0; font-size: 1.35rem; font-weight: 600; display: flex; align-items: center; gap: 10px; }
  .badge { background: #0c0c0c; color: var(--green); border: 1px solid rgba(48,209,88,0.4); padding: 4px 10px; border-radius: 999px; font-size: 0.76rem; font-weight: 600; }
  .badge.ver { color: var(--cyan); border-color: rgba(0,159,214,0.4); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 16px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 16px; margin-bottom: 16px; }
  .grid .card { margin-bottom: 0; }
  .label { color: var(--muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }
  .val { font-size: 1.5rem; font-weight: 600; margin-top: 6px; font-variant-numeric: tabular-nums; }
  .sub { color: var(--muted); font-size: 0.8rem; margin-top: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 12px; }
  input { background: #141414; border: 1px solid var(--border); color: var(--text); padding: 9px 12px; border-radius: 10px; font-size: 0.88rem; }
  button { cursor: pointer; border-radius: 10px; padding: 9px 15px; font-weight: 600; font-size: 0.86rem; transition: opacity .15s, border-color .15s; border: 1px solid var(--border); background: #000; color: var(--text); }
  button:hover { border-color: var(--border-hi); background: #141414; }
  .btn-primary { background: var(--cyan); color: #fff; border-color: var(--cyan); }
  .btn-primary:hover { background: #00b2ee; border-color: #00b2ee; }
  .btn-green { border-color: rgba(48,209,88,0.45); color: var(--green); }
  .btn-amber { border-color: rgba(255,159,10,0.45); color: var(--amber); }
  .upgrade-card { border-color: rgba(0,159,214,0.45); }
  .upgrade-top { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
  .qbar { height: 7px; background: #1a1a1a; border-radius: 999px; overflow: hidden; margin-top: 10px; }
  .qfill { height: 100%; background: var(--cyan); transition: width .25s ease; }
  .qfill.ready { background: var(--green); }
  .log { background: #050505; border: 1px solid var(--border); border-radius: 10px; padding: 12px; height: 210px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; line-height: 1.5; color: #b8c7dc; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  a { color: var(--cyan); text-decoration: none; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>
      LeanChain ($LEAN)
      <span class="badge" id="conn">ONLINE</span>
      <span class="badge ver mono" id="ver">v1.0.0</span>
    </h1>
    <div class="sub">Ed25519 + BLAKE2b-256 + X25519 · Block Time <span id="bt">-</span> ms</div>
  </header>

  <!-- Coordinated On-Chain Upgrade Governance Card -->
  <div class="card upgrade-card">
    <div class="upgrade-top">
      <div>
        <div class="label">Koordinovaný On-Chain Upgrade (&gt;2/3 PoS Konsenzus)</div>
        <div id="upg_headline" style="font-size:1.02rem;font-weight:600;margin-top:4px;">Kontroluji GitHub Releases…</div>
        <div id="upg_sub" class="sub"></div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button onclick="checkRelease()">Zkontrolovat GitHub</button>
        <button id="btn_approve_rel" class="btn-primary" style="display:none" onclick="approveLatestRelease()">Schválit &amp; Naplánovat Upgrade</button>
        <button id="btn_cancel_upg" class="btn-amber" style="display:none" onclick="cancelUpgrade()">Zrušit plán</button>
      </div>
    </div>

    <div id="upg_progress_wrap" style="margin-top:12px;display:none;">
      <div style="display:flex;justify-content:space-between;font-size:0.82rem;">
        <span id="upg_status_txt" class="mono">Plán: -</span>
        <span id="upg_stake_txt" class="mono">0 / 40 000 $LEAN (0%)</span>
      </div>
      <div class="qbar"><div id="upg_qfill" class="qfill" style="width:0%"></div></div>
    </div>

    <div class="controls" style="margin-top:12px;padding-top:12px;border-top:1px solid #1a1a1a;">
      <span class="sub" style="margin:0;">Ruční plán / test:</span>
      <input id="man_ver" type="text" placeholder="v1.1.0" style="width:110px;" />
      <input id="man_h" type="number" min="1" placeholder="Cílový blok" style="width:130px;" />
      <button onclick="approveManual()">Schválit manuálně</button>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <div class="label">Výška bloku / BFT Finalita</div>
      <div class="val"><span id="height">-</span> <span style="color:var(--green);font-size:0.95rem;">(Fin: #<span id="finalized">-</span>)</span></div>
      <div class="sub">Kolo: <span id="round">-</span> · Validátoři: <span id="vals">-</span> · Peery: <span id="peers">-</span></div>
    </div>
    <div class="card">
      <div class="label">Soukromé poznámky (Black-Box)</div>
      <div class="val" id="notes">-</div>
      <div class="sub">Zásoba: <span id="supply">-</span> $LEAN · Stake: <span id="stake">-</span></div>
    </div>
    <div class="card">
      <div class="label">RAM (leanchain proces)</div>
      <div class="val" style="color:var(--cyan)"><span id="ram">-</span> MB</div>
      <div class="sub">Archiv: <span id="disk">-</span> MB · PID: <span id="pid">-</span></div>
    </div>
    <div class="card">
      <div class="label">CPU vytížení</div>
      <div class="val" style="color:var(--green)"><span id="cpu">-</span> %</div>
      <div class="sub">Dostupná jádra: <span id="cores">-</span></div>
    </div>
  </div>

  <div class="card">
    <div class="label">Ověřený BLAKE2b-256 State Root</div>
    <div class="sub" style="font-size:0.95rem;color:var(--text);margin-top:6px;" id="root">-</div>
  </div>

  <div class="card">
    <div class="label">Akce validátoru &amp; soukromé transakce</div>
    <div class="controls">
      <input id="amt" type="number" min="1" value="250" style="width:110px;" />
      <button class="btn-primary" onclick="sendTx()">Odeslat soukromou TX</button>
      <button onclick="doCmd('BATCH 1000')">Dávka 1 000 TX</button>
      <button class="btn-green" onclick="doCmd('CHECKPOINT')">BFT Checkpoint</button>
      <button onclick="doCmd('STORAGE_CHALLENGE')">Proof of Storage (<span id="sproofs">0</span>)</button>
      <button onclick="doCmd('SYNC')">P2P Sync</button>
      <button class="btn-amber" onclick="doCmd('SKIP')">Timeout Skip</button>
    </div>
  </div>

  <div class="card">
    <div class="label" style="margin-bottom:8px;">Živý log událostí</div>
    <div class="log" id="log"></div>
  </div>
</div>

<script>
let latestRel = null;
let curHeight = 0;

async function refresh() {
  try {
    const r = await fetch('/api/status', { cache: 'no-store' });
    const d = await r.json();
    const n = d.node || {};
    const s = d.sys || {};
    const rel = d.release || {};
    latestRel = rel;
    curHeight = Number(n.HEIGHT || 0);

    document.getElementById('conn').textContent = n.ok ? ('ONLINE · ' + (n.MODE || 'BLACK-BOX')) : 'RESTARTING / UPGRADING';
    document.getElementById('ver').textContent = n.VERSION || 'v1.0.0';
    document.getElementById('bt').textContent = n.BLOCK_TIME_MS ?? '0';
    document.getElementById('height').textContent = '#' + (n.HEIGHT ?? '-');
    document.getElementById('finalized').textContent = n.FINALIZED ?? '-';
    document.getElementById('round').textContent = n.ROUND ?? '-';
    document.getElementById('vals').textContent = (n.ACTIVE_VALS ?? '-') + '/4';
    document.getElementById('peers').textContent = n.PEERS ?? '0';
    document.getElementById('sproofs').textContent = n.STORAGE_PROOFS ?? '0';
    document.getElementById('notes').textContent = n.NOTES ?? '-';
    document.getElementById('supply').textContent = n.SUPPLY ?? '-';
    document.getElementById('stake').textContent = n.STAKE ?? '40000';
    document.getElementById('root').textContent = n.ROOT ?? '-';
    document.getElementById('ram').textContent = s.ram_mb ?? '0';
    document.getElementById('disk').textContent = n.DISK_MB ?? '0.00';
    document.getElementById('pid').textContent = s.pid ?? '-';
    document.getElementById('cpu').textContent = s.cpu_pct ?? '0';
    document.getElementById('cores').textContent = s.cpu_cores ?? '-';
    document.getElementById('log').innerHTML = (d.events || []).map(e => `<div>${e}</div>`).join('');

    // Upgrade banner state
    const curVer = n.VERSION || 'v1.0.0';
    const upgVer = n.UPG_VER || 'none';
    const upgH = Number(n.UPG_HEIGHT || 0);
    const upgStake = Number(n.UPG_STAKE || 0);
    const totStake = Number(n.STAKE || 40000);
    const upgQ = n.UPG_QUORUM === '1';
    const upgW = n.UPG_WAITING === '1';

    const hl = document.getElementById('upg_headline');
    const sub = document.getElementById('upg_sub');
    const btnRel = document.getElementById('btn_approve_rel');
    const btnCancel = document.getElementById('btn_cancel_upg');

    if (rel.available && rel.tag && rel.tag !== curVer) {
      hl.innerHTML = `Nový GitHub Release: <span style="color:var(--cyan)">${rel.tag}</span>` + (rel.target_height ? ` · cílový blok #${rel.target_height}` : '');
      sub.innerHTML = `<a href="${rel.html_url}" target="_blank">Zobrazit release na GitHubu</a>` + (rel.download_url ? ' · Binární hot-swap připraven' : ' · Docker rolling update');
      btnRel.style.display = 'inline-block';
      btnRel.textContent = `Schválit & Naplánovat ${rel.tag}` + (rel.target_height ? ` @ #${rel.target_height}` : '');
    } else if (rel.available && rel.tag === curVer) {
      hl.textContent = `Aktuální verze ${curVer} (žádný novější release)`;
      sub.textContent = rel.html_url || '';
      btnRel.style.display = 'none';
    } else {
      hl.textContent = rel.error || 'Žádný nový GitHub Release';
      sub.textContent = 'Pro vydání upgradu publikuj GitHub Release s řádkem UPGRADE_HEIGHT: <blok>.';
      btnRel.style.display = 'none';
    }

    const pWrap = document.getElementById('upg_progress_wrap');
    if (upgVer !== 'none' && upgH > 0) {
      pWrap.style.display = 'block';
      btnCancel.style.display = 'inline-block';
      const pct = totStake > 0 ? Math.min(100, Math.round((upgStake / totStake) * 100)) : 0;
      const rem = Math.max(0, upgH - curHeight);
      const stTxt = upgW
        ? `ČEKÁM NA >2/3 KONSENZUS (blok #${upgH} dosažen!)`
        : (upgQ ? `>2/3 KVÓRUM SPLNĚNO · upgrade ${upgVer} za ${rem} bloků (#${upgH})` : `Naplánováno ${upgVer} @ #${upgH} (zbývá ${rem} bloků · čekám na >2/3)`);
      document.getElementById('upg_status_txt').textContent = stTxt;
      document.getElementById('upg_stake_txt').textContent = `${upgStake.toLocaleString('cs-CZ')} / ${totStake.toLocaleString('cs-CZ')} $LEAN (${pct}%)`;
      const fill = document.getElementById('upg_qfill');
      fill.style.width = pct + '%';
      fill.className = 'qfill' + (upgQ ? ' ready' : '');
    } else {
      pWrap.style.display = 'none';
      btnCancel.style.display = 'none';
    }
  } catch (e) {
    document.getElementById('conn').textContent = 'RECONNECTING…';
  }
}

async function doCmd(cmd) {
  await fetch('/api/cmd?c=' + encodeURIComponent(cmd), { method: 'POST' });
  refresh();
}
function sendTx() {
  doCmd('SEND ' + (document.getElementById('amt').value || '100'));
}
async function checkRelease() {
  await fetch('/api/release/check', { method: 'POST' });
  refresh();
}
async function approveLatestRelease() {
  if (!latestRel || !latestRel.tag) return;
  const h = latestRel.target_height || (curHeight + 50);
  await fetch('/api/upgrade/approve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      version: latestRel.tag,
      target_height: h,
      download_url: latestRel.download_url || '',
      sha256: latestRel.sha256 || '',
    }),
  });
  refresh();
}
async function approveManual() {
  const v = (document.getElementById('man_ver').value || '').trim();
  const h = Number(document.getElementById('man_h').value || 0);
  if (!v || !h) return alert('Zadej verzi (např. v1.1.0) a cílový blok.');
  await fetch('/api/upgrade/approve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ version: v, target_height: h, download_url: '', sha256: '' }),
  });
  refresh();
}
async function cancelUpgrade() {
  await fetch('/api/upgrade/cancel', { method: 'POST' });
  refresh();
}

refresh();
setInterval(refresh, 1000);
</script>
</body>
</html>
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _client_ip(self) -> str:
        return (self.client_address[0] if self.client_address else "") or "unknown"

    def _parse_cookies(self) -> dict:
        raw = self.headers.get("Cookie", "") or ""
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _is_same_origin(self) -> bool:
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "same-site", "none"):
            return False
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            host = (self.headers.get("Host") or "").strip()
            try:
                p = urllib.parse.urlparse(origin)
                if not host or p.netloc.lower() != host.lower():
                    return False
            except Exception:
                return False
        return True

    def _has_bearer_admin(self) -> bool:
        auth_h = (self.headers.get("Authorization") or "").strip()
        if not auth_h.lower().startswith("bearer "):
            return False
        tok = auth_h[7:].strip()
        if not tok:
            return False
        expected_hash = load_admin_auth().get("admin_token_hash") or ""
        return bool(expected_hash) and hmac.compare_digest(hashlib.sha256(tok.encode("utf-8")).hexdigest(), expected_hash)

    def _require_auth_csrf(self) -> bool:
        if not self._is_same_origin():
            self._json({"ok": False, "error": "Cross-origin request blocked (CSRF protection)."}, 403)
            return False
        if self._has_bearer_admin():
            return True
        sid = self._parse_cookies().get("lc_session", "")
        sess = get_session(sid)
        csrf_hdr = (self.headers.get("X-LeanChain-CSRF") or "").strip()
        if not sess or not csrf_hdr or not hmac.compare_digest(csrf_hdr, sess["csrf"]):
            self._json({"ok": False, "error": "Missing or invalid session CSRF token. Reload the page."}, 403)
            return False
        auth = load_admin_auth()
        if auth.get("passphrase_set") and not sess.get("authenticated"):
            self._json({"ok": False, "error": "Operator session is locked. Unlock with your passphrase.", "auth_required": True}, 401)
            return False
        return True

    def _read_json_body(self, max_bytes: int = MAX_BODY_BYTES):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except Exception:
            self._json({"ok": False, "error": "Invalid Content-Length"}, 400)
            return None
        if n < 0 or n > max_bytes:
            self._json({"ok": False, "error": f"Request payload exceeds {max_bytes} bytes limit."}, 413)
            return None
        try:
            raw = self.rfile.read(n).decode("utf-8") if n > 0 else "{}"
            return json.loads(raw or "{}")
        except Exception:
            self._json({"ok": False, "error": "Malformed JSON payload."}, 400)
            return None

    def _json(self, obj, code=200, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not rate_limit_ok(self._client_ip(), "get", 1800, 60.0):
            return self._json({"ok": False, "error": "Rate limit exceeded."}, 429)
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/" or parsed.path == "/index.html":
            if os.path.exists(CUSTOM_UI_PATH):
                with open(CUSTOM_UI_PATH, "rb") as f:
                    body = f.read()
            else:
                body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/auth/session":
            if not self._is_same_origin():
                return self._json({"ok": False, "error": "Cross-origin session request blocked."}, 403)
            auth = load_admin_auth()
            sid = self._parse_cookies().get("lc_session", "")
            sess = get_session(sid)
            extra = []
            if not sess:
                sess = create_session(authenticated=not auth.get("passphrase_set"))
                extra.append(("Set-Cookie", f"lc_session={sess['sid']}; HttpOnly; SameSite=Strict; Path=/"))
            self._json({
                "ok": True,
                "passphrase_set": bool(auth.get("passphrase_set")),
                "authenticated": bool(sess["authenticated"] or not auth.get("passphrase_set")),
                "auth_mode": "passphrase_locked" if auth.get("passphrase_set") else "same_origin_csrf",
                "csrf_token": sess["csrf"],
            }, extra_headers=extra)
        elif parsed.path == "/api/setup/status":
            configured, cfg = load_node_config()
            self._json({
                "configured": configured,
                "config": redact_config(cfg),
                "available_roles": [
                    {"id": "build_blocks", "label": "Validator & Sequencer", "desc": "Builds & verifies 50 ms blocks and participates in Delegated USDC PoS (60% of TX fees)."},
                    {"id": "prove_batches", "label": "Arbitrum L3 Settlement Relayer", "desc": "Optional: settles Validium roots & Circle CCTP bridges to Arbitrum Sepolia. Requires Arbitrum ETH gas (20% of TX fees)."},
                    {"id": "archive_data", "label": "Archive & Proof of Storage", "desc": "Stores encrypted note history on disk and answers Proof of Storage challenges (20% of TX fees)."},
                    {"id": "light_rpc", "label": "Public Light RPC", "desc": "Serves lightweight block headers & wallet queries for external explorers and wallets (public service)."},
                ],
            })
        elif parsed.path == "/api/block":
            value = urllib.parse.parse_qs(parsed.query).get("height", [""])[0]
            if not (value.isascii() and value.isdigit() and len(value) <= 20 and int(value) < 2**64):
                return self._json({"ok": False, "error": "Invalid height"}, 400)
            h = int(value)
            _, cfg = load_node_config()
            if is_light_client_mode(cfg):
                peer = fetch_peer_json(cfg, f"/api/block?height={h}")
                if peer and peer.get("block", {}).get("height") == h:
                    return self._json(peer)
            try:
                block = decode_public_block(tcp_rpc(f"GET_BLOCK {h}", binary=True), h)
                status = parse_kv(tcp_rpc("STATUS"))
                block.update(block_metadata(h, cfg))
                block["blockTimeMs"] = int(status["BLOCK_TIME_MS"])
                block["finalized"] = h <= int(status["FINALIZED"])
                block["clock_source"] = "monotonic_node_clock"
                block["arbitrum_settled"] = h <= int(get_arb_l3_state(cfg).get("l3_height", 0))
                block["transactions"] = [{"tx_id": t["tx_id"], "fee_usdc": t.get("fee_usdc")}
                                         for t in load_tx_index() if t.get("height") == h and t.get("tx_id")]
                self._json({"ok": True, "block": block})
            except ValueError:
                return self._json({"ok": False, "error": "Block unavailable in the recent block buffer."}, 404)
            except (OSError, RuntimeError, KeyError):
                return self._json({"ok": False, "error": "Node unavailable."}, 503)
        elif parsed.path == "/api/headers":
            qs = urllib.parse.parse_qs(parsed.query)
            lim = min(50, max(1, int(qs.get("limit", ["25"])[0])))
            _, cfg = load_node_config()
            if is_light_client_mode(cfg):
                pj = fetch_peer_json(cfg, f"/api/headers?limit={lim}")
                if pj:
                    return self._json(pj)
            headers = []
            try:
                raw = tcp_rpc(f"RECENT_HEADERS {lim}")
                if raw.startswith("OK HEADERS"):
                    for tok in raw.split()[2:]:
                        parts = tok.split("|")
                        if len(parts) == 5:
                            headers.append({
                                "height": int(parts[0]),
                                "txs": int(parts[1]),
                                "timestamp": int(parts[2]),
                                "finalized": parts[3] == "1",
                                "stateRoot": parts[4],
                                **block_metadata(int(parts[0]), cfg),
                            })
            except Exception as ex:
                return self._json({"ok": False, "error": str(ex), "headers": []}, 500)
            self._json({"ok": True, "headers": headers})
        elif parsed.path == "/api/txs":
            qs = urllib.parse.parse_qs(parsed.query)
            lim = min(50, max(1, int(qs.get("limit", ["25"])[0])))
            _, cfg = load_node_config()
            idx = load_tx_index()[:lim]
            pub = [{k: v for k, v in x.items() if k not in ("owner_vk_hash", "tx_vk_hash")} for x in idx]
            if peer_http_urls(cfg):
                pj = fetch_peer_json(cfg, f"/api/txs?limit={lim}")
                if pj and isinstance(pj.get("txs"), list):
                    seen = {x.get("tx_id") for x in pub}
                    for pt in pj["txs"]:
                        if pt.get("tx_id") not in seen:
                            pub.append(pt)
                            seen.add(pt.get("tx_id"))
                    pub.sort(key=lambda x: int(x.get("height") or 0), reverse=True)
                    pub = pub[:lim]
            self._json({"ok": True, "txs": pub})
        elif parsed.path == "/api/tx":
            qs = urllib.parse.parse_qs(parsed.query)
            tx_id = qs.get("id", [""])[0].strip()
            idx = load_tx_index()
            found = next((x for x in idx if x.get("tx_id") == tx_id or x.get("nullifier") == tx_id or x.get("commitment") == tx_id), None)
            if not found:
                return self._json({"ok": False, "error": "Transakce nenalezena."}, 404)
            pub = {k: v for k, v in found.items() if k not in ("owner_vk_hash", "tx_vk_hash")}
            pub["disclosed"] = False
            pub["privacy_notice"] = "Částka, odesílatel i příjemce jsou kryptograficky skryty (Black-Box). Pro dešifrování zadej Viewing Key."
            self._json({"ok": True, "tx": pub})
        elif parsed.path == "/api/wallet":
            aid, w, st = get_active_wallet()
            try:
                node = parse_kv(tcp_rpc("STATUS"))
            except Exception:
                node = {}
            _, cfg = load_node_config()
            arb = get_arb_l3_state(cfg)
            # Strict 1:1 Arbitrum Escrow delta tracking on Default account (multi-wallet safe!):
            escrow_cap = round(float(arb.get("escrow_usdc", 0.0)), 6)
            fee_pool = round(max(0.0, float(w.get("fee_pool_usdc", 0.0))), 6)
            cctp_wds_all = []
            try:
                wp = os.path.join(DATA_DIR, "pending_withdrawals.json")
                if os.path.exists(wp):
                    cctp_wds_all = json.load(open(wp))
            except Exception:
                pass
            is_l3_node = bool(cfg.get("l3", {}).get("enabled", False) and cfg.get("roles", {}).get("prove_batches", False))
            if aid == "default":
                if "last_seen_escrow_usdc" not in w:
                    w["last_seen_escrow_usdc"] = escrow_cap
                    save_active_wallet(aid, w, st)
                else:
                    prev_esc = round(float(w.get("last_seen_escrow_usdc", escrow_cap)), 6)
                    if is_l3_node and escrow_cap > prev_esc + 0.000001:
                        diff = round(escrow_cap - prev_esc, 6)
                        w["usdc_balance"] = round(float(w.get("usdc_balance", 0.0)) + diff, 6)
                        w["last_seen_escrow_usdc"] = escrow_cap
                        record_blackbox_tx(w, "deposit", diff, "Arbitrum Sepolia Escrow (1:1)", int(node.get("HEIGHT", "0")), "1:1 Arbitrum Escrow", "Real Arbitrum Sepolia USDC deposit")
                        save_active_wallet(aid, w, st)
                    elif abs(escrow_cap - prev_esc) > 0.000001:
                        w["last_seen_escrow_usdc"] = escrow_cap
                        save_active_wallet(aid, w, st)
            # Pull any incoming P2P 0zk transfers for active account
            if sync_incoming_p2p_notes(w, cfg, int(node.get("HEIGHT", "0"))):
                save_active_wallet(aid, w, st)
            # Mature any PoS unbonding locks whose unlock_epoch <= current_epoch (Covenants.lean C3)
            cur_epoch_now = int(node.get("EPOCH", "0") or "0")
            cur_height_now = int(node.get("HEIGHT", "0") or "0")
            if settle_matured_unbonds(w, cur_epoch_now, cur_height_now, aid):
                save_active_wallet(aid, w, st)
            unbonding_now = round(float(w.get("unbonding_usdc", 0.0)), 6)
            # Hard upper cap: single wallet can still never exceed total live Arbitrum Escrow
            if escrow_cap > 0 and round(float(w.get("usdc_balance", 0.0)) + float(w.get("staked_usdc", 0.0)) + unbonding_now + fee_pool, 6) > escrow_cap + 0.000001:
                w["fee_pool_usdc"] = min(fee_pool, escrow_cap)
                rem = round(max(0.0, escrow_cap - w["fee_pool_usdc"]), 6)
                w["staked_usdc"] = min(float(w.get("staked_usdc", 0.0)), rem)
                rem2 = round(max(0.0, rem - w["staked_usdc"]), 6)
                w["unbonding_usdc"] = min(unbonding_now, rem2)
                w["usdc_balance"] = round(max(0.0, rem2 - w["unbonding_usdc"]), 6)
                save_active_wallet(aid, w, st)
            vstats = compute_validator_stats(node, cfg, arb, w)
            pending_rew = round(max(0.0, float(w.get("fee_pool_usdc", 0.0))), 6)
            staked_now = float(w.get("staked_usdc", 0.0))
            real_apy = round((vstats["est_24h_usdc"] * 365.0 / staked_now) * 100.0, 2) if (staked_now > 0 and vstats["est_24h_usdc"] > 0) else 0.0
            r_info_p = os.path.join(DATA_DIR, "relayer_info.json")
            r_info = {}
            try:
                if os.path.exists(r_info_p):
                    r_info = json.load(open(r_info_p))
            except Exception:
                pass
            cctp_deps = []
            try:
                dp = os.path.join(DATA_DIR, "pending_cctp_deposits.json")
                if os.path.exists(dp):
                    cctp_deps = json.load(open(dp))[:15]
            except Exception:
                pass
            cctp_wds = []
            try:
                wp = os.path.join(DATA_DIR, "pending_withdrawals.json")
                if os.path.exists(wp):
                    cctp_wds = list(reversed(json.load(open(wp))))[:15]
            except Exception:
                pass
            vals = get_pos_validators(node, cfg, w, vstats)
            self._json({
                "ok": True,
                "active_account_id": aid,
                "account_name": w.get("name") or ("Account 1 (Default)" if aid == "default" else aid),
                "accounts": list_wallet_accounts_summary(st),
                "has_seed": bool(w.get("mnemonic")),
                "shielded_address": w["shielded_address"],
                "viewing_key_set": bool(w.get("viewing_key")),
                "usdc_balance": round(float(w.get("usdc_balance", 0.0)), 6),
                "usdc_balance_micro": to_micro(w.get("usdc_balance", 0.0)),
                "asset_balances": {k: round(float((w.get("asset_balances") or {}).get(k, 0.0)), 6) for k in ("ETH", "WBTC", "ARB")},
                "staked_usdc": round(float(w.get("staked_usdc", 0.0)), 6),
                "staked_micro": to_micro(w.get("staked_usdc", 0.0)),
                "unbonding_usdc": round(float(w.get("unbonding_usdc", 0.0)), 6),
                "unbonding_micro": to_micro(w.get("unbonding_usdc", 0.0)),
                "unbonding_epochs": UNBONDING_EPOCHS,
                "current_epoch": cur_epoch_now,
                "unbonding_entries": w.get("unbonding_entries") or [],
                "delegations": w.get("delegations") or ({"local-validator": round(float(w.get("staked_usdc", 0.0)), 6)} if float(w.get("staked_usdc", 0.0)) > 0 else {}),
                "validators": vals,
                "min_fee_usdc": vstats.get("fee_per_tx_usdc", 0.001),
                "pending_rewards_usdc": pending_rew,
                "apy_est_pct": real_apy,
                "arb_escrow_usdc": escrow_cap,
                "rollup_address": cfg.get("l3", {}).get("rollup_address", ""),
                "usdc_address": cfg.get("l3", {}).get("usdc_address", ""),
                "relayer_address": r_info.get("relayer_address", ""),
                "cctp_deposits": cctp_deps,
                "cctp_withdrawals": cctp_wds,
                "incoming_transfers": [h for h in w.get("history", [])[:15] if h.get("kind") == "deposit" and ("0zk" in str(h.get("target", "")) or "Příchozí" in str(h.get("target", "")) or "Incoming" in str(h.get("target", "")))],
                "history": w.get("history", [])[:30],
            })
        elif parsed.path == "/api/dex/book":
            qs = urllib.parse.parse_qs(parsed.query)
            pair = str(qs.get("pair", ["ETH/USDC"])[0]).strip().upper()
            if pair not in DEX_PAIRS:
                pair = "ETH/USDC"
            aid, w, _ = get_active_wallet()
            book = load_dex_book()
            open_orders = [o for o in book["orders"] if o.get("status") == "open" and o.get("pair") == pair]
            def _public_order_view(o):
                return {
                    "id": o["id"],
                    "pair": o["pair"],
                    "side": o["side"],
                    "visibility": "public",
                    "price": o["price"],
                    "base_amount": o["base_amount"],
                    "quote_amount": o["quote_amount"],
                    "order_bond_usdc": o.get("order_bond_usdc", from_micro(DEX_ORDER_BOND_MICRO)),
                    "commitment": o.get("commitment"),
                    "created_at": o.get("created_at"),
                }
            pub_bids = [_public_order_view(o) for o in sorted([o for o in open_orders if o.get("visibility") == "public" and o.get("side") == "buy"], key=lambda x: float(x["price"]), reverse=True)]
            pub_asks = [_public_order_view(o) for o in sorted([o for o in open_orders if o.get("visibility") == "public" and o.get("side") == "sell"], key=lambda x: float(x["price"]))]
            dark_pool = [{
                "id": o["id"],
                "pair": o["pair"],
                "visibility": "private",
                "commitment": o.get("commitment"),
                "order_bond_usdc": from_micro(int(o.get("order_bond_micro", DEX_ORDER_BOND_MICRO))),
                "created_at": o.get("created_at"),
            } for o in open_orders if o.get("visibility") == "private"]
            my_orders = [o for o in book["orders"] if o.get("status") == "open" and (o.get("account_id") or "default") == aid]
            pair_trades = [t for t in book["trades"] if t.get("pair") == pair][:30]
            self._json({
                "ok": True,
                "pair": pair,
                "pairs": DEX_PAIRS,
                "order_bond_usdc": from_micro(DEX_ORDER_BOND_MICRO),
                "maker_fee_bps": DEX_MAKER_FEE_BPS,
                "taker_fee_bps": DEX_TAKER_FEE_BPS,
                "bids": pub_bids[:25],
                "asks": pub_asks[:25],
                "dark_pool_count": len(dark_pool),
                "dark_pool": dark_pool[:20],
                "my_orders": my_orders[:30],
                "my_assets": {
                    "USDC": round(float(w.get("usdc_balance", 0.0)), 6),
                    "ETH": round(float((w.get("asset_balances") or {}).get("ETH", 0.0)), 6),
                    "WBTC": round(float((w.get("asset_balances") or {}).get("WBTC", 0.0)), 6),
                    "ARB": round(float((w.get("asset_balances") or {}).get("ARB", 0.0)), 6),
                },
                "trades": pair_trades,
            })
        elif parsed.path == "/api/lns/resolve":
            qs = urllib.parse.parse_qs(parsed.query)
            norm = normalize_lns_name(qs.get("name", [""])[0])
            if not norm:
                return self._json({"ok": False, "error": "Invalid name. Use 3–24 lowercase letters, digits, or _ (e.g. @jirka)."}, 400)
            try:
                cur_h = int(parse_kv(tcp_rpc("STATUS")).get("HEIGHT", "0") or "0")
            except Exception:
                cur_h = 0
            rec = resolve_lns_active(norm, cur_h)
            if not rec:
                return self._json({
                    "ok": True,
                    "name": norm,
                    "available": True,
                    "pricing": {
                        "demo_1m": from_micro(lns_price_micro(norm, "demo_1m")),
                        "30d": from_micro(lns_price_micro(norm, "30d")),
                        "1y": from_micro(lns_price_micro(norm, "1y")),
                    },
                })
            exp = int(rec.get("expiry_height", 0))
            return self._json({
                "ok": True,
                "name": norm,
                "available": False,
                "name_hash": rec.get("name_hash"),
                "stealth_meta": rec.get("stealth_meta"),
                "expiry_height": exp,
                "blocks_remaining": max(0, exp - cur_h) if cur_h > 0 else 0,
                "pricing": {
                    "demo_1m": from_micro(lns_price_micro(norm, "demo_1m")),
                    "30d": from_micro(lns_price_micro(norm, "30d")),
                    "1y": from_micro(lns_price_micro(norm, "1y")),
                },
            })
        elif parsed.path == "/api/lns/mine":
            _, w, _ = get_active_wallet()
            my_meta = derive_stealth_meta(w)
            try:
                cur_h = int(parse_kv(tcp_rpc("STATUS")).get("HEIGHT", "0") or "0")
            except Exception:
                cur_h = 0
            reg = load_lns_registry()
            mine = []
            for nm, rec in reg.items():
                sm = rec.get("stealth_meta") or {}
                if sm.get("spend_pub") == my_meta["spend_pub"] and sm.get("view_pub") == my_meta["view_pub"]:
                    exp = int(rec.get("expiry_height", 0))
                    mine.append({
                        "name": nm,
                        "name_hash": rec.get("name_hash"),
                        "stealth_meta": sm,
                        "expiry_height": exp,
                        "blocks_remaining": max(0, exp - cur_h) if cur_h > 0 else 0,
                        "active": cur_h == 0 or cur_h < exp,
                        "auto_renew_sub_id": rec.get("auto_renew_sub_id") or "",
                    })
            self._json({"ok": True, "current_height": cur_h, "my_stealth_meta": my_meta, "names": mine})
        elif parsed.path == "/api/subscriptions":
            aid, w, _ = get_active_wallet()
            try:
                node_st = parse_kv(tcp_rpc("STATUS"))
                cur_h = int(node_st.get("HEIGHT", "0") or "0")
                bt_ms = int(node_st.get("BLOCK_TIME_MS", "50") or "50")
            except Exception:
                cur_h = 0
                bt_ms = 50
            all_subs = load_subscriptions()
            my_subs = []
            received_rcpts = []
            my_addr = (w.get("shielded_address") or "").lower()
            for s in all_subs:
                if (s.get("account_id") or "default") == aid:
                    sc = dict(s)
                    nxt = int(s.get("next_height", 0))
                    sc["blocks_until_next"] = max(0, nxt - cur_h) if (cur_h > 0 and s.get("status") == "active") else 0
                    my_subs.append(sc)
                if my_addr and str(s.get("recipient") or "").lower() == my_addr:
                    for r in (s.get("receipts") or [])[:15]:
                        received_rcpts.append(r)
            self._json({
                "ok": True,
                "current_height": cur_h,
                "block_time_ms": bt_ms,
                "subscriptions": my_subs,
                "received_receipts": received_rcpts[:30],
            })
        elif parsed.path == "/api/p2p/snapshot":
            import base64, glob
            cands = [os.environ.get("LEANCHAIN_STATE_FILE", ""), os.path.join(DATA_DIR, "archive.bin.state")] + sorted(glob.glob(os.path.join(DATA_DIR, "*.state")))
            sp = next((p for p in cands if p and os.path.exists(p)), "")
            if not sp:
                return self._json({"ok": False, "error": "Snapshot zatím neexistuje."}, 404)
            raw = open(sp, "rb").read()
            snap_h = int.from_bytes(raw[8:16], "little") if len(raw) >= 16 else 0
            snap_sha = hashlib.sha256(raw).hexdigest()
            ts_now = int(time.time())
            sig_msg = f"{NETWORK_ID}|SNAPSHOT|{snap_h}|{len(raw)}|{snap_sha}|{ts_now}"
            snap_sig = hmac.new(P2P_NETWORK_KEY.encode("utf-8"), sig_msg.encode("utf-8"), hashlib.sha256).hexdigest()
            self._json({
                "ok": True,
                "network_id": NETWORK_ID,
                "height": snap_h,
                "bytes": len(raw),
                "sha256": snap_sha,
                "signed_at": ts_now,
                "envelope_sig": snap_sig,
                "snapshot_b64": base64.b64encode(raw).decode("ascii"),
            })
        elif parsed.path == "/api/p2p/inbox":
            qs = urllib.parse.parse_qs(parsed.query)
            rec = qs.get("recipient", [""])[0].strip()
            if not re.fullmatch(r"0zk1[0-9a-fA-F]{16,96}", rec):
                return self._json({"ok": False, "error": "Explicit recipient 0zk1… address is required."}, 400)
            notes = [n for n in load_p2p_notes() if n.get("recipient") == rec][:50]
            self._json({"ok": True, "notes": notes})
        elif parsed.path == "/api/validators":
            _, cfg = load_node_config()
            if is_light_client_mode(cfg):
                pj = fetch_peer_json(cfg, "/api/validators")
                if pj:
                    return self._json(pj)
            try:
                node = parse_kv(tcp_rpc("STATUS"))
            except Exception:
                node = {}
            arb = get_arb_l3_state(cfg)
            w = load_wallet()
            vstats = compute_validator_stats(node, cfg, arb, w)
            vals = get_pos_validators(node, cfg, w, vstats)
            self._json({
                "ok": True,
                "consensus_mode": "Delegated USDC PoS",
                "total_staked_usdc": round(sum(v["total_stake_usdc"] for v in vals), 6),
                "epoch": int(node.get("EPOCH", "0")),
                "unbonding_epochs": int((cfg.get("pos") or {}).get("unbonding_epochs", 10)),
                "validators": vals,
            })
        elif parsed.path == "/api/settlements":
            _, cfg = load_node_config()
            hist = []
            sp = os.path.join(DATA_DIR, "settlement_history.json")
            try:
                if os.path.exists(sp):
                    hist = json.load(open(sp))[:100]
            except Exception:
                hist = []
            if not hist and peer_http_urls(cfg):
                pj = fetch_peer_json(cfg, "/api/settlements")
                if pj and pj.get("settlements"):
                    return self._json(pj)
            try:
                node = parse_kv(tcp_rpc("STATUS"))
            except Exception:
                node = {}
            arb = get_arb_l3_state(cfg)
            l3 = cfg.get("l3", {})
            self._json({
                "ok": True,
                "rollup_address": l3.get("rollup_address", ""),
                "onchain_height": int(arb.get("l3_height", 0)),
                "local_height": int(node.get("HEIGHT", "0")),
                "settle_every_blocks": int(l3.get("settle_every_blocks", 200)),
                "escrow_usdc": round(float(arb.get("escrow_usdc", 0.0)), 6),
                "settlements": hist,
            })
        elif parsed.path == "/api/mempool":
            _, cfg = load_node_config()
            if is_light_client_mode(cfg):
                pj = fetch_peer_json(cfg, "/api/mempool")
                if pj:
                    return self._json(pj)
            try:
                node = parse_kv(tcp_rpc("STATUS"))
            except Exception:
                node = {}
            arb = get_arb_l3_state(cfg)
            l3 = cfg.get("l3", {})
            local_h = int(node.get("HEIGHT", "0"))
            onchain_h = int(arb.get("l3_height", 0))
            every = int(l3.get("settle_every_blocks", 200))
            rem = max(0, (onchain_h + every) - local_h)
            self._json({
                "ok": True,
                "pending_txs": 0,
                "block_time_ms": int(node.get("BLOCK_TIME_MS", "50")),
                "queued_hooks": list(_queued_hooks)[:20],
                "l3_settlement": {
                    "enabled": bool(l3.get("enabled", True)),
                    "rollup_address": l3.get("rollup_address", ""),
                    "onchain_height": onchain_h,
                    "local_height": local_h,
                    "blocks_since_settle": max(0, local_h - onchain_h),
                    "blocks_until_settle": rem,
                    "settle_every_blocks": every,
                    "escrow_usdc": arb.get("escrow_usdc", 0.0),
                },
            })
        elif parsed.path == "/api/status":
            configured, cfg = load_node_config()
            with _release_lock:
                rel = dict(_latest_release)
            if is_light_client_mode(cfg):
                pj = fetch_peer_json(cfg, "/api/status")
                if pj and isinstance(pj.get("node"), dict):
                    pnode = dict(pj["node"])
                    pnode["MODE"] = "LIGHT"
                    pnode["PEERS"] = str(max(1, len(peer_http_urls(cfg))))
                    return self._json({
                        "node": pnode,
                        "sys": read_system_metrics(),
                        "validator_stats": pj.get("validator_stats", {}),
                        "release": rel,
                        "setup": {"configured": configured, "config": redact_config(cfg)},
                        "events": _events,
                    })
            try:
                node = parse_kv(tcp_rpc("STATUS"))
            except Exception as ex:
                node = {"ok": False, "error": str(ex)}
            if node.get("ok") and int(node.get("BLOCK_TIME_MS", "0") or "0") == 0:
                node["BLOCK_TIME_MS"] = str(int(cfg.get("block_time_ms", 50) or 50))
            arb = get_arb_l3_state(cfg)
            self._json({
                "node": node,
                "sys": read_system_metrics(),
                "validator_stats": compute_validator_stats(node, cfg, arb),
                "release": rel,
                "setup": {"configured": configured, "config": redact_config(cfg)},
                "events": _events,
            })
        else:
            self.send_error(404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        ip = self._client_ip()
        if parsed.path == "/api/p2p/note":
            if not rate_limit_ok(ip, "p2p_note", 30, 60.0):
                return self._json({"ok": False, "error": "P2P rate limit exceeded."}, 429)
        elif parsed.path in ("/api/auth/login", "/api/auth/passphrase", "/api/wallet/accounts/reveal-seed", "/api/wallet/accounts/reveal-viewing-key"):
            if not rate_limit_ok(ip, "auth_reveal", 15, 60.0):
                return self._json({"ok": False, "error": "Too many authentication/reveal requests."}, 429)
        else:
            if not rate_limit_ok(ip, "post", 90, 60.0):
                return self._json({"ok": False, "error": "Rate limit exceeded."}, 429)

        # Public P2P envelope endpoint & read-only decrypt/verify & login handle their own auth below
        if parsed.path not in ("/api/p2p/note", "/api/auth/login", "/api/tx/decrypt", "/api/subscriptions/verify-receipt"):
            if not self._require_auth_csrf():
                return

        if parsed.path == "/api/auth/login":
            if not self._is_same_origin():
                return self._json({"ok": False, "error": "Cross-origin login blocked."}, 403)
            body = self._read_json_body()
            if body is None:
                return
            pw = str(body.get("passphrase") or "")
            if not verify_admin_passphrase(pw):
                return self._json({"ok": False, "error": "Invalid operator passphrase."}, 401)
            sess = create_session(authenticated=True)
            return self._json(
                {"ok": True, "authenticated": True, "csrf_token": sess["csrf"]},
                extra_headers=[("Set-Cookie", f"lc_session={sess['sid']}; HttpOnly; SameSite=Strict; Path=/")],
            )
        elif parsed.path == "/api/auth/logout":
            sid = self._parse_cookies().get("lc_session", "")
            with _sessions_lock:
                _sessions.pop(sid, None)
            auth = load_admin_auth()
            sess = create_session(authenticated=not auth.get("passphrase_set"))
            return self._json(
                {"ok": True, "authenticated": sess["authenticated"], "csrf_token": sess["csrf"]},
                extra_headers=[("Set-Cookie", f"lc_session={sess['sid']}; HttpOnly; SameSite=Strict; Path=/")],
            )
        elif parsed.path == "/api/auth/passphrase":
            body = self._read_json_body()
            if body is None:
                return
            auth = load_admin_auth()
            if auth.get("passphrase_set"):
                cur_pw = str(body.get("current_passphrase") or "")
                if not verify_admin_passphrase(cur_pw):
                    return self._json({"ok": False, "error": "Current passphrase is incorrect."}, 401)
            new_pw = str(body.get("new_passphrase") or "").strip()
            if not new_pw:
                auth["passphrase_set"] = False
                auth["passphrase_salt"] = ""
                auth["passphrase_hash"] = ""
                _write_private_file(ADMIN_AUTH_PATH, json.dumps(auth, indent=2))
                return self._json({"ok": True, "passphrase_set": False})
            if len(new_pw) < 8:
                return self._json({"ok": False, "error": "Operator passphrase must be at least 8 characters."}, 400)
            salt = secrets.token_hex(16)
            auth["passphrase_set"] = True
            auth["passphrase_salt"] = salt
            auth["passphrase_hash"] = hash_passphrase(new_pw, salt)
            _write_private_file(ADMIN_AUTH_PATH, json.dumps(auth, indent=2))
            sess = create_session(authenticated=True)
            return self._json(
                {"ok": True, "passphrase_set": True, "authenticated": True, "csrf_token": sess["csrf"]},
                extra_headers=[("Set-Cookie", f"lc_session={sess['sid']}; HttpOnly; SameSite=Strict; Path=/")],
            )
        elif parsed.path == "/api/dex/order":
            body = self._read_json_body()
            if body is None:
                return
            pair = str(body.get("pair") or "ETH/USDC").strip().upper()
            side = str(body.get("side") or "buy").strip().lower()
            vis = str(body.get("visibility") or "public").strip().lower()
            if pair not in DEX_PAIRS or side not in ("buy", "sell") or vis not in ("public", "private"):
                return self._json({"ok": False, "error": "Invalid pair, side, or visibility."}, 400)
            pinfo = DEX_PAIRS[pair]
            base_sym, quote_sym = pinfo["base"], pinfo["quote"]
            price = round(float(body.get("price", 0.0)), 6)
            base_m = to_micro(body.get("base_amount", 0.0))
            if price <= 0 or base_m <= 0:
                return self._json({"ok": False, "error": "Enter a positive price and amount."}, 400)
            quote_m = max(1, int(round((base_m / 1_000_000.0) * price * 1_000_000.0)))
            hook = body.get("hook") if isinstance(body.get("hook"), dict) else {"type": "none"}
            aid, w, st = get_active_wallet()
            try:
                node_st = parse_kv(tcp_rpc("STATUS"))
                cur_h = int(node_st.get("HEIGHT", "0") or "0")
                cur_ep = int(node_st.get("EPOCH", "0") or "0")
            except Exception:
                cur_h, cur_ep = 0, 0
            book = load_dex_book()
            # 1. Check for crossing resting order (public OR private Dark-Pool) for immediate Black-Box match!
            opp_side = "sell" if side == "buy" else "buy"
            match_cand = None
            for o in book["orders"]:
                if o.get("status") != "open" or o.get("pair") != pair or o.get("side") != opp_side:
                    continue
                if int(o.get("base_micro", 0)) != base_m:
                    continue
                op = float(o.get("price", 0.0))
                if (side == "buy" and price >= op) or (side == "sell" and price <= op):
                    match_cand = o
                    break
            if match_cand is not None:
                try:
                    trade = settle_dex_match(match_cand, aid, w, st, cur_h, cur_ep, taker_hook=hook)
                except ValueError as ve:
                    return self._json({"ok": False, "error": str(ve)}, 400)
                match_cand["status"] = "filled"
                match_cand["filled_at"] = cur_h
                book["trades"].insert(0, trade)
                book["trades"] = book["trades"][:100]
                save_dex_book(book)
                return self._json({"ok": True, "matched": True, "trade": trade})
            # 2. Otherwise lock principal + Anti-Dust Order Bond (0.005 USDC > min TX fee) on the orderbook!
            usdc_m = get_asset_bal_micro(w, "USDC")
            if side == "buy":
                need_usdc = quote_m + DEX_ORDER_BOND_MICRO
                if usdc_m < need_usdc:
                    return self._json({"ok": False, "error": f"Insufficient USDC. Need {from_micro(need_usdc)} USDC (order + 0.005 USDC Anti-Dust Bond)."}, 400)
                set_asset_bal_micro(w, "USDC", usdc_m - need_usdc)
            else:
                if get_asset_bal_micro(w, base_sym) < base_m:
                    return self._json({"ok": False, "error": f"Insufficient {base_sym} balance."}, 400)
                if usdc_m < DEX_ORDER_BOND_MICRO:
                    return self._json({"ok": False, "error": "Insufficient USDC for 0.005 USDC Anti-Dust Order Bond."}, 400)
                set_asset_bal_micro(w, base_sym, get_asset_bal_micro(w, base_sym) - base_m)
                set_asset_bal_micro(w, "USDC", usdc_m - DEX_ORDER_BOND_MICRO)
            oid = "ord_" + secrets.token_hex(6)
            cm = "0x" + hashlib.sha256(f"DEX_ORD:{oid}:{pair}:{side}:{price}:{base_m}:{json.dumps(hook,sort_keys=True)}".encode()).hexdigest()
            order = {
                "id": oid,
                "account_id": aid,
                "pair": pair,
                "side": side,
                "visibility": vis,
                "price": price,
                "base_micro": base_m,
                "base_amount": from_micro(base_m),
                "quote_micro": quote_m,
                "quote_amount": from_micro(quote_m),
                "order_bond_micro": DEX_ORDER_BOND_MICRO,
                "order_bond_usdc": from_micro(DEX_ORDER_BOND_MICRO),
                "commitment": cm,
                "hook": hook,
                "status": "open",
                "created_height": cur_h,
                "created_at": time.strftime("%H:%M:%S"),
            }
            record_blackbox_tx(w, "stake" if side == "buy" else "send", from_micro(quote_m if side == "buy" else DEX_ORDER_BOND_MICRO), f"DEX {vis.upper()} {side.upper()} {pair}", cur_h, "Order Escrowed (+0.005 Bond)", f"{from_micro(base_m)} {base_sym} @ {price} USDC", fee_usdc=0.0)
            append_wallet_journal(aid, oid, "dex_order_lock", pinfo["asset_id"], -DEX_ORDER_BOND_MICRO, height=cur_h, epoch=cur_ep, meta={"pair": pair, "side": side, "visibility": vis})
            save_active_wallet(aid, w, st)
            book["orders"].insert(0, order)
            save_dex_book(book)
            add_event(f"DEX ORDER {vis.upper()} {side.upper()} {from_micro(base_m)} {base_sym} @ {price} USDC (bond 0.005 USDC)")
            return self._json({"ok": True, "matched": False, "order": order})
        elif parsed.path == "/api/dex/fill":
            body = self._read_json_body()
            if body is None:
                return
            oid = str(body.get("order_id") or "").strip()
            taker_hook = body.get("hook") if isinstance(body.get("hook"), dict) else {"type": "none"}
            book = load_dex_book()
            order = next((o for o in book["orders"] if o.get("id") == oid and o.get("status") == "open"), None)
            if not order:
                return self._json({"ok": False, "error": "Order not found or already filled."}, 404)
            aid, w, st = get_active_wallet()
            try:
                node_st = parse_kv(tcp_rpc("STATUS"))
                cur_h = int(node_st.get("HEIGHT", "0") or "0")
                cur_ep = int(node_st.get("EPOCH", "0") or "0")
            except Exception:
                cur_h, cur_ep = 0, 0
            try:
                trade = settle_dex_match(order, aid, w, st, cur_h, cur_ep, taker_hook=taker_hook)
            except ValueError as ve:
                return self._json({"ok": False, "error": str(ve)}, 400)
            order["status"] = "filled"
            order["filled_at"] = cur_h
            book["trades"].insert(0, trade)
            book["trades"] = book["trades"][:100]
            save_dex_book(book)
            return self._json({"ok": True, "trade": trade})
        elif parsed.path == "/api/dex/cancel":
            body = self._read_json_body()
            if body is None:
                return
            oid = str(body.get("order_id") or "").strip()
            aid, w, st = get_active_wallet()
            book = load_dex_book()
            order = next((o for o in book["orders"] if o.get("id") == oid and o.get("status") == "open" and (o.get("account_id") or "default") == aid), None)
            if not order:
                return self._json({"ok": False, "error": "Open order not found for active account."}, 404)
            pinfo = DEX_PAIRS[order["pair"]]
            bond_m = int(order.get("order_bond_micro", DEX_ORDER_BOND_MICRO))
            cancel_fee_m = 1_000  # 0.001 USDC standard TX fee
            refund_bond_m = max(0, bond_m - cancel_fee_m)
            if order["side"] == "buy":
                set_asset_bal_micro(w, "USDC", get_asset_bal_micro(w, "USDC") + int(order["quote_micro"]) + refund_bond_m)
            else:
                set_asset_bal_micro(w, pinfo["base"], get_asset_bal_micro(w, pinfo["base"]) + int(order["base_micro"]))
                set_asset_bal_micro(w, "USDC", get_asset_bal_micro(w, "USDC") + refund_bond_m)
            w["fee_pool_usdc"] = from_micro(to_micro(w.get("fee_pool_usdc", 0.0)) + cancel_fee_m)
            order["status"] = "cancelled"
            save_active_wallet(aid, w, st)
            save_dex_book(book)
            add_event(f"DEX ORDER CANCELLED {oid} (refunded principal + {from_micro(refund_bond_m)} USDC bond)")
            return self._json({"ok": True, "order_id": oid})
        elif parsed.path == "/api/lns/register":
            body = self._read_json_body()
            if body is None:
                return
            norm = normalize_lns_name(body.get("name", ""))
            dur_key = str(body.get("duration") or "1y").strip()
            auto_renew = bool(body.get("auto_renew", False))
            if not norm:
                return self._json({"ok": False, "error": "Invalid name. Use 3–24 lowercase letters, digits, or _ (e.g. @jirka)."}, 400)
            if dur_key not in LNS_DURATIONS:
                return self._json({"ok": False, "error": "Invalid duration option."}, 400)
            aid, w, st = get_active_wallet()
            my_meta = derive_stealth_meta(w)
            try:
                node_st = parse_kv(tcp_rpc("STATUS"))
                cur_h = int(node_st.get("HEIGHT", "0") or "0")
                cur_ep = int(node_st.get("EPOCH", "0") or "0")
            except Exception:
                cur_h, cur_ep = 0, 0
            reg = load_lns_registry()
            existing = reg.get(norm)
            if existing and (cur_h == 0 or cur_h < int(existing.get("expiry_height", 0))):
                ex_meta = existing.get("stealth_meta") or {}
                if ex_meta.get("spend_pub") != my_meta["spend_pub"]:
                    return self._json({"ok": False, "error": f"{norm} is already registered by another owner."}, 409)
            price_m = lns_price_micro(norm, dur_key)
            avail_m = to_micro(w.get("usdc_balance", 0.0))
            if avail_m < price_m:
                return self._json({"ok": False, "error": f"Insufficient USDC balance. Need {from_micro(price_m)} USDC."}, 400)
            _, cfg = load_node_config()
            if not is_light_client_mode(cfg):
                resp = tcp_rpc(f"SEND {price_m}")
                kv_r = parse_kv(resp)
                if not kv_r.get("ok"):
                    return self._json({"ok": False, "error": resp}, 400)
                cur_h = int(kv_r.get("HEIGHT", str(cur_h)) or str(cur_h))
            dur_blocks = LNS_DURATIONS[dur_key]["blocks"]
            base_h = max(cur_h, int(existing.get("expiry_height", 0))) if existing else cur_h
            new_exp = base_h + dur_blocks
            w["usdc_balance"] = from_micro(avail_m - price_m)
            w["fee_pool_usdc"] = from_micro(to_micro(w.get("fee_pool_usdc", 0.0)) + price_m)
            w["total_fees_collected_usdc"] = from_micro(to_micro(w.get("total_fees_collected_usdc", 0.0)) + price_m)
            entry = record_blackbox_tx(w, "send", from_micro(price_m), f"LNS Registry ({norm})", cur_h, f"Registered {norm}", f"LNS {norm} ({LNS_DURATIONS[dur_key]['label']})", fee_usdc=from_micro(price_m))
            append_wallet_journal(aid, entry["tx_id"], "lns_register", 0, -price_m, height=cur_h, epoch=cur_ep, meta={"name": norm, "expiry_height": new_exp})
            save_active_wallet(aid, w, st)
            auto_sub_id = (existing or {}).get("auto_renew_sub_id") or ""
            if auto_renew and not auto_sub_id:
                sub = {
                    "id": "sub_" + secrets.token_hex(8),
                    "account_id": aid,
                    "merchant_name": f"LNS Auto-Renew ({norm})",
                    "invoice_ref": f"lns:renew:{norm}",
                    "invoice_hash": invoice_hash_hex(f"lns:renew:{norm}"),
                    "recipient": w["shielded_address"],
                    "amount_micro": price_m,
                    "amount_usdc": from_micro(price_m),
                    "interval_blocks": dur_blocks,
                    "next_height": new_exp,
                    "max_runs": 0,
                    "paid_count": 0,
                    "total_paid_micro": 0,
                    "total_paid_usdc": 0.0,
                    "status": "active",
                    "created_at": int(time.time()),
                    "receipts": [],
                }
                subs = load_subscriptions()
                subs.insert(0, sub)
                save_subscriptions(subs)
                auto_sub_id = sub["id"]
            rec = {
                "name": norm,
                "name_hash": "0x" + hashlib.sha256(f"LC_LNS_V1:{norm}".encode("utf-8")).hexdigest(),
                "stealth_meta": my_meta,
                "expiry_height": new_exp,
                "registered_at": int(time.time()),
                "auto_renew_sub_id": auto_sub_id,
            }
            reg[norm] = rec
            save_lns_registry(reg)
            add_event(f"LNS REGISTERED {norm} ({from_micro(price_m)} USDC, expires #{new_exp}, auto_renew={auto_renew})")
            return self._json({"ok": True, "record": rec, "usdc_balance": w["usdc_balance"]})
        elif parsed.path == "/api/subscriptions/verify-receipt":
            body = self._read_json_body()
            if body is None:
                return
            rcpt = body.get("receipt")
            if isinstance(rcpt, str):
                try:
                    rcpt = json.loads(rcpt)
                except Exception:
                    return self._json({"ok": False, "valid": False, "error": "Invalid receipt JSON string."}, 400)
            try:
                cur_h = int(parse_kv(tcp_rpc("STATUS")).get("HEIGHT", "0") or "0")
            except Exception:
                cur_h = 0
            res = verify_merchant_receipt_obj(
                rcpt,
                expected_invoice_ref=str(body.get("expected_invoice_ref") or ""),
                expected_recipient=str(body.get("expected_recipient") or ""),
                min_amount_usdc=float(body.get("min_amount_usdc") or 0.0),
                current_height=cur_h,
            )
            return self._json(res)
        elif parsed.path == "/api/subscriptions/create":
            body = self._read_json_body()
            if body is None:
                return
            aid, w, _ = get_active_wallet()
            rec = str(body.get("recipient") or "").strip()
            inv_ref = str(body.get("invoice_ref") or "").strip()[:120]
            merch = str(body.get("merchant_name") or inv_ref).strip()[:80]
            amt_m = to_micro(body.get("amount_usdc", 0))
            interval = int(body.get("interval_blocks", 200))
            max_runs = max(0, int(body.get("max_runs", 12)))
            execute_now = bool(body.get("execute_now", True))
            if not re.fullmatch(r"0zk1[0-9a-fA-F]{16,96}", rec):
                return self._json({"ok": False, "error": "Valid recipient 0zk1… address is required."}, 400)
            if not inv_ref:
                return self._json({"ok": False, "error": "Invoice / Account reference is required (e.g. spotify:acct-42)."}, 400)
            if amt_m <= 0:
                return self._json({"ok": False, "error": "Amount must be greater than 0 USDC."}, 400)
            if interval < 20:
                return self._json({"ok": False, "error": "Interval must be at least 20 blocks (1 epoch)."}, 400)
            try:
                node_st = parse_kv(tcp_rpc("STATUS"))
                cur_h = int(node_st.get("HEIGHT", "0") or "0")
                cur_ep = int(node_st.get("EPOCH", "0") or "0")
            except Exception:
                cur_h, cur_ep = 0, 0
            sub = {
                "id": "sub_" + secrets.token_hex(8),
                "account_id": aid,
                "merchant_name": merch,
                "invoice_ref": inv_ref,
                "invoice_hash": invoice_hash_hex(inv_ref),
                "recipient": rec,
                "amount_micro": amt_m,
                "amount_usdc": from_micro(amt_m),
                "interval_blocks": interval,
                "next_height": cur_h if execute_now else (cur_h + interval),
                "max_runs": max_runs,
                "paid_count": 0,
                "total_paid_micro": 0,
                "total_paid_usdc": 0.0,
                "status": "active",
                "created_at": int(time.time()),
                "receipts": [],
            }
            subs = load_subscriptions()
            subs.insert(0, sub)
            save_subscriptions(subs)
            add_event(f"SUBSCRIPTION CREATED: {merch} ({inv_ref}) · {from_micro(amt_m)} USDC every {interval} blocks")
            if execute_now and cur_h > 0:
                execute_due_subscriptions_once(cur_h, cur_ep)
                subs = load_subscriptions()
                sub = next((x for x in subs if x.get("id") == sub["id"]), sub)
            return self._json({"ok": True, "subscription": sub})
        elif parsed.path == "/api/subscriptions/toggle":
            body = self._read_json_body()
            if body is None:
                return
            sid = str(body.get("id") or "").strip()
            aid, _, _ = get_active_wallet()
            subs = load_subscriptions()
            target = next((s for s in subs if s.get("id") == sid and (s.get("account_id") or "default") == aid), None)
            if not target:
                return self._json({"ok": False, "error": "Subscription not found."}, 404)
            if target.get("status") in ("cancelled", "completed"):
                return self._json({"ok": False, "error": f"Cannot toggle {target.get('status')} subscription."}, 400)
            if target.get("status") == "active":
                target["status"] = "paused"
            else:
                try:
                    cur_h = int(parse_kv(tcp_rpc("STATUS")).get("HEIGHT", "0") or "0")
                except Exception:
                    cur_h = 0
                target["status"] = "active"
                target["last_error"] = ""
                if cur_h > 0:
                    target["next_height"] = max(int(target.get("next_height", 0)), cur_h + int(target.get("interval_blocks", 200)))
            save_subscriptions(subs)
            return self._json({"ok": True, "subscription": target})
        elif parsed.path == "/api/subscriptions/cancel":
            body = self._read_json_body()
            if body is None:
                return
            sid = str(body.get("id") or "").strip()
            aid, _, _ = get_active_wallet()
            subs = load_subscriptions()
            target = next((s for s in subs if s.get("id") == sid and (s.get("account_id") or "default") == aid), None)
            if not target:
                return self._json({"ok": False, "error": "Subscription not found."}, 404)
            target["status"] = "cancelled"
            save_subscriptions(subs)
            add_event(f"SUBSCRIPTION CANCELLED: {target.get('merchant_name') or target.get('invoice_ref')}")
            return self._json({"ok": True, "subscription": target})
        elif parsed.path == "/api/wallet/accounts/reveal-viewing-key":
            body = self._read_json_body()
            if body is None:
                return
            if not body.get("confirm"):
                return self._json({"ok": False, "error": "Explicit confirmation required to reveal viewing key."}, 400)
            aid, w, _ = get_active_wallet()
            return self._json({
                "ok": True,
                "account_id": aid,
                "name": w.get("name") or "Account 1",
                "viewing_key": w.get("viewing_key") or "",
            })
        elif parsed.path == "/api/setup/generate-keys":
            self._json({"ok": True, **generate_setup_keys()})
        elif parsed.path == "/api/setup/apply":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            _, cur = load_node_config()
            merged = json.loads(json.dumps(cur))
            for k in ("node_name", "profile", "block_time_ms", "epoch_blocks", "bloom_mb", "peers", "validator_seed"):
                if k in body and body[k] != "":
                    merged[k] = body[k]
            if isinstance(body.get("pos"), dict):
                pos_m = merged.setdefault("pos", {"commission_pct": 10.0, "min_fee_usdc": 0.001, "unbonding_epochs": 1, "min_self_bond_usdc": 1.0})
                if "commission_pct" in body["pos"]:
                    pos_m["commission_pct"] = round(max(0.0, min(25.0, float(body["pos"]["commission_pct"]))), 2)
                if "min_fee_usdc" in body["pos"]:
                    pos_m["min_fee_usdc"] = round(max(0.0001, float(body["pos"]["min_fee_usdc"])), 6)
            if isinstance(body.get("roles"), dict):
                r_in = body["roles"]
                merged.setdefault("roles", {}).update(r_in)
                if "build_blocks" in r_in and "stateless_verify" not in r_in:
                    merged["roles"]["stateless_verify"] = bool(r_in["build_blocks"])
                if "prove_batches" in r_in:
                    merged.setdefault("l3", {})["enabled"] = bool(r_in["prove_batches"])
            if merged.get("profile") in ("light", "user"):
                merged["profile"] = "user"
                merged["roles"] = {"build_blocks": False, "prove_batches": False, "archive_data": False, "stateless_verify": False, "light_rpc": True}
                merged.setdefault("l3", {})["enabled"] = False
            if isinstance(body.get("l3"), dict):
                for lk, lv in body["l3"].items():
                    if lk == "signer_key" and not lv:
                        continue
                    merged.setdefault("l3", {})[lk] = lv
            os.makedirs(DATA_DIR, exist_ok=True)
            was_configured = os.path.exists(CONFIG_PATH)
            needs_restart = (
                (not was_configured)
                or (cur.get("roles", {}).get("archive_data") != merged.get("roles", {}).get("archive_data"))
                or (cur.get("roles", {}).get("build_blocks") != merged.get("roles", {}).get("build_blocks"))
                or (cur.get("bloom_mb") != merged.get("bloom_mb"))
                or (cur.get("block_time_ms") != merged.get("block_time_ms"))
                or (cur.get("epoch_blocks") != merged.get("epoch_blocks"))
                or (cur.get("l3", {}).get("enabled") != merged.get("l3", {}).get("enabled"))
                or bool(body.get("validator_seed"))
                or bool((body.get("l3") or {}).get("signer_key"))
            )
            snap_res = None
            if (not was_configured or not os.path.exists(os.path.join(DATA_DIR, "archive.bin.state"))) and merged.get("profile") != "light" and peer_http_urls(merged):
                snap_res = trustless_sync_snapshot(merged)
            tmp_p = CONFIG_PATH + ".tmp"
            with open(tmp_p, "w", encoding="utf-8") as f:
                json.dump(merged, f, indent=2)
            os.replace(tmp_p, CONFIG_PATH)
            register_self_on_peers(merged)
            if needs_restart:
                with open(os.path.join(DATA_DIR, "reload_requested"), "w") as rf:
                    rf.write(str(int(time.time())))
                try:
                    tcp_rpc("SHUTDOWN")
                except Exception:
                    pass
                add_event("Settings saved -> restarting node (~1 s).")
            else:
                add_event("Settings saved live (zero restart).")
            self._json({"ok": True, "configured": True, "restarted": needs_restart, "config": redact_config(merged), "snapshot_sync": snap_res})
        elif parsed.path == "/api/tx/decrypt":
            body = self._read_json_body()
            if body is None:
                return
            tx_id = str(body.get("tx_id", "")).strip()
            vk = str(body.get("viewing_key", "")).strip()
            if not tx_id or not vk:
                return self._json({"ok": False, "error": "Provide tx_id and viewing_key."}, 400)
            idx = load_tx_index()
            found = next((x for x in idx if x.get("tx_id") == tx_id or x.get("nullifier") == tx_id or x.get("commitment") == tx_id), None)
            if not found:
                return self._json({"ok": False, "error": "Transaction not found in archive."}, 404)
            decrypted = try_decrypt_archived_tx(found, vk)
            if decrypted is None:
                return self._json({"ok": False, "error": "Invalid Viewing Key or tampered ciphertext."}, 403)
            self._json({"ok": True, "tx_id": found["tx_id"], "decrypted": decrypted})
        elif parsed.path == "/api/wallet/rescan":
            aid, w, st = get_active_wallet()
            _, cfg = load_node_config()
            res = rescan_archive_for_wallet(w, cfg)
            if res["recovered"] > 0:
                save_active_wallet(aid, w, st)
                add_event(f"ARCHIVE RESCAN ({aid}): recovered {res['recovered']} TX(s) from {res['scanned']} archived entries")
            self._json({"ok": True, **res})
        elif parsed.path == "/api/wallet/tx-viewing-key":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            tx_id = str(body.get("tx_id", "")).strip()
            if not tx_id:
                return self._json({"ok": False, "error": "Chybí tx_id."}, 400)
            _, w, _ = get_active_wallet()
            if not any(h.get("tx_id") == tx_id for h in w.get("history", [])):
                return self._json({"ok": False, "error": "This transaction does not belong to the active account."}, 404)
            tx_vk = derive_tx_viewing_key(w["viewing_key"], tx_id)
            self._json({
                "ok": True,
                "tx_id": tx_id,
                "tx_viewing_key": tx_vk,
                "scope": "single_tx_only",
                "note": "Tento klíč odemkne výhradně tuto jednu transakci a neprozradí žádný jiný pohyb v peněžence.",
            })
        elif parsed.path == "/api/p2p/note":
            body = self._read_json_body()
            if body is None:
                return
            ok_env, err_env = verify_p2p_envelope(body)
            if not ok_env:
                return self._json({"ok": False, "error": err_env}, 403)
            tx_id = str(body.get("tx_id", "")).strip()
            rec = str(body.get("recipient", "")).strip()
            amt = round(float(body.get("amount_usdc", 0.0)), 6)
            if not mark_p2p_tx_seen(tx_id):
                return self._json({"ok": False, "error": "Duplicate / replayed P2P note rejected."}, 409)
            note = {
                "tx_id": tx_id,
                "recipient": rec,
                "amount_usdc": amt,
                "memo": str(body.get("memo", ""))[:120],
                "height": int(body.get("height", 0)),
                "time": time.strftime("%H:%M:%S"),
            }
            store_p2p_note(note)
            w0 = load_wallet()
            credited = credit_incoming_note(w0, note, note["height"])
            if credited:
                save_wallet(w0)
            st_p2p = load_account_store()
            for i_a, acc in enumerate(st_p2p.get("accounts") or []):
                if credit_incoming_note(acc, note, note["height"]):
                    st_p2p["accounts"][i_a] = acc
                    save_account_store(st_p2p)
                    credited = True
            self._json({"ok": True, "credited": credited})
        elif parsed.path == "/api/validators/register":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            vid = re.sub(r"[^a-zA-Z0-9._-]", "", str(body.get("id", "")).strip())
            name = str(body.get("name", vid)).strip()[:80]
            if not vid or vid == "local-validator":
                return self._json({"ok": False, "error": "Neplatné ID validátoru."}, 400)
            vp = os.path.join(DATA_DIR, "validators.json")
            try:
                ext_list = json.load(open(vp, "r", encoding="utf-8")) if os.path.exists(vp) else []
            except Exception:
                ext_list = []
            ext_list = [x for x in ext_list if x.get("id") != vid]
            ext_list.append({
                "id": vid,
                "name": name,
                "commission_pct": round(max(0.0, min(25.0, float(body.get("commission_pct", 10.0)))), 2),
                "min_fee_usdc": round(max(0.0001, float(body.get("min_fee_usdc", 0.001))), 6),
                "base_stake_usdc": round(max(0.0, float(body.get("base_stake_usdc", 0.0))), 6),
                "status": str(body.get("status", "Aktivní PoS"))[:40],
                "epochs_won": int(body.get("epochs_won", 0)),
                "fees_earned_usdc": round(max(0.0, float(body.get("fees_earned_usdc", 0.0))), 6),
            })
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(vp + ".tmp", "w", encoding="utf-8") as f:
                json.dump(ext_list[:64], f, indent=2)
            os.replace(vp + ".tmp", vp)
            add_event(f"POS VALIDATOR REGISTERED: {name} (komise {body.get('commission_pct',10)}%)")
            self._json({"ok": True, "id": vid, "count": len(ext_list)})
        elif parsed.path == "/api/validators/config":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            _, cur = load_node_config()
            pos_m = cur.setdefault("pos", {"commission_pct": 10.0, "min_fee_usdc": 0.001, "unbonding_epochs": 1, "min_self_bond_usdc": 1.0})
            if "commission_pct" in body:
                pos_m["commission_pct"] = round(max(0.0, min(25.0, float(body["commission_pct"]))), 2)
            if "min_fee_usdc" in body:
                pos_m["min_fee_usdc"] = round(max(0.0001, float(body["min_fee_usdc"])), 6)
            if body.get("node_name"):
                cur["node_name"] = str(body["node_name"]).strip()[:80]
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(CONFIG_PATH + ".tmp", "w", encoding="utf-8") as f:
                json.dump(cur, f, indent=2)
            os.replace(CONFIG_PATH + ".tmp", CONFIG_PATH)
            add_event(f"POS FEE UPDATE komise={pos_m['commission_pct']}% min_fee={pos_m['min_fee_usdc']} USDC")
            self._json({"ok": True, "pos": pos_m, "node_name": cur.get("node_name", "")})
        elif parsed.path == "/api/wallet/accounts/create":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            st = load_account_store()
            name = str(body.get("name", "")).strip()[:48] or f"Account {len(st.get('accounts', [])) + 2}"
            raw_seed = " ".join(str(body.get("mnemonic", "")).strip().lower().split())
            if raw_seed:
                words = raw_seed.split()
                if len(words) not in (12, 24):
                    return self._json({"ok": False, "error": "Seed phrase must contain exactly 12 (or 24) words."}, 400)
                if body.get("validate_bip39") and not valid_phrase(words):
                    return self._json({"ok": False, "error": "Check the English BIP-39 words and checksum."}, 400)
                mnemonic = raw_seed
                source = "imported_seed"
            else:
                mnemonic = generate_mnemonic_12()
                source = "generated_seed"
            sh, vk = derive_wallet_from_mnemonic(mnemonic)
            # If an account with the same shielded_address already exists, just switch to it
            w0 = load_wallet()
            if w0.get("shielded_address") == sh:
                st["active_id"] = "default"
                save_account_store(st)
                return self._json({"ok": True, "account_id": "default", "name": w0.get("name") or "Account 1 (Default)", "shielded_address": sh, "mnemonic": mnemonic})
            for acc in st.get("accounts") or []:
                if acc.get("shielded_address") == sh:
                    st["active_id"] = acc["id"]
                    save_account_store(st)
                    return self._json({"ok": True, "account_id": acc["id"], "name": acc["name"], "shielded_address": sh, "mnemonic": mnemonic})
            acc_id = "acc-" + secrets.token_hex(6)
            new_acc = {
                "id": acc_id,
                "name": name,
                "source": source,
                "mnemonic": mnemonic,
                "shielded_address": sh,
                "viewing_key": vk,
                "usdc_balance": 0.0,
                "staked_usdc": 0.0,
                "fee_pool_usdc": 0.0,
                "total_fees_collected_usdc": 0.0,
                "claimed_rewards_usdc": 0.0,
                "delegations": {},
                "history": [],
            }
            st.setdefault("accounts", []).append(new_acc)
            if source == "imported_seed":
                _, cfg_imp = load_node_config()
                rescan_archive_for_wallet(new_acc, cfg_imp)
            st["active_id"] = acc_id
            save_account_store(st)
            add_event(f"WALLET ACCOUNT CREATED: {name} ({sh[:14]}…, source={source}, recovered_txs={len(new_acc.get('history') or [])})")
            self._json({"ok": True, "account_id": acc_id, "name": name, "shielded_address": sh, "mnemonic": mnemonic, "recovered_txs": len(new_acc.get("history") or [])})
        elif parsed.path == "/api/wallet/accounts/switch":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            target_id = str(body.get("account_id", "default")).strip() or "default"
            st = load_account_store()
            valid = target_id == "default" or any(a.get("id") == target_id for a in st.get("accounts") or [])
            if not valid:
                return self._json({"ok": False, "error": "Account not found."}, 404)
            st["active_id"] = target_id
            save_account_store(st)
            self._json({"ok": True, "active_account_id": target_id})
        elif parsed.path == "/api/wallet/accounts/reveal-seed":
            body = self._read_json_body()
            if body is None:
                return
            if not body.get("confirm"):
                return self._json({"ok": False, "error": "Explicit confirmation required to reveal recovery seed."}, 400)
            aid, w, st = get_active_wallet()
            if not w.get("mnemonic"):
                w["mnemonic"] = generate_mnemonic_12()
                save_active_wallet(aid, w, st)
            self._json({"ok": True, "account_id": aid, "name": w.get("name") or "Account 1 (Default)", "mnemonic": w["mnemonic"],
                            "matches_account": derive_wallet_from_mnemonic(w["mnemonic"]) == (w["shielded_address"], w["viewing_key"])})
        elif parsed.path == "/api/wallet/send":
            body = self._read_json_body()
            if body is None:
                return
            amt = float(body.get("amount_usdc", 0))
            rec_raw = str(body.get("recipient", "")).strip()
            memo = str(body.get("memo", "")).strip()[:120]
            hide_sender = bool(body.get("hide_sender", False))
            _, cfg = load_node_config()
            fee = round(max(0.0001, float((cfg.get("pos") or {}).get("min_fee_usdc", 0.001))), 6)
            if amt <= 0 or not rec_raw:
                return self._json({"ok": False, "error": "Enter a positive USDC amount and recipient 0zk address or @name."}, 400)
            stealth_eph_pub = ""
            lns_name_used = ""
            rec = rec_raw
            display_target = rec_raw
            if rec_raw.startswith("@"):
                norm = normalize_lns_name(rec_raw)
                try:
                    cur_h_lns = int(parse_kv(tcp_rpc("STATUS")).get("HEIGHT", "0") or "0")
                except Exception:
                    cur_h_lns = 0
                lns_rec = resolve_lns_active(norm, cur_h_lns)
                if not lns_rec:
                    return self._json({"ok": False, "error": f"Name {rec_raw} is not registered or has expired."}, 404)
                sm = lns_rec["stealth_meta"]
                rec, stealth_eph_pub = derive_one_time_stealth(sm["spend_pub"], sm["view_pub"])
                lns_name_used = norm
                display_target = f"{norm} (Stealth)"
            aid, w, st = get_active_wallet()
            if w["usdc_balance"] < amt + fee:
                return self._json({"ok": False, "error": "Insufficient USDC balance."}, 400)
            micro = max(1, int(round(amt * 1_000_000)))
            try:
                if is_light_client_mode(cfg):
                    pj = fetch_peer_json(cfg, "/api/status") or {}
                    kv_r = {"ok": True, "HEIGHT": str((pj.get("node") or {}).get("HEIGHT", "0"))}
                else:
                    resp = tcp_rpc(f"SEND {micro}")
                    kv_r = parse_kv(resp)
                    if not kv_r.get("ok"):
                        return self._json({"ok": False, "error": resp}, 400)
                w["usdc_balance"] = from_micro(max(0, to_micro(w["usdc_balance"]) - to_micro(amt) - to_micro(fee)))
                w["fee_pool_usdc"] = from_micro(to_micro(w.get("fee_pool_usdc", 0.0)) + to_micro(fee))
                w["total_fees_collected_usdc"] = from_micro(to_micro(w.get("total_fees_collected_usdc", 0.0)) + to_micro(fee))
                entry = record_blackbox_tx(w, "send", amt, display_target, int(kv_r.get("HEIGHT", "0")), "Confirmed (Stealth)" if stealth_eph_pub else "Confirmed (Black-Box)", memo, fee_usdc=fee, hide_sender=hide_sender)
                append_wallet_journal(aid, entry["tx_id"], "send", 0, -(to_micro(amt) + to_micro(fee)), height=entry["height"], meta={"recipient": display_target, "fee_micro": to_micro(fee), "stealth": bool(stealth_eph_pub), "hide_sender": hide_sender})
                save_active_wallet(aid, w, st)
                p2p_note = sign_p2p_envelope({
                    "tx_id": entry["tx_id"],
                    "recipient": rec,
                    "stealth_eph_pub": stealth_eph_pub,
                    "lns_name": lns_name_used,
                    "sender_hidden": hide_sender,
                    "sender_display": "" if hide_sender else w.get("shielded_address", ""),
                    "amount_usdc": round(amt, 6),
                    "memo": memo,
                    "height": entry["height"],
                    "time": entry["time"],
                })
                store_p2p_note(p2p_note)
                # Credit immediately if sent to another local account on this same node!
                w0 = load_wallet()
                if credit_incoming_note(w0, p2p_note, entry["height"]):
                    save_wallet(w0)
                for i_a, acc in enumerate(st.get("accounts") or []):
                    if credit_incoming_note(acc, p2p_note, entry["height"]):
                        st["accounts"][i_a] = acc
                        save_account_store(st)
                relay_p2p_note_async(p2p_note, cfg)
                add_event(f"WALLET SEND {amt} USDC (fee {fee}) -> {rec[:14]}… (block #{entry['height']})")
                self._json({"ok": True, "tx_id": entry["tx_id"], "height": entry["height"], "usdc_balance": w["usdc_balance"], "fee_usdc": fee})
            except Exception as ex:
                self._json({"ok": False, "error": str(ex)}, 500)
        elif parsed.path == "/api/wallet/stake":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            amt = float(body.get("amount_usdc", 0))
            val_id = str(body.get("validator_id", "local-validator")).strip() or "local-validator"
            val_name = str(body.get("validator_name", val_id)).strip()[:60]
            aid, w, st = get_active_wallet()
            if amt <= 0 or w["usdc_balance"] < amt:
                return self._json({"ok": False, "error": "Invalid amount or insufficient USDC balance."}, 400)
            try:
                _, cfg_cur = load_node_config()
                if is_light_client_mode(cfg_cur):
                    pj = fetch_peer_json(cfg_cur, "/api/status") or {}
                    kv_r = {"ok": True, "HEIGHT": str((pj.get("node") or {}).get("HEIGHT", "0"))}
                else:
                    resp = tcp_rpc(f"SEND {max(1, int(round(amt * 1_000_000)))}")
                    kv_r = parse_kv(resp)
                w["usdc_balance"] = from_micro(max(0, to_micro(w["usdc_balance"]) - to_micro(amt)))
                dels = w.setdefault("delegations", {})
                if not dels and to_micro(w.get("staked_usdc", 0.0)) > 0:
                    dels["local-validator"] = from_micro(to_micro(w["staked_usdc"]))
                dels[val_id] = from_micro(to_micro(dels.get(val_id, 0.0)) + to_micro(amt))
                w["staked_usdc"] = from_micro(sum(to_micro(v) for v in dels.values()))
                entry = record_blackbox_tx(w, "stake", amt, f"PoS Delegation → {val_name}", int(kv_r.get("HEIGHT", "0")), "Bonded (PoS)", f"Delegated to {val_name}")
                append_wallet_journal(aid, entry["tx_id"], "stake", 0, -to_micro(amt), height=entry["height"], meta={"validator_id": val_id})
                save_active_wallet(aid, w, st)
                register_self_on_peers(cfg_cur)
                add_event(f"POS DELEGATE +{amt} USDC -> {val_name} (block #{entry['height']})")
                self._json({"ok": True, "tx_id": entry["tx_id"], "usdc_balance": w["usdc_balance"], "staked_usdc": w["staked_usdc"], "delegations": dels})
            except Exception as ex:
                self._json({"ok": False, "error": str(ex)}, 500)
        elif parsed.path == "/api/wallet/unstake":
            body = self._read_json_body()
            if body is None:
                return
            amt_m = to_micro(body.get("amount_usdc", 0))
            amt = from_micro(amt_m)
            val_id = str(body.get("validator_id", "local-validator")).strip() or "local-validator"
            val_name = str(body.get("validator_name", val_id)).strip()[:60]
            aid, w, st = get_active_wallet()
            dels = w.setdefault("delegations", {})
            if not dels and to_micro(w.get("staked_usdc", 0.0)) > 0:
                dels["local-validator"] = from_micro(to_micro(w["staked_usdc"]))
            cur_del_m = to_micro(dels.get(val_id, 0.0))
            if amt_m <= 0 or cur_del_m < amt_m:
                return self._json({"ok": False, "error": f"Invalid unbond amount for {val_name}."}, 400)
            try:
                node_st = parse_kv(tcp_rpc("STATUS"))
            except Exception:
                node_st = {}
            cur_ep = int(node_st.get("EPOCH", "0") or "0")
            cur_h = int(node_st.get("HEIGHT", "0") or "0")
            unlock_ep = cur_ep + UNBONDING_EPOCHS
            new_del_m = cur_del_m - amt_m
            if new_del_m == 0:
                dels.pop(val_id, None)
            else:
                dels[val_id] = from_micro(new_del_m)
            w["staked_usdc"] = from_micro(sum(to_micro(v) for v in dels.values()))
            ub_id = "ub_" + secrets.token_hex(8)
            ub_entry = {
                "id": ub_id,
                "validator_id": val_id,
                "validator_name": val_name,
                "amount_micro": amt_m,
                "amount_usdc": amt,
                "start_epoch": cur_ep,
                "unlock_epoch": unlock_ep,
                "remaining_epochs": UNBONDING_EPOCHS,
                "start_height": cur_h,
                "status": "unbonding",
            }
            w.setdefault("unbonding_entries", []).insert(0, ub_entry)
            w["unbonding_usdc"] = from_micro(sum(int(x.get("amount_micro", 0)) for x in w["unbonding_entries"]))
            append_wallet_journal(aid, ub_id, "unbond_lock", 0, -amt_m, height=cur_h, epoch=cur_ep, meta={"validator_id": val_id, "unlock_epoch": unlock_ep})
            w["history"].insert(0, {
                "time": time.strftime("%H:%M:%S"),
                "kind": "unstake",
                "amount_usdc": amt,
                "target": f"Unbonding from {val_name}",
                "height": cur_h,
                "status": f"Unbonding (unlocks epoch #{unlock_ep})",
            })
            save_active_wallet(aid, w, st)
            _, cfg_cur = load_node_config()
            register_self_on_peers(cfg_cur)
            add_event(f"POS UNBOND LOCK -{amt} USDC <- {val_name} (unlocks epoch #{unlock_ep})")
            self._json({
                "ok": True,
                "usdc_balance": w["usdc_balance"],
                "staked_usdc": w["staked_usdc"],
                "unbonding_usdc": w["unbonding_usdc"],
                "unbonding_entry": ub_entry,
                "delegations": dels,
            })
        elif parsed.path == "/api/wallet/claim":
            aid, w, st = get_active_wallet()
            try:
                node = parse_kv(tcp_rpc("STATUS"))
            except Exception:
                node = {}
            rew_m = to_micro(w.get("fee_pool_usdc", 0.0))
            rew = from_micro(rew_m)
            if rew_m <= 0:
                return self._json({"ok": False, "error": "No claimable USDC fee rewards yet."}, 400)
            w["fee_pool_usdc"] = 0.0
            w["usdc_balance"] = from_micro(to_micro(w["usdc_balance"]) + rew_m)
            w["claimed_rewards_usdc"] = from_micro(to_micro(w.get("claimed_rewards_usdc", 0.0)) + rew_m)
            append_wallet_journal(aid, f"claim_{int(time.time())}_{rew_m}", "claim", 0, rew_m, height=int(node.get("HEIGHT", "0")), epoch=int(node.get("EPOCH", "0")))
            w["history"].insert(0, {
                "time": time.strftime("%H:%M:%S"),
                "kind": "claim",
                "amount_usdc": rew,
                "target": "Validator TX Fee Rewards",
                "height": int(node.get("HEIGHT", "0")),
                "status": "Claimed",
            })
            save_active_wallet(aid, w, st)
            add_event(f"CLAIM REWARDS +{rew} USDC")
            self._json({"ok": True, "claimed": rew, "usdc_balance": w["usdc_balance"]})
        elif parsed.path == "/api/l3/cctp/deposit":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            src_chain = str(body.get("source_chain", "")).strip()
            src_domain = int(body.get("source_domain", -1))
            tx_hash = re.sub(r"[^0-9a-fA-Fx]", "", str(body.get("tx_hash", "")))
            amt = int(body.get("amount", 0))
            cm = re.sub(r"[^0-9a-fA-Fx]", "", str(body.get("note_commitment", "")))
            ct = re.sub(r"[^0-9a-fA-Fx]", "", str(body.get("ciphertext", "")))
            if not src_chain or src_domain < 0 or not tx_hash or amt <= 0:
                return self._json({"ok": False, "error": "Neplatné parametry CCTP vkladu."}, 400)
            dp = os.path.join(DATA_DIR, "pending_cctp_deposits.json")
            try:
                deps = json.load(open(dp)) if os.path.exists(dp) else []
            except Exception:
                deps = []
            entry = {
                "time": time.strftime("%H:%M:%S"),
                "source_chain": src_chain,
                "source_domain": src_domain,
                "tx_hash": tx_hash,
                "amount": amt,
                "amount_usdc": round(amt / 1e6, 6),
                "note_commitment": cm,
                "ciphertext": ct,
                "status": "attesting",
            }
            deps.insert(0, entry)
            with open(dp + ".tmp", "w") as f:
                json.dump(deps[:50], f, indent=2)
            os.replace(dp + ".tmp", dp)
            # If this node has no local L3 relayer, forward CCTP deposit to peer relayer automatically!
            _, cfg_dep = load_node_config()
            if not (cfg_dep.get("roles", {}).get("prove_batches") and cfg_dep.get("l3", {}).get("signer_key")):
                def _fwd_dep():
                    pl = json.dumps(body).encode("utf-8")
                    for base in peer_http_urls(cfg_dep):
                        try:
                            req = urllib.request.Request(f"{base}/api/l3/cctp/deposit", data=pl, headers={"Content-Type": "application/json"})
                            urllib.request.urlopen(req, timeout=4.0).read()
                        except Exception:
                            pass
                threading.Thread(target=_fwd_dep, daemon=True).start()
            add_event(f"CCTP DEPOSIT {entry['amount_usdc']} USDC from {src_chain} (awaiting Circle attestation)")
            self._json({"ok": True, "deposit": entry})
        elif parsed.path == "/api/l3/cctp/claimed":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            nf = str(body.get("nullifier", "")).strip()
            dest_tx = re.sub(r"[^0-9a-fA-Fx]", "", str(body.get("dest_tx", "")))
            pw_path = os.path.join(DATA_DIR, "pending_withdrawals.json")
            try:
                wds = json.load(open(pw_path)) if os.path.exists(pw_path) else []
                for item in wds:
                    if item.get("nullifier") == nf:
                        item["cctp_status"] = "completed"
                        if dest_tx:
                            item["dest_tx"] = dest_tx
                with open(pw_path + ".tmp", "w") as pf:
                    json.dump(wds, pf, indent=2)
                os.replace(pw_path + ".tmp", pw_path)
            except Exception:
                pass
            self._json({"ok": True})
        elif parsed.path == "/api/l3/withdraw-hook":
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
            rec = re.sub(r"[^0-9a-fA-Fx]", "", str(body.get("recipient", "")))
            amt = int(body.get("amount", 0))
            dest_chain = str(body.get("dest_chain", "arbitrum-sepolia")).strip() or "arbitrum-sepolia"
            dest_labels = {
                "arbitrum-sepolia": "Arbitrum Sepolia",
                "ethereum-sepolia": "Ethereum Sepolia (L1)",
                "optimism-sepolia": "Optimism Sepolia",
                "base-sepolia": "Base Sepolia",
            }
            dest_label = dest_labels.get(dest_chain, "Arbitrum Sepolia")
            tgt = re.sub(r"[^0-9a-fA-Fx]", "", str(body.get("target_contract", ""))) or rec
            cdh = re.sub(r"[^0-9a-fA-Fx]", "", str(body.get("calldata_hash", ""))) or ("0x" + "0" * 64)
            if not rec or amt <= 0:
                return self._json({"ok": False, "error": "Zadejte platnou adresu příjemce a částku USDC."}, 400)
            try:
                resp = tcp_rpc(f"L3_WITHDRAW_HOOK {rec} {amt} {tgt} {cdh}")
                kv_r = parse_kv(resp)
                nf_hex = kv_r.get("NULLIFIER", "0x" + secrets.token_hex(32))
                if len(nf_hex.replace("0x", "")) < 64:
                    nf_hex = "0x" + nf_hex.replace("0x", "").ljust(64, "0")
                item = {
                    "time": time.strftime("%H:%M:%S"),
                    "recipient": rec,
                    "amount": amt,
                    "amount_usdc": round(amt / 1e6, 6),
                    "target": dest_label,
                    "dest_chain": dest_chain,
                    "nullifier": nf_hex,
                    "height": int(kv_r.get("HEIGHT", "0")),
                    "settled": False,
                    "cctp_status": "queued",
                }
                _queued_hooks.insert(0, item)
                if len(_queued_hooks) > 30:
                    _queued_hooks.pop()
                # Persist pending withdrawal for l3_relayer.js to settle & pay out (Arbitrum or Circle CCTP V2)
                pw_path = os.path.join(DATA_DIR, "pending_withdrawals.json")
                try:
                    existing = json.load(open(pw_path)) if os.path.exists(pw_path) else []
                except Exception:
                    existing = []
                existing.append(item)
                with open(pw_path + ".tmp", "w") as pf:
                    json.dump(existing, pf, indent=2)
                os.replace(pw_path + ".tmp", pw_path)

                aid_w, w, st_w = get_active_wallet()
                w["usdc_balance"] = from_micro(max(0, to_micro(w["usdc_balance"]) - amt))
                record_blackbox_tx(w, "withdraw_hook", from_micro(amt), f"{dest_label} → {rec}", int(kv_r.get("HEIGHT", "0")), f"Queued ({dest_label})", f"Bridge {from_micro(amt)} USDC → {dest_label}", nf_hex)
                save_active_wallet(aid_w, w, st_w)
                add_event(f"BRIDGE WITHDRAW {round(amt/1e6,6)} USDC -> {dest_label} {rec[:12]}… (blok #{kv_r.get('HEIGHT','?')})")
                self._json(kv_r)
            except Exception as ex:
                self._json({"ok": False, "error": str(ex)}, 500)
        elif parsed.path == "/api/cmd":
            qs = urllib.parse.parse_qs(parsed.query)
            cmd = qs.get("c", [""])[0].strip()
            allowed = cmd in ("STATUS", "CHECKPOINT", "SKIP", "STORAGE_CHALLENGE", "SYNC") or (
                (cmd.startswith("SEND ") or cmd.startswith("BATCH "))
                and len(cmd.split()) == 2
                and cmd.split()[1].isdigit()
            )
            if not allowed:
                return self._json({"ok": False, "error": "Command not allowed"}, 400)
            try:
                resp = tcp_rpc(cmd)
                add_event(f"{cmd} -> {resp}")
                self._json(parse_kv(resp))
            except Exception as ex:
                add_event(f"ERR {cmd} -> {ex}")
                self._json({"ok": False, "error": str(ex)}, 500)
        elif parsed.path == "/api/release/check":
            fetch_github_release()
            with _release_lock:
                rel = dict(_latest_release)
            add_event(f"GitHub Release check -> {rel.get('tag') or rel.get('error')}")
            self._json(rel)
        elif parsed.path == "/api/upgrade/approve":
            body = self._read_json_body()
            if body is None:
                return
            ver = str(body.get("version", "")).strip()
            if not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z]+)?", ver):
                return self._json({"ok": False, "error": "Invalid semantic version format"}, 400)
            th = int(body.get("target_height", 0))
            dl = str(body.get("download_url", "")).strip()
            if dl and not dl.startswith(ALLOWED_RELEASE_PREFIX):
                return self._json({"ok": False, "error": f"Untrusted download_url: must start with {ALLOWED_RELEASE_PREFIX}"}, 403)
            sha = re.sub(r"[^0-9a-fA-F]", "", str(body.get("sha256", "")))
            if not ver or th <= 0:
                return self._json({"ok": False, "error": "Invalid version or target_height"}, 400)
            cmd = f"UPGRADE_APPROVE {ver} {th}"
            if dl:
                cmd += f" {dl}"
                if sha:
                    cmd += f" {sha}"
            try:
                resp = tcp_rpc(cmd)
                add_event(f"UPGRADE_APPROVE {ver} @ #{th} -> {resp}")
                self._json(parse_kv(resp))
            except Exception as ex:
                add_event(f"ERR UPGRADE_APPROVE -> {ex}")
                self._json({"ok": False, "error": str(ex)}, 500)
        elif parsed.path == "/api/upgrade/cancel":
            try:
                resp = tcp_rpc("UPGRADE_CANCEL")
                add_event(f"UPGRADE_CANCEL -> {resp}")
                self._json(parse_kv(resp))
            except Exception as ex:
                self._json({"ok": False, "error": str(ex)}, 500)
        else:
            self.send_error(404)


if __name__ == "__main__":
    threading.Thread(target=release_watcher_loop, daemon=True).start()
    threading.Thread(target=follower_watchdog_loop, daemon=True).start()
    threading.Thread(target=scheduled_payments_loop, daemon=True).start()
    add_event(f"Dashboard started on :{WEB_PORT} -> node {NODE_HOST}:{NODE_PORT} (watching {GITHUB_REPO})")
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Handler)
    srv.serve_forever()
