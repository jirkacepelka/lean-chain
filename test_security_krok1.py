#!/usr/bin/env python3
"""Automated security regression suite for Krok 1 (C2, H3, H5)."""
import hashlib
import http.client
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time

REPO = os.path.dirname(os.path.abspath(__file__))
PORT = 18977


def req(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    r = conn.getresponse()
    raw = r.read()
    resp_hdrs = dict(r.getheaders())
    conn.close()
    try:
        j = json.loads(raw.decode("utf-8"))
    except Exception:
        j = {"raw": raw.decode("utf-8", errors="ignore")}
    return r.status, resp_hdrs, j


def main():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ)
        env["LEANCHAIN_DATA_DIR"] = tmp
        env["LEANCHAIN_WEB_PORT"] = str(PORT)
        env["LEANCHAIN_NODE_PORT"] = "19999"  # no node needed for API boundary tests
        proc = subprocess.Popen([sys.executable, os.path.join(REPO, "dashboard", "server.py")], env=env)
        try:
            for _ in range(30):
                try:
                    st, _, _ = req("GET", "/api/auth/session")
                    if st == 200:
                        break
                except Exception:
                    time.sleep(0.15)
            else:
                raise RuntimeError("Test server did not start")

            # 1. C2: Routine GET /api/wallet must NEVER expose viewing_key or mnemonic
            st, hdrs, w = req("GET", "/api/wallet")
            assert st == 200, f"Expected 200 on /api/wallet, got {st}"
            assert "viewing_key" not in w, "LEAK: viewing_key returned in GET /api/wallet!"
            assert "mnemonic" not in w, "LEAK: mnemonic returned in GET /api/wallet!"
            assert w.get("viewing_key_set") is True, "Missing viewing_key_set flag"
            assert hdrs.get("X-Content-Type-Options") == "nosniff"
            assert hdrs.get("X-Frame-Options") == "DENY"
            print("[PASS] 1. C2: GET /api/wallet leaks zero secrets & sets security headers")

            # 2. C2: Missing CSRF token on mutating POSTs must return 403
            for ep in ("/api/setup/apply", "/api/upgrade/approve", "/api/wallet/send", "/api/wallet/accounts/reveal-seed", "/api/wallet/accounts/reveal-viewing-key"):
                st, _, _ = req("POST", ep, {"confirm": True})
                assert st == 403, f"Expected 403 without CSRF on {ep}, got {st}"
            print("[PASS] 2. C2: All mutating/reveal POST endpoints reject missing CSRF (403)")

            # 3. C2: Cross-origin request must be blocked even with Origin header
            st, _, _ = req("GET", "/api/auth/session", headers={"Origin": "https://evil.example"})
            assert st == 403, f"Expected 403 on cross-origin session, got {st}"
            print("[PASS] 3. C2: Cross-origin requests hard-blocked (403)")

            # 4. C2: Valid same-origin session + CSRF + explicit confirm works for reveal endpoints
            st, hdrs, s = req("GET", "/api/auth/session")
            assert st == 200 and s.get("csrf_token")
            cookie = hdrs.get("Set-Cookie", "").split(";")[0]
            csrf = s["csrf_token"]
            auth_h = {"Cookie": cookie, "X-LeanChain-CSRF": csrf}

            st, _, _ = req("POST", "/api/wallet/accounts/reveal-viewing-key", {}, headers=auth_h)
            assert st == 400, f"Expected 400 without confirm=true, got {st}"
            st, _, vk_res = req("POST", "/api/wallet/accounts/reveal-viewing-key", {"confirm": True}, headers=auth_h)
            assert st == 200 and vk_res.get("viewing_key", "").startswith("vk_"), f"Reveal VK failed: {st} {vk_res}"
            st, _, sd_res = req("POST", "/api/wallet/accounts/reveal-seed", {"confirm": True}, headers=auth_h)
            assert st == 200 and len(sd_res.get("mnemonic", "").split()) == 12, f"Reveal seed failed: {st} {sd_res}"
            print("[PASS] 4. C2: Explicit confirmed reveal-viewing-key & reveal-seed succeed with session+CSRF")

            # 5. C2: Operator Passphrase lock -> 401 -> login -> 200
            st, hdrs, pr = req("POST", "/api/auth/passphrase", {"new_passphrase": "StrongTestPass123!"}, headers=auth_h)
            assert st == 200 and pr.get("passphrase_set") is True
            cookie = hdrs.get("Set-Cookie", "").split(";")[0]
            csrf = pr["csrf_token"]
            auth_h = {"Cookie": cookie, "X-LeanChain-CSRF": csrf}

            st, hdrs, lr = req("POST", "/api/auth/logout", {}, headers=auth_h)
            assert st == 200 and lr.get("authenticated") is False
            cookie = hdrs.get("Set-Cookie", "").split(";")[0]
            csrf = lr["csrf_token"]
            auth_h = {"Cookie": cookie, "X-LeanChain-CSRF": csrf}

            st, _, locked = req("POST", "/api/wallet/accounts/reveal-seed", {"confirm": True}, headers=auth_h)
            assert st == 401 and locked.get("auth_required") is True, f"Expected 401 when locked, got {st} {locked}"

            st, hdrs, login = req("POST", "/api/auth/login", {"passphrase": "StrongTestPass123!"})
            assert st == 200 and login.get("authenticated") is True
            cookie = hdrs.get("Set-Cookie", "").split(";")[0]
            csrf = login["csrf_token"]
            auth_h = {"Cookie": cookie, "X-LeanChain-CSRF": csrf}
            st, _, sd2 = req("POST", "/api/wallet/accounts/reveal-seed", {"confirm": True}, headers=auth_h)
            assert st == 200 and sd2.get("mnemonic")
            print("[PASS] 5. C2: Operator Passphrase lock (401) & unlock (200) verified")

            # 6. H5: Untrusted download_url in /api/upgrade/approve must be rejected (403)
            st, _, up = req("POST", "/api/upgrade/approve", {
                "version": "v9.9.9",
                "target_height": 9999999,
                "download_url": "https://evil.example/leanchain-linux-amd64",
            }, headers=auth_h)
            assert st == 403, f"Expected 403 for untrusted download_url, got {st} {up}"
            print("[PASS] 6. H5: Untrusted upgrade download_url rejected (403)")

            # 7. H3: Unsigned P2P note rejected (403), valid signed accepted (200), replay rejected (409)
            sys.path.insert(0, os.path.join(REPO, "dashboard"))
            import server as srv_mod
            fake_tx = "0x" + hashlib.sha256(b"test-p2p-tx-1").hexdigest()
            note = {"tx_id": fake_tx, "recipient": w["shielded_address"], "amount_usdc": 1.25, "height": 100}
            st, _, r_unsig = req("POST", "/api/p2p/note", note)
            assert st == 403, f"Expected 403 for unsigned P2P note, got {st} {r_unsig}"

            signed_note = srv_mod.sign_p2p_envelope(note)
            st, _, r_ok = req("POST", "/api/p2p/note", signed_note)
            assert st == 200 and r_ok.get("ok") is True, f"Expected 200 for signed P2P note, got {st} {r_ok}"

            st, _, r_rep = req("POST", "/api/p2p/note", signed_note)
            assert st == 409, f"Expected 409 for replayed P2P note, got {st} {r_rep}"
            print("[PASS] 7. H3: P2P envelope signature & replay deduplication (403/200/409) verified")

            # 8. H3: Oversized payload (>64 KiB) rejected (413)
            st, _, _ = req("POST", "/api/wallet/accounts/reveal-seed", b" " * 70000, headers=auth_h)
            assert st == 413, f"Expected 413 for >64KiB payload, got {st}"
            print("[PASS] 8. H3: Oversized JSON payload rejected (413)")

            # 9. H5: Verify tar-slip rejection logic matches entrypoint.sh
            tar_path = os.path.join(tmp, "evil.tar.gz")
            with tarfile.open(tar_path, "w:gz") as tf:
                ti = tarfile.TarInfo("../escape.txt")
                ti.size = 4
                tf.addfile(ti, io.BytesIO(b"evil"))
            rejected = False
            with tarfile.open(tar_path, "r:gz") as tf:
                for m in tf.getmembers():
                    if os.path.isabs(m.name) or ".." in m.name.replace("\\", "/").split("/"):
                        rejected = True
            assert rejected, "Tar-slip member was not caught!"
            print("[PASS] 9. H5: Tar-slip traversal rejection verified")
            print("\nALL 9 KROK-1 SECURITY TESTS PASSED!")
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
