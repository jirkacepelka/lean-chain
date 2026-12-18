# LeanChain Arbitrum L3 — Complete UI & REST API Spec (for ChatGPT Codex)

Drop your finished single-file frontend (HTML + CSS + JS, zero build step) into:
`dashboard/ui/index.html`

`dashboard/server.py` serves `dashboard/ui/index.html` on `GET /` (port `8080` / ZimaOS `:18080`).

---

## Product & UX Guidelines
- **Pure USDC Arbitrum L3 (zero `$LEAN` inflation / zero `$LEAN` tokenomics):** All balances, fees, staking bonds, and validator earnings are in **USDC**.
- **Single-Node PoA (1/1)** for now (extensible to PoS later).
- **Compact, ergonomic administrative UI** (not oversized marketing hero cards). Clean information hierarchy, high usability, scannable tables, zero clutter.
- **3 Main Tabs** in top navigation:
  1. **Validátor (`#validator`)** — Admin & operator view ONLY (NO test quick-action buttons like `SEND 250` / `BATCH 1000`!):
     - Chain height, 20-block epoch progress (50 ms blocks = 1s epoch), BFT finality, CPU/RAM/Disk live sparklines.
     - **Earnings Breakdown by Node Role (`validator_stats.earnings_by_role`)**: clear table/cards showing exactly how much USDC each enabled role earns (`Sequencer`, `Arbitrum L3 Prover & Relayer`, `Stateless Validátor`, `Archive + Proof of Storage`, `Light RPC`), plus total earned, realistic 24h estimate, and Arbitrum Sepolia settlement height (`arb_settled_height`).
     - Clean **Node Settings & Roles** page/drawer (keys, role toggles, Arbitrum L3 config — clear, well-organized, not a cramped modal).
     - **Release / Upgrade Governance** with explicit **Schválit / Odmítnout** buttons (shown ONLY when `release.tag` is semver-newer than `node.VERSION`).
     - Compact live events log.
  2. **Explorer (`#explorer`)** — Multi-page explorer with clean sub-navigation:
     - **Přehled (`#explorer`):** Latest block, live TX bar chart, USDC L3 network metrics (Arbitrum Escrow TVL, Total Private TXs, 50 ms block time, BFT finality), latest 10 blocks.
     - **Bloky (`#explorer/blocks`):** Smooth **50 ms block-by-block** live feed (drip queue + subtle row entrance animation, search, finality filter, pause, clickable block detail).
     - **Transakce & TX Viewer (`#explorer/txs` + `#explorer/tx/<tx_id>`):** Lists recent Black-Box TXs (`GET /api/txs?limit=25`). Clicking any TX opens the **TX Viewer** showing ALL publicly known fields (`tx_id`, `height`, `timestamp`, `fee_usdc`, `commitment`, `nullifier`, `ciphertext_hex`, `ciphertext_bytes`, `proof_type`) + an input field **"Dešifrovat přes Viewing Key (`txvk_...` nebo `vk_...`)"** (`POST /api/tx/decrypt`) that reveals the decrypted `amount_usdc`, `recipient`, `sender_shielded`, `memo`, and `status`!
     - **Mempool (`#explorer/mempool`):** Live pending TXs, queued Arbitrum DeFi/USDC withdrawal hooks, live countdown to next Arbitrum Sepolia Validium settlement batch.
     - **Uzly (`#explorer/nodes`):** Active nodes/sequencers/provers table (1/1 PoA node with live CPU/RAM/Disk, active roles, version, Arbitrum Sepolia Rollup link).
  3. **Peněženka (`#wallet`)** — Complete, sleek Black-Box USDC Wallet:
     - Shielded USDC balance, shielded `0zk...` address (copy), Viewing Key (show/hide + copy), Staked USDC bond, Claimable USDC rewards + 1-click Claim.
     - **Private Transfer** (`POST /api/wallet/send`) — send USDC to any `0zk...` address (`0.001 USDC` fee) with optional encrypted memo.
     - **Staking** (`POST /api/wallet/stake`, `POST /api/wallet/unstake`, `POST /api/wallet/claim`).
     - **Arbitrum Bridge & Encrypted DeFi Hooks** (`POST /api/l3/withdraw-hook` — e.g. withdraw USDC from Black-Box straight into Aave V3 `supply()` / Uniswap on Arbitrum Sepolia `0x541766C44f9aD517D954db081CA58A8832B913D5`).
     - **Decrypted local transaction history table:** clicking ANY historical TX opens a detail view with a **"Vygenerovat Viewing Key pro tuto TX"** button (`POST /api/wallet/tx-viewing-key`) that produces a scoped single-TX `txvk_...` key (unlocks ONLY that single TX in the Explorer TX Viewer without exposing any other wallet activity!) + direct link to open it in the TX Viewer!

---

## Complete REST JSON API Reference

### `GET /api/status`
Returns:
- `node`: `{ ok, VERSION, MODE, HEIGHT, EPOCH, FINALIZED, ROUND, ACTIVE_VALS, STAKE, NOTES, DISK_MB, PEERS, STORAGE_PROOFS, BLOCK_TIME_MS, UPG_VER, UPG_HEIGHT, UPG_STAKE, UPG_QUORUM, UPG_WAITING, CM_ROOT, NF_ROOT, ROOT }`
- `sys`: `{ pid, ram_mb, total_ram_mb, cpu_pct, cpu_cores }`
- `validator_stats`:
  ```json
  {
    "consensus_mode": "PoA (1/1 uzel)",
    "uptime_sec": 3600,
    "blocks_produced": 30772,
    "txs_processed": 55006,
    "fees_earned_usdc": 44.7748,
    "tx_fees_usdc": 44.0048,
    "storage_rewards_usdc": 0.77,
    "est_24h_usdc": 2514.2,
    "fee_per_tx_usdc": 0.001,
    "arb_settled_height": 30490,
    "arb_escrow_usdc": 0.0,
    "earnings_by_role": [
      { "id": "build_blocks", "label": "Sequencer (tvorba bloků)", "active": true, "earned_usdc": 22.0024, "rate": "0.0004 USDC / TX" },
      { "id": "prove_batches", "label": "Arbitrum L3 Prover & Relayer", "active": true, "earned_usdc": 11.0012, "rate": "0.0002 USDC / TX" },
      { "id": "stateless_verify", "label": "Stateless Validátor", "active": true, "earned_usdc": 11.0012, "rate": "0.0002 USDC / TX" },
      { "id": "archive_data", "label": "Archive + Proof of Storage", "active": true, "earned_usdc": 0.77, "rate": "0.0050 USDC / proof" },
      { "id": "light_rpc", "label": "Light Node Header Feed", "active": true, "earned_usdc": 0.0, "rate": "Veřejná služba" }
    ]
  }
  ```
- `release`: `{ available, tag, title, target_height, download_url, sha256, html_url, notes, error }`
- `setup`: `{ configured, config }`
- `events`: `string[]`

### `GET /api/headers?limit=25`
Returns `{ ok: true, headers: [{ height, txs, timestamp, finalized, stateRoot }] }`.

### `GET /api/mempool`
Returns `{ ok: true, pending_txs, block_time_ms, queued_hooks: [{ time, recipient, amount_usdc, target, nullifier, height }], l3_settlement: { enabled, rollup_address, onchain_height, local_height, blocks_since_settle, blocks_until_settle, settle_every_blocks, escrow_usdc } }`.

### `GET /api/wallet`
Returns `{ ok: true, shielded_address, viewing_key, usdc_balance, staked_usdc, pending_rewards_usdc, apy_est_pct, arb_escrow_usdc, rollup_address, usdc_address, history: [{ time, kind, amount_usdc, target, height, status }] }`.

### `GET /api/txs?limit=25`
Returns `{ ok: true, txs: [{ tx_id, height, timestamp, time, fee_usdc, commitment, nullifier, ciphertext_hex, ciphertext_bytes, proof_type }] }`.

### `GET /api/tx?id=<tx_id | nullifier | commitment>`
Returns `{ ok: true, tx: { tx_id, height, timestamp, time, fee_usdc, commitment, nullifier, ciphertext_hex, ciphertext_bytes, proof_type, disclosed: false, privacy_notice } }`.

### `POST /api/tx/decrypt`
Body: `{ "tx_id": "0x...", "viewing_key": "txvk_... nebo vk_..." }`
Returns `{ ok: true, tx_id, decrypted: { kind, amount_usdc, recipient, sender_shielded, memo, height, status } }` (or `403` on invalid key).

### `POST /api/wallet/tx-viewing-key`
Body: `{ "tx_id": "0x..." }`
Returns `{ ok: true, tx_id, tx_viewing_key: "txvk_...", scope: "single_tx_only", note: "..." }`.

### `POST /api/wallet/send`
Body: `{ recipient: "0zk1...", amount_usdc: 5.0, memo: "optional" }`

### `POST /api/wallet/stake` | `POST /api/wallet/unstake`
Body: `{ amount_usdc: 10.0 }`

### `POST /api/wallet/claim`
Body: `{}`

### `POST /api/l3/withdraw-hook`
Body: `{ recipient: "0x...", amount: 2000000, target_contract: "0x...", calldata_hash: "0x..." }` (amount in 6-decimal micro-USDC)

### `GET /api/setup/status` | `POST /api/setup/generate-keys` | `POST /api/setup/apply`
Walkthrough setup & role management endpoints.

### `POST /api/release/check` | `POST /api/upgrade/approve` | `POST /api/upgrade/cancel`
Coordinated GitHub Release upgrade governance endpoints.
