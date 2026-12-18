# LeanChain Arbitrum L3 — Frontend UI & API Spec (for ChatGPT Codex)

Drop your finished single-file frontend (HTML + CSS + JS, zero build step required) into:
`dashboard/ui/index.html`

`dashboard/server.py` automatically serves `dashboard/ui/index.html` on `GET /` (port `8080` / ZimaOS `:18080`).

---

## Views Required
1. **First-Run Walkthrough Setup Wizard** (shown automatically when `GET /api/setup/status` returns `configured: false`, and reachable anytime via "Settings / Roles"):
   - **Step 1 — Keys:** Button to call `POST /api/setup/generate-keys` (displays generated Ed25519 validator seed + Arbitrum EVM address/key with copy buttons) OR paste existing Arbitrum Sepolia signer private key.
   - **Step 2 — Node Roles (modular checkboxes from `available_roles`):**
     - `build_blocks` — Sequencer / Block Builder (50 ms blocks, 20-block epochs = 1s)
     - `prove_batches` — Arbitrum L3 Validium Prover & Relayer
     - `archive_data` — Archive Node + Proof of Storage
     - `stateless_verify` — Stateless Validator (2 GB Bloom + exact disk nullifiers)
     - `light_rpc` — Light Node Header Feed
   - **Step 3 — Network & Arbitrum L3 Config:** Node name, Bloom RAM (MB), Block Time (default `50` ms), Epoch (`20` blocks), Arbitrum Sepolia RPC (`https://sepolia-rollup.arbitrum.io/rpc`), Rollup address (`0x541766C44f9aD517D954db081CA58A8832B913D5`), USDC address (`0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d`), settlement cadence (`settle_every_blocks`).
   - **Submit:** Calls `POST /api/setup/apply` → backend persists `/data/node_config.json` and launches the Lean 4 node + Arbitrum L3 Relayer with those exact roles.

2. **Live Node Dashboard & Block-by-Block Explorer:**
   - Polls `GET /api/status` (every 500 ms) and `GET /api/headers?limit=25` (every 200 ms) for live 50 ms blocks (`#height`, `txs`, `finalized`, `stateRoot`), Epoch (`EPOCH`), BFT Finality (`FINALIZED`), Supply/Minted/Burned (`SUPPLY`, `MINTED`, `BURNED`, `REWARD`, `STORAGE_POOL`, `TREASURY`), CPU/RAM/Disk, and active roles.
   - **Coordinated `>2/3` GitHub Release Upgrade Banner:** Uses `release` + `node.UPG_*` fields from `GET /api/status`, with buttons for `POST /api/release/check`, `POST /api/upgrade/approve`, `POST /api/upgrade/cancel`.
   - **Encrypted Cross-Chain Hooks Panel (Arbitrum ↔ LeanChain):**
     - Quick form to test `POST /api/l3/withdraw-hook` (e.g. withdraw USDC from Black-Box directly into Aave V3 `supply()` / Uniswap on Arbitrum).
   - **Quick Node Actions:** `POST /api/cmd?c=SEND 250`, `BATCH 1000`, `CHECKPOINT`, `STORAGE_CHALLENGE`, `SYNC`, `SKIP`.

---

## REST JSON Endpoints

### `GET /api/setup/status`
```json
{
  "configured": false,
  "config": {
    "node_name": "LeanChain-L3-Node",
    "roles": {
      "build_blocks": true,
      "prove_batches": true,
      "archive_data": true,
      "stateless_verify": true,
      "light_rpc": true
    },
    "block_time_ms": 50,
    "epoch_blocks": 20,
    "bloom_mb": 2048,
    "peers": [],
    "l3": {
      "enabled": true,
      "rpc_url": "https://sepolia-rollup.arbitrum.io/rpc",
      "rollup_address": "0x541766C44f9aD517D954db081CA58A8832B913D5",
      "usdc_address": "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d",
      "signer_key_set": false,
      "settle_every_blocks": 200
    }
  },
  "available_roles": [
    {"id": "build_blocks", "label": "...", "desc": "..."}
  ]
}
```

### `POST /api/setup/generate-keys`
Returns `{ "ok": true, "validator_seed": "<64-hex>", "evm_private_key": "0x...", "evm_address": "0x..." }`.

### `POST /api/setup/apply`
Body: JSON matching `config` above (optionally including `validator_seed` and `l3.signer_key`).
Returns `{ "ok": true, "configured": true, "config": { ... } }`.

### `GET /api/status`
Returns:
- `node`: `{ ok, VERSION, MODE, HEIGHT, EPOCH, FINALIZED, ROUND, ACTIVE_VALS, STAKE, NOTES, DISK_MB, PEERS, STORAGE_PROOFS, BLOCK_TIME_MS, REWARD, MINTED, BURNED, PROPOSER_POOL, STORAGE_POOL, TREASURY, MAX_SUPPLY, UPG_VER, UPG_HEIGHT, UPG_STAKE, UPG_QUORUM, UPG_WAITING, SUPPLY, CM_ROOT, NF_ROOT, ROOT }`
- `sys`: `{ pid, ram_mb, total_ram_mb, cpu_pct, cpu_cores }`
- `release`: `{ available, tag, title, target_height, download_url, sha256, html_url, notes, error }`
- `setup`: `{ configured, config }`
- `events`: `string[]`

### `GET /api/headers?limit=25`
Returns `{ "ok": true, "headers": [{ "height": 120, "txs": 0, "timestamp": 1700000000, "finalized": true, "stateRoot": "0x..." }] }`.

### `POST /api/l3/withdraw-hook`
Body: `{ "recipient": "0x...", "amount": 2000000, "target_contract": "0x...", "calldata_hash": "0x..." }`

### `POST /api/upgrade/approve`
Body: `{ "version": "v2.1.0", "target_height": 15000, "download_url": "...", "sha256": "..." }`

### `POST /api/upgrade/cancel` | `POST /api/release/check` | `POST /api/cmd?c=<CMD>`
Allowed `<CMD>`: `STATUS`, `CHECKPOINT`, `SKIP`, `STORAGE_CHALLENGE`, `SYNC`, `SEND <n>`, `BATCH <n>`.
