#!/usr/bin/env node
/**
 * LeanChain L3 Validium Settlement Relayer (Arbitrum Sepolia / Arbitrum One).
 * - Watches `Deposited` events on LeanChainL3Rollup.sol -> feeds `L3_DEPOSIT` to local Lean 4 node.
 * - Periodically reads 32-byte roots (stateRoot, commitmentRoot, nullifierRoot) from local Lean 4
 *   node and settles a Validium batch onto Arbitrum via `submitBatch(...)`.
 */
const fs = require("fs");
const net = require("net");
const path = require("path");
const { ethers } = require("ethers");

const NODE_HOST = process.env.LEANCHAIN_NODE_HOST || "127.0.0.1";
const NODE_PORT = Number(process.env.LEANCHAIN_NODE_PORT || "9001");
const RPC_URL = process.env.L3_RPC_URL || "https://sepolia-rollup.arbitrum.io/rpc";
const ROLLUP_ADDR = process.env.L3_ROLLUP_ADDRESS || "";
const SIGNER_KEY = process.env.L3_SIGNER_KEY || "";
const L3_CHAIN_ID = BigInt(process.env.L3_CHAIN_ID || "42161401");
const SETTLE_EVERY_BLOCKS = Number(process.env.L3_SETTLE_EVERY_BLOCKS || "100");
const POLL_MS = Number(process.env.L3_POLL_MS || "5000");

function leanRpc(cmd) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: NODE_HOST, port: NODE_PORT }, () => {
      const payload = Buffer.from(cmd, "utf8");
      const hdr = Buffer.alloc(4);
      hdr.writeUInt32BE(payload.length, 0);
      sock.write(Buffer.concat([hdr, payload]));
    });
    sock.setTimeout(3000, () => {
      sock.destroy();
      reject(new Error("TCP timeout"));
    });
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length >= 4) {
        const len = buf.readUInt32BE(0);
        if (buf.length >= 4 + len) {
          const out = buf.subarray(4, 4 + len).toString("utf8");
          sock.end();
          resolve(out);
        }
      }
    });
    sock.on("error", reject);
  });
}

function parseKv(resp) {
  const out = { ok: resp.startsWith("OK") };
  for (const tok of resp.split(/\s+/)) {
    const i = tok.indexOf("=");
    if (i > 0) out[tok.slice(0, i)] = tok.slice(i + 1);
  }
  return out;
}

function toBytes32(hexStr) {
  const clean = (hexStr || "").replace(/^0x/i, "");
  return "0x" + clean.padStart(64, "0").slice(0, 64);
}

async function main() {
  if (!ROLLUP_ADDR || !SIGNER_KEY) {
    console.log("[l3-relayer] L3_ROLLUP_ADDRESS or L3_SIGNER_KEY not set — relayer idle.");
    return;
  }
  const provider = new ethers.JsonRpcProvider(RPC_URL);
  const wallet = new ethers.Wallet(SIGNER_KEY, provider);
  const abiPath = path.join(__dirname, "..", "contracts", "artifacts", "LeanChainL3Rollup.json");
  const abi = JSON.parse(fs.readFileSync(abiPath, "utf8")).abi;
  const rollup = new ethers.Contract(ROLLUP_ADDR, abi, wallet);

  console.log(`[l3-relayer] Connected to Arbitrum L3 Rollup ${ROLLUP_ADDR} as ${wallet.address}`);
  let processedDeposits = Number(await rollup.processedDepositCount());

  async function loop() {
    try {
      // 1. Sync any new USDC Deposits from Arbitrum into Lean 4 Black-Box
      const nextDep = Number(await rollup.nextDepositId());
      while (processedDeposits < nextDep) {
        const rec = await rollup.deposits(processedDeposits);
        const amt = rec.amount.toString();
        const r = await leanRpc(`L3_DEPOSIT ${processedDeposits} ${amt}`);
        console.log(`[l3-relayer] Synced USDC Deposit #${processedDeposits} (${amt}) -> ${r.slice(0, 90)}`);
        processedDeposits += 1;
      }

      // 2. Check if Lean 4 L3 height advanced by >= SETTLE_EVERY_BLOCKS -> settle Validium batch!
      const st = parseKv(await leanRpc("STATUS"));
      if (!st.ok) return;
      const l3H = Number(st.HEIGHT || "0");
      const onChainH = Number(await rollup.l3Height());
      if (l3H >= onChainH + SETTLE_EVERY_BLOCKS) {
        const prevRoot = await rollup.stateRoot();
        const newRoot = toBytes32(st.ROOT);
        const cmRoot = toBytes32(st.CM_ROOT);
        const nfRoot = toBytes32(st.NF_ROOT);

        // Pick up next pending USDC withdrawal from /data/pending_withdrawals.json (if any)
        const pwPath = path.join(process.env.LEANCHAIN_DATA_DIR || "/data", "pending_withdrawals.json");
        let pendingWds = [];
        let activeWd = null;
        if (fs.existsSync(pwPath)) {
          try { pendingWds = JSON.parse(fs.readFileSync(pwPath, "utf8")); } catch (_) {}
          activeWd = pendingWds.find((w) => !w.settled);
        }
        let wdRoot = ethers.ZeroHash;
        if (activeWd) {
          wdRoot = ethers.solidityPackedKeccak256(
            ["address", "uint256", "bytes32"],
            [activeWd.recipient, BigInt(activeWd.amount), toBytes32(activeWd.nullifier)]
          );
        }

        const digest = ethers.solidityPackedKeccak256(
          ["string", "uint256", "uint64", "uint64", "bytes32", "bytes32", "bytes32", "bytes32", "bytes32", "uint64"],
          ["LEANCHAIN_L3_BATCH_V1", L3_CHAIN_ID, onChainH, l3H, prevRoot, newRoot, cmRoot, nfRoot, wdRoot, processedDeposits]
        );
        const sig = await wallet.signMessage(ethers.getBytes(digest));
        const tx = await rollup.submitBatch(l3H, newRoot, cmRoot, nfRoot, wdRoot, processedDeposits, sig);
        console.log(`[l3-relayer] Settling L3 batch #${onChainH} -> #${l3H} | tx=${tx.hash}`);
        const rcpt = await tx.wait();
        console.log(`[l3-relayer] SETTLED on Arbitrum! block=${rcpt.blockNumber} gasUsed=${rcpt.gasUsed}`);

        if (activeWd) {
          try {
            const escrow = await rollup.totalEscrowedUSDC();
            if (escrow >= BigInt(activeWd.amount)) {
              const txWd = await rollup.withdrawUSDC(l3H, activeWd.recipient, BigInt(activeWd.amount), toBytes32(activeWd.nullifier), []);
              await txWd.wait();
              console.log(`[l3-relayer] PAID OUT ${activeWd.amount_usdc} USDC to ${activeWd.recipient} | tx=${txWd.hash}`);
            } else {
              console.log(`[l3-relayer] Escrow (${escrow}) < withdrawal (${activeWd.amount}); deposit USDC to Escrow to enable payout.`);
            }
            activeWd.settled = true;
            fs.writeFileSync(pwPath + ".tmp", JSON.stringify(pendingWds, null, 2));
            fs.renameSync(pwPath + ".tmp", pwPath);
          } catch (we) {
            console.error("[l3-relayer] withdrawUSDC err:", we.message || we);
          }
        }
      }
    } catch (e) {
      console.error("[l3-relayer] tick err:", e.message || e);
    }
  }

  await loop();
  setInterval(loop, POLL_MS);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
