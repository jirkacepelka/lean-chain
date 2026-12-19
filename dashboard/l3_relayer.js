#!/usr/bin/env node
/**
 * LeanChain L3 Validium Settlement & Circle CCTP V2 Multi-Chain Relayer.
 * - Watches `Deposited` events on LeanChainL3Rollup.sol -> feeds `L3_DEPOSIT` to local Lean 4 node.
 * - Processes cross-chain Circle CCTP V2 deposits (Ethereum Sepolia / Optimism Sepolia / Base Sepolia -> Arbitrum Escrow).
 * - Periodically settles Validium batches onto Arbitrum Sepolia via `submitBatch(...)`.
 * - Pays out withdrawals directly on Arbitrum Sepolia OR cross-chain via Circle CCTP V2 to Ethereum L1 / Optimism / Base.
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
const SETTLE_EVERY_BLOCKS = Number(process.env.L3_SETTLE_EVERY_BLOCKS || "200");
const POLL_MS = Number(process.env.L3_POLL_MS || "5000");
const DATA_DIR = process.env.LEANCHAIN_DATA_DIR || "/data";

// Verified live Circle CCTP V2 Testnet contracts (checked on-chain across all 4 testnets)
const CCTP_TOKEN_MESSENGER_V2 = "0x8FE6B999Dc680CcFDD5Bf7EB0974218be2542DAA";
const CCTP_MESSAGE_TRANSMITTER_V2 = "0xE737e5cEBEEBa77EFE34D4aa090756590b1CE275";
const ARB_USDC_ADDR = "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d";
const IRIS_V2_SANDBOX = "https://iris-api-sandbox.circle.com/v2/messages";

const CCTP_CHAINS = {
  "arbitrum-sepolia": { domain: 3, chainId: 421614, name: "Arbitrum Sepolia", rpc: RPC_URL, usdc: ARB_USDC_ADDR },
  "ethereum-sepolia": { domain: 0, chainId: 11155111, name: "Ethereum Sepolia (L1)", rpc: "https://ethereum-sepolia-rpc.publicnode.com", usdc: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238" },
  "optimism-sepolia": { domain: 2, chainId: 11155420, name: "Optimism Sepolia", rpc: "https://sepolia.optimism.io", usdc: "0x5fd84259d66Cd46123540766Be93DFE6D43130D7" },
  "base-sepolia": { domain: 6, chainId: 84532, name: "Base Sepolia", rpc: "https://sepolia.base.org", usdc: "0x036CbD53842c5426634e7929541eC2318f3dCF7e" },
};

const ERC20_ABI = [
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
];
const TM_V2_ABI = [
  "function depositForBurn(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken, bytes32 destinationCaller, uint256 maxFee, uint32 minFinalityThreshold) external",
];
const MT_V2_ABI = [
  "function receiveMessage(bytes message, bytes attestation) external returns (bool)",
];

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

function addrToBytes32(addr) {
  const clean = (addr || "").replace(/^0x/i, "").toLowerCase();
  return "0x" + clean.padStart(64, "0");
}

function readJsonSafe(filePath, fallback) {
  try {
    if (fs.existsSync(filePath)) return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (_) {}
  return fallback;
}

function writeJsonAtomic(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath + ".tmp", JSON.stringify(data, null, 2));
  fs.renameSync(filePath + ".tmp", filePath);
}

async function fetchCctpAttestation(sourceDomain, txHash) {
  const url = `${IRIS_V2_SANDBOX}/${sourceDomain}?transactionHash=${txHash}`;
  const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
  if (!res.ok) return null;
  const data = await res.json();
  const msg = data && Array.isArray(data.messages) && data.messages[0];
  if (msg && msg.status === "complete" && msg.message && msg.attestation) {
    return { message: msg.message, attestation: msg.attestation };
  }
  return null;
}

async function main() {
  if (!ROLLUP_ADDR || !SIGNER_KEY) {
    console.log("[l3-relayer] L3_ROLLUP_ADDRESS or L3_SIGNER_KEY not set — relayer idle.");
    return;
  }
  const provider = new ethers.JsonRpcProvider(RPC_URL);
  const wallet = new ethers.Wallet(SIGNER_KEY, provider);
  const abiCandidates = [
    path.join(__dirname, "..", "contracts", "artifacts", "LeanChainL3Rollup.json"),
    "/opt/leanchain/contracts/artifacts/LeanChainL3Rollup.json",
  ];
  const abiPath = abiCandidates.find((p) => fs.existsSync(p));
  const abi = abiPath ? JSON.parse(fs.readFileSync(abiPath, "utf8")).abi : [
    "function processedDepositCount() view returns (uint64)",
    "function nextDepositId() view returns (uint64)",
    "function deposits(uint64) view returns (address depositor, uint256 amount, bytes32 noteCommitment, uint64 l3Block)",
    "function l3Height() view returns (uint64)",
    "function stateRoot() view returns (bytes32)",
    "function totalEscrowedUSDC() view returns (uint256)",
    "function depositUSDC(uint256,bytes32,bytes) returns (uint64)",
    "function submitBatch(uint64,bytes32,bytes32,bytes32,bytes32,uint64,bytes)",
    "function withdrawUSDC(uint64,address,uint256,bytes32,bytes32[])",
    "event BatchSubmitted(uint64 indexed l3Height, bytes32 stateRoot, bytes32 commitmentRoot, bytes32 nullifierRoot, bytes32 withdrawalRoot)",
  ];
  const rollup = new ethers.Contract(ROLLUP_ADDR, abi, wallet);
  const arbUsdc = new ethers.Contract(ARB_USDC_ADDR, ERC20_ABI, wallet);
  const arbTm = new ethers.Contract(CCTP_TOKEN_MESSENGER_V2, TM_V2_ABI, wallet);
  const arbMt = new ethers.Contract(CCTP_MESSAGE_TRANSMITTER_V2, MT_V2_ABI, wallet);

  writeJsonAtomic(path.join(DATA_DIR, "relayer_info.json"), {
    relayer_address: wallet.address,
    rollup_address: ROLLUP_ADDR,
    cctp_token_messenger_v2: CCTP_TOKEN_MESSENGER_V2,
    cctp_message_transmitter_v2: CCTP_MESSAGE_TRANSMITTER_V2,
  });

  console.log(`[l3-relayer] Connected to Arbitrum L3 Rollup ${ROLLUP_ADDR} as ${wallet.address} (CCTP V2 enabled)`);
  let processedDeposits = Number(await rollup.processedDepositCount());
  let busy = false;

  // Backfill recent BatchSubmitted history from Arbitrum Sepolia into /data/settlement_history.json
  const settleHistPath = path.join(DATA_DIR, "settlement_history.json");
  async function syncSettlementHistory() {
    try {
      const existing = readJsonSafe(settleHistPath, []);
      const seen = new Set(existing.map((e) => e.tx_hash));
      const latest = await provider.getBlockNumber();
      const fromBlock = Math.max(0, latest - 80000);
      const logs = await rollup.queryFilter(rollup.filters.BatchSubmitted(), fromBlock, latest);
      let added = false;
      for (const lg of logs.slice(-80)) {
        if (seen.has(lg.transactionHash)) continue;
        const args = lg.args || [];
        existing.push({
          l3_height: Number(args[0] || 0),
          state_root: String(args[1] || ""),
          commitment_root: String(args[2] || ""),
          nullifier_root: String(args[3] || ""),
          withdrawal_root: String(args[4] || ""),
          arb_block: lg.blockNumber,
          tx_hash: lg.transactionHash,
          time: new Date().toISOString(),
        });
        seen.add(lg.transactionHash);
        added = true;
      }
      if (added || !fs.existsSync(settleHistPath)) {
        existing.sort((a, b) => (b.l3_height || 0) - (a.l3_height || 0));
        writeJsonAtomic(settleHistPath, existing.slice(0, 200));
      }
    } catch (e) {
      console.log("[l3-relayer] settlement backfill skipped:", (e.message || "").slice(0, 90));
    }
  }
  await syncSettlementHistory();

  async function processCctpDeposits() {
    const depPath = path.join(DATA_DIR, "pending_cctp_deposits.json");
    const deps = readJsonSafe(depPath, []);
    let dirty = false;
    for (const d of deps) {
      if (d.status === "completed" || d.status === "failed") continue;
      try {
        const att = await fetchCctpAttestation(d.source_domain, d.tx_hash);
        if (!att) continue;
        console.log(`[l3-relayer] CCTP Deposit attestation ready for ${d.source_chain} tx=${d.tx_hash.slice(0, 14)}...`);
        const balBefore = await arbUsdc.balanceOf(wallet.address);
        const rxTx = await arbMt.receiveMessage(att.message, att.attestation);
        await rxTx.wait();
        const balAfter = await arbUsdc.balanceOf(wallet.address);
        const mintedAmt = balAfter > balBefore ? balAfter - balBefore : BigInt(d.amount || "0");
        if (mintedAmt > 0n) {
          const allow = await arbUsdc.allowance(wallet.address, ROLLUP_ADDR);
          if (allow < mintedAmt) {
            const apTx = await arbUsdc.approve(ROLLUP_ADDR, ethers.MaxUint256);
            await apTx.wait();
          }
          const cm = toBytes32(d.note_commitment || ethers.hexlify(ethers.randomBytes(32)));
          const ct = d.ciphertext && d.ciphertext.startsWith("0x") ? d.ciphertext : "0x" + "11".repeat(64);
          const depTx = await rollup.depositUSDC(mintedAmt, cm, ct);
          await depTx.wait();
          d.arb_escrow_tx = depTx.hash;
          d.minted_micro = mintedAmt.toString();
        }
        d.arb_receive_tx = rxTx.hash;
        d.status = "completed";
        dirty = true;
        console.log(`[l3-relayer] CCTP Deposit locked 1:1 into Arbitrum Escrow! arbTx=${d.arb_escrow_tx}`);
      } catch (e) {
        const msg = e && (e.shortMessage || e.message) ? (e.shortMessage || e.message) : String(e);
        if (msg.includes("Nonce already used")) {
          d.status = "completed";
          dirty = true;
        } else {
          console.error("[l3-relayer] CCTP deposit err:", msg.slice(0, 140));
        }
      }
    }
    if (dirty) writeJsonAtomic(depPath, deps);
  }

  async function processCctpWithdrawals() {
    const pwPath = path.join(DATA_DIR, "pending_withdrawals.json");
    const wds = readJsonSafe(pwPath, []);
    let dirty = false;
    for (const w of wds) {
      if (w.cctp_status !== "attesting" || !w.cctp_burn_tx) continue;
      try {
        const att = await fetchCctpAttestation(3, w.cctp_burn_tx);
        if (!att) continue;
        w.cctp_message = att.message;
        w.cctp_attestation = att.attestation;
        w.message_transmitter = CCTP_MESSAGE_TRANSMITTER_V2;
        const dest = CCTP_CHAINS[w.dest_chain];
        // Try gasless auto-delivery if relayer has native ETH on the destination chain
        let autoDelivered = false;
        if (dest && dest.rpc) {
          try {
            const destProv = new ethers.JsonRpcProvider(dest.rpc);
            const destBal = await destProv.getBalance(wallet.address);
            if (destBal > ethers.parseEther("0.0004")) {
              const destWallet = new ethers.Wallet(SIGNER_KEY, destProv);
              const destMt = new ethers.Contract(CCTP_MESSAGE_TRANSMITTER_V2, MT_V2_ABI, destWallet);
              const dlvTx = await destMt.receiveMessage(att.message, att.attestation);
              await dlvTx.wait();
              w.dest_tx = dlvTx.hash;
              w.cctp_status = "completed";
              autoDelivered = true;
              console.log(`[l3-relayer] CCTP Auto-delivered ${w.amount_usdc} USDC on ${dest.name}! tx=${dlvTx.hash}`);
            }
          } catch (de) {
            console.log(`[l3-relayer] Dest auto-deliver skipped (${dest.name}): ${(de.message || "").slice(0, 80)}`);
          }
        }
        if (!autoDelivered) {
          w.cctp_status = "ready_to_claim";
          console.log(`[l3-relayer] CCTP Attestation ready for user claim on ${w.dest_chain}!`);
        }
        dirty = true;
      } catch (e) {
        console.error("[l3-relayer] CCTP withdraw poll err:", (e.message || "").slice(0, 120));
      }
    }
    if (dirty) writeJsonAtomic(pwPath, wds);
  }

  async function loop() {
    if (busy) return;
    busy = true;
    try {
      // 0. Process pending Circle CCTP V2 cross-chain deposits & withdrawal attestations
      await processCctpDeposits();
      await processCctpWithdrawals();

      // 1. Sync any new USDC Deposits from Arbitrum Escrow into Lean 4 Black-Box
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

        const pwPath = path.join(DATA_DIR, "pending_withdrawals.json");
        const pendingWds = readJsonSafe(pwPath, []);
        const activeWd = pendingWds.find((w) => !w.settled);

        const isCctpWd = Boolean(activeWd && activeWd.dest_chain && activeWd.dest_chain !== "arbitrum-sepolia" && CCTP_CHAINS[activeWd.dest_chain]);
        const escrowRecipient = activeWd ? (isCctpWd ? wallet.address : activeWd.recipient) : ethers.ZeroAddress;

        let wdRoot = ethers.ZeroHash;
        if (activeWd) {
          wdRoot = ethers.solidityPackedKeccak256(
            ["address", "uint256", "bytes32"],
            [escrowRecipient, BigInt(activeWd.amount), toBytes32(activeWd.nullifier)]
          );
        }

        const digest = ethers.solidityPackedKeccak256(
          ["string", "uint256", "uint64", "uint64", "bytes32", "bytes32", "bytes32", "bytes32", "bytes32", "uint64"],
          ["LEANCHAIN_L3_BATCH_V1", L3_CHAIN_ID, onChainH, l3H, prevRoot, newRoot, cmRoot, nfRoot, wdRoot, processedDeposits]
        );
        // Threshold M-of-N proof assembly (sorted strictly ascending by signer address for LeanChainQuorumVerifier)
        const extraKeys = (process.env.L3_EXTRA_SIGNER_KEYS || "").split(",").map((s) => s.trim()).filter(Boolean);
        const quorumWallets = [wallet, ...extraKeys.map((k) => new ethers.Wallet(k))];
        const uniqueWallets = [];
        const seenAddr = new Set();
        for (const w of quorumWallets) {
          const a = w.address.toLowerCase();
          if (!seenAddr.has(a)) { seenAddr.add(a); uniqueWallets.push(w); }
        }
        uniqueWallets.sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
        const sigParts = [];
        for (const w of uniqueWallets) {
          sigParts.push(await w.signMessage(ethers.getBytes(digest)));
        }
        const sig = ethers.concat(sigParts);
        const tx = await rollup.submitBatch(l3H, newRoot, cmRoot, nfRoot, wdRoot, processedDeposits, sig);
        console.log(`[l3-relayer] Settling L3 batch #${onChainH} -> #${l3H} (${uniqueWallets.length} sig(s)) | tx=${tx.hash}`);
        const rcpt = await tx.wait();
        if (!rcpt || rcpt.status !== 1) throw new Error(`submitBatch reverted: ${tx.hash}`);
        console.log(`[l3-relayer] SETTLED on Arbitrum! block=${rcpt.blockNumber} gasUsed=${rcpt.gasUsed}`);
        try {
          const hist = readJsonSafe(settleHistPath, []);
          hist.unshift({
            l3_height: l3H,
            prev_height: onChainH,
            blocks_covered: Math.max(0, l3H - onChainH),
            state_root: newRoot,
            commitment_root: cmRoot,
            nullifier_root: nfRoot,
            withdrawal_root: wdRoot,
            arb_block: rcpt.blockNumber,
            gas_used: Number(rcpt.gasUsed || 0),
            tx_hash: tx.hash,
            time: new Date().toISOString(),
          });
          writeJsonAtomic(settleHistPath, hist.slice(0, 200));
        } catch (_) {}

        if (activeWd) {
          try {
            const amtBig = BigInt(activeWd.amount);
            const escrow = await rollup.totalEscrowedUSDC();
            if (escrow >= amtBig) {
              const txWd = await rollup.withdrawUSDC(l3H, escrowRecipient, amtBig, toBytes32(activeWd.nullifier), []);
              const wdRcpt = await txWd.wait();
              if (!wdRcpt || wdRcpt.status !== 1) throw new Error(`withdrawUSDC reverted: ${txWd.hash}`);
              activeWd.arb_tx = txWd.hash;
              if (isCctpWd) {
                const dest = CCTP_CHAINS[activeWd.dest_chain];
                const allow = await arbUsdc.allowance(wallet.address, CCTP_TOKEN_MESSENGER_V2);
                if (allow < amtBig) {
                  const apTx = await arbUsdc.approve(CCTP_TOKEN_MESSENGER_V2, amtBig);
                  const apRcpt = await apTx.wait();
                  if (!apRcpt || apRcpt.status !== 1) throw new Error(`USDC approve reverted: ${apTx.hash}`);
                }
                const maxFee = amtBig / 1000n > 1000n ? amtBig / 1000n : 1000n;
                const burnTx = await arbTm.depositForBurn(
                  amtBig,
                  dest.domain,
                  addrToBytes32(activeWd.recipient),
                  ARB_USDC_ADDR,
                  ethers.ZeroHash,
                  maxFee,
                  1000
                );
                const burnRcpt = await burnTx.wait();
                if (!burnRcpt || burnRcpt.status !== 1) throw new Error(`depositForBurn reverted: ${burnTx.hash}`);
                activeWd.cctp_burn_tx = burnTx.hash;
                activeWd.cctp_status = "attesting";
                console.log(`[l3-relayer] CCTP Burned ${activeWd.amount_usdc} USDC on Arbitrum -> ${dest.name} (${activeWd.recipient}) | tx=${burnTx.hash}`);
              } else {
                activeWd.cctp_status = "completed";
                console.log(`[l3-relayer] PAID OUT ${activeWd.amount_usdc} USDC to ${activeWd.recipient} on Arbitrum | tx=${txWd.hash}`);
              }
            } else {
              activeWd.cctp_status = "insufficient_escrow";
              console.log(`[l3-relayer] Escrow (${escrow}) < withdrawal (${amtBig}).`);
            }
            activeWd.settled = true;
            writeJsonAtomic(pwPath, pendingWds);
          } catch (we) {
            console.error("[l3-relayer] withdrawUSDC/CCTP err:", we.message || we);
          }
        }
      }
    } catch (e) {
      console.error("[l3-relayer] tick err:", e.message || e);
    } finally {
      busy = false;
    }
  }

  await loop();
  setInterval(loop, POLL_MS);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
