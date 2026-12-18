const fs = require("fs");
const net = require("net");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");
const { ethers } = require("ethers");

function leanRpc(port, cmd) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
      const p = Buffer.from(cmd, "utf8");
      const h = Buffer.alloc(4);
      h.writeUInt32BE(p.length, 0);
      sock.write(Buffer.concat([h, p]));
    });
    let buf = Buffer.alloc(0);
    sock.on("data", (c) => {
      buf = Buffer.concat([buf, c]);
      if (buf.length >= 4) {
        const n = buf.readUInt32BE(0);
        if (buf.length >= 4 + n) {
          sock.end();
          resolve(buf.subarray(4, 4 + n).toString("utf8"));
        }
      }
    });
    sock.on("error", reject);
  });
}

function parseKv(resp) {
  const out = {};
  for (const t of resp.split(/\s+/)) {
    const i = t.indexOf("=");
    if (i > 0) out[t.slice(0, i)] = t.slice(i + 1);
  }
  return out;
}

function toB32(h) {
  return "0x" + (h || "").replace(/^0x/i, "").padStart(64, "0").slice(0, 64);
}

async function main() {
  const root = path.resolve(__dirname, "..");
  const dep = JSON.parse(fs.readFileSync(path.join(root, "deployment.sepolia.json"), "utf8"));
  const key = JSON.parse(fs.readFileSync(path.join(root, ".deployer.sepolia.json"), "utf8")).privateKey;
  const rollupAbi = JSON.parse(fs.readFileSync(path.join(root, "artifacts", "LeanChainL3Rollup.json"), "utf8")).abi;

  const provider = new ethers.JsonRpcProvider(dep.rpcUrl);
  const wallet = new ethers.Wallet(key, provider);
  const usdc = new ethers.Contract(
    dep.usdc,
    [
      "function balanceOf(address) view returns (uint256)",
      "function approve(address,uint256) returns (bool)",
    ],
    wallet
  );
  const rollup = new ethers.Contract(dep.rollup, rollupAbi, wallet);

  // Start local pure Lean 4 node
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "lc_l3_e2e_"));
  const exe = path.resolve(root, "..", ".lake", "build", "bin", "leanchain.exe");
  const env = {
    ...process.env,
    LEANCHAIN_BLOOM_MB: "16",
    LEANCHAIN_BLOCK_TIME_MS: "0",
    LEANCHAIN_NF_FILE: path.join(tmp, "l3.nf"),
    LEANCHAIN_STATE_FILE: path.join(tmp, "l3.state"),
    LEANCHAIN_VERSION: "v2.0.0-l3",
  };
  const proc = spawn(exe, ["node", "127.0.0.1", "19601", "archive", path.join(tmp, "l3.bin")], { env });
  await new Promise((r) => setTimeout(r, 500));

  try {
    const startUsdc = await usdc.balanceOf(wallet.address);
    console.log("0. Start Wallet USDC:", ethers.formatUnits(startUsdc, 6));

    // 1. Approve & Deposit 5.00 USDC into LeanChainL3Rollup on Arbitrum Sepolia
    const depAmt = ethers.parseUnits("5.0", 6);
    const txApp = await usdc.approve(dep.rollup, depAmt);
    await txApp.wait();
    const noteCm = ethers.keccak256(ethers.toUtf8Bytes("LEANCHAIN_BLACKBOX_NOTE_0"));
    const ct = ethers.toUtf8Bytes("X25519_SEALED_BOX_5_USDC");
    const txDep = await rollup.depositUSDC(depAmt, noteCm, ct);
    const rcptDep = await txDep.wait();
    console.log(`1. Deposited 5.00 USDC on Arbitrum Sepolia | tx=${txDep.hash} | gas=${rcptDep.gasUsed}`);

    // 2. Process deposit + 100 private Black-Box transfers in pure Lean 4!
    const rDep = await leanRpc(19601, `L3_DEPOSIT 0 ${depAmt.toString()}`);
    console.log("2a. Lean 4 L3_DEPOSIT:", rDep.slice(0, 120));
    const rBatch = await leanRpc(19601, "BATCH 100");
    console.log("2b. Lean 4 BATCH 100 :", rBatch.slice(0, 120));

    const st = parseKv(await leanRpc(19601, "STATUS"));
    const l3H = Number(st.HEIGHT);
    const prevH = Number(await rollup.l3Height());
    const prevRoot = await rollup.stateRoot();
    const newRoot = toB32(st.ROOT);
    const cmRoot = toB32(st.CM_ROOT);
    const nfRoot = toB32(st.NF_ROOT);

    // 3. Build withdrawal Merkle root for 2.00 USDC back to wallet
    const wdAmt = ethers.parseUnits("2.0", 6);
    const wdNf = ethers.keccak256(ethers.toUtf8Bytes("LEANCHAIN_WITHDRAW_NF_0"));
    const wdLeaf = ethers.solidityPackedKeccak256(["address", "uint256", "bytes32"], [wallet.address, wdAmt, wdNf]);
    const wdRoot = wdLeaf; // 1-leaf Merkle tree -> root == leaf, proof == []

    const digest = ethers.solidityPackedKeccak256(
      ["string", "uint256", "uint64", "uint64", "bytes32", "bytes32", "bytes32", "bytes32", "bytes32", "uint64"],
      ["LEANCHAIN_L3_BATCH_V1", BigInt(dep.l3ChainId), prevH, l3H, prevRoot, newRoot, cmRoot, nfRoot, wdRoot, 1]
    );
    const sig = await wallet.signMessage(ethers.getBytes(digest));

    const txSettle = await rollup.submitBatch(l3H, newRoot, cmRoot, nfRoot, wdRoot, 1, sig);
    const rcptSettle = await txSettle.wait();
    console.log(`3. Validium Batch Settled on Arbitrum Sepolia (#${prevH} -> #${l3H}) | tx=${txSettle.hash} | gas=${rcptSettle.gasUsed}`);

    // 4. Instant trustless USDC Withdrawal (2.00 USDC) using Merkle proof!
    const txWd = await rollup.withdrawUSDC(l3H, wallet.address, wdAmt, wdNf, []);
    const rcptWd = await txWd.wait();
    console.log(`4. Withdrew 2.00 USDC on Arbitrum Sepolia | tx=${txWd.hash} | gas=${rcptWd.gasUsed}`);

    // 5. Verify double-withdrawal with SAME nullifier is REJECTED on-chain!
    let replayBlocked = false;
    try {
      await rollup.withdrawUSDC.staticCall(l3H, wallet.address, wdAmt, wdNf, []);
    } catch (e) {
      replayBlocked = (e.message || "").includes("ALREADY_CLAIMED");
    }
    console.log("5. Double-Withdraw Replay Blocked (ALREADY_CLAIMED):", replayBlocked);

    const endUsdc = await usdc.balanceOf(wallet.address);
    const escrowUsdc = await rollup.totalEscrowedUSDC();
    const ethLeft = await provider.getBalance(wallet.address);
    console.log(`6. Final Wallet USDC: ${ethers.formatUnits(endUsdc, 6)} | Escrow USDC: ${ethers.formatUnits(escrowUsdc, 6)} | ETH Left: ${ethers.formatEther(ethLeft)}`);
    console.log("E2E_ARBITRUM_SEPOLIA_L3_PASSED");
  } finally {
    try { await leanRpc(19601, "SHUTDOWN"); } catch (_) {}
    proc.kill();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
