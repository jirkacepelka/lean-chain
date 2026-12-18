const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");

const RPC_URL = process.env.ARBITRUM_SEPOLIA_RPC || "https://sepolia-rollup.arbitrum.io/rpc";
const PRIVATE_KEY = process.env.DEPLOYER_PRIVATE_KEY || "";
const OFFICIAL_USDC = process.env.USDC_ADDRESS || "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d";
const USE_TEST_USDC = process.env.USE_TEST_USDC === "1";
const TIMELOCK_SEC = Number(process.env.TIMELOCK_SEC || "60"); // 60s testnet, 604800s (7d) mainnet
const L3_CHAIN_ID = BigInt(process.env.L3_CHAIN_ID || "42161401");

async function main() {
  if (!PRIVATE_KEY) {
    console.error("Set DEPLOYER_PRIVATE_KEY=0x... (funded with Arbitrum Sepolia test ETH)");
    process.exit(1);
  }
  const provider = new ethers.JsonRpcProvider(RPC_URL);
  const wallet = new ethers.Wallet(PRIVATE_KEY, provider);
  const net = await provider.getNetwork();
  const bal = await provider.getBalance(wallet.address);

  console.log(`Network: ${net.name} (chainId=${net.chainId})`);
  console.log(`Deployer: ${wallet.address}`);
  console.log(`Balance : ${ethers.formatEther(bal)} ETH`);
  if (bal === 0n) {
    console.error("ERROR: 0 test ETH on Arbitrum Sepolia! Fund this address first.");
    process.exit(1);
  }

  const load = (name) => JSON.parse(fs.readFileSync(path.join(__dirname, "..", "artifacts", `${name}.json`), "utf8"));

  let usdcAddr = OFFICIAL_USDC;
  if (USE_TEST_USDC) {
    console.log("Deploying TestUSDC...");
    const a = load("TestUSDC");
    const c = await new ethers.ContractFactory(a.abi, a.bytecode, wallet).deploy();
    await c.waitForDeployment();
    usdcAddr = await c.getAddress();
    console.log(`TestUSDC deployed: ${usdcAddr}`);
  } else {
    console.log(`Using official Arbitrum Sepolia USDC: ${usdcAddr}`);
  }

  console.log("Deploying LeanChainQuorumVerifier...");
  const vArt = load("LeanChainVerifier".replace("Verifier", "QuorumVerifier"));
  const verifier = await new ethers.ContractFactory(vArt.abi, vArt.bytecode, wallet).deploy(wallet.address, L3_CHAIN_ID);
  await verifier.waitForDeployment();
  const verifierAddr = await verifier.getAddress();
  console.log(`LeanChainQuorumVerifier deployed: ${verifierAddr}`);

  console.log("Deploying LeanChainL3Rollup...");
  const rArt = load("LeanChainL3Rollup");
  const genesisRoot = ethers.keccak256(ethers.toUtf8Bytes("LEANCHAIN_L3_GENESIS_V1"));
  const rollup = await new ethers.ContractFactory(rArt.abi, rArt.bytecode, wallet).deploy(
    usdcAddr,
    verifierAddr,
    wallet.address,
    TIMELOCK_SEC,
    genesisRoot
  );
  await rollup.waitForDeployment();
  const rollupAddr = await rollup.getAddress();
  console.log(`LeanChainL3Rollup deployed: ${rollupAddr}`);

  const deployment = {
    network: "arbitrum-sepolia",
    chainId: Number(net.chainId),
    l3ChainId: Number(L3_CHAIN_ID),
    rpcUrl: RPC_URL,
    deployer: wallet.address,
    usdc: usdcAddr,
    verifier: verifierAddr,
    rollup: rollupAddr,
    timelockDelaySec: TIMELOCK_SEC,
    explorerUrl: `https://sepolia.arbiscan.io/address/${rollupAddr}`,
    deployedAt: new Date().toISOString(),
  };
  const outPath = path.join(__dirname, "..", "deployment.sepolia.json");
  fs.writeFileSync(outPath, JSON.stringify(deployment, null, 2));
  console.log("\n=== DEPLOYMENT SAVED ===");
  console.log(JSON.stringify(deployment, null, 2));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
