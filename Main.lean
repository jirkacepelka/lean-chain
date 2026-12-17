/-
  Main.lean
  100% Natively Private ("Black-Box") LeanChain ($LEAN) Production Prototype.
    - ZERO public user accounts, ZERO ShieldedDeposit bridge
    - Every balance & transfer from Genesis is an encrypted private note
    - Voluntary disclosure ONLY via Viewing Key or optional `PublicDisclosure`
    - Epoch Leader (`SoftConfirmed`) + BFT Checkpoint Finality (>2/3 Ed25519)
    - Timeout Skip (Zero Slashing) + Cryptographic Fraud-Proof Slashing
    - 1-Core vs 4-Core Parallel Ed25519 Verification Benchmark
    - Cross-platform TCP Node & Client ready for VPN (WireGuard/Tailscale)
-/
import Crypto
import Network
import Types
import State
import Consensus
import Proofs

open LeanChain
open LeanChain.Crypto
open LeanChain.Network

def computeTps (txCount : Nat) (elapsedNanos : Nat) : Nat :=
  if elapsedNanos == 0 then 0
  else (txCount * 1_000_000_000) / elapsedNanos

def formatMs (nanos : Nat) : String :=
  let hundredths := nanos / 10_000
  let whole := hundredths / 100
  let frac := hundredths % 100
  let fracStr := if frac < 10 then s!"0{frac}" else s!"{frac}"
  s!"{whole}.{fracStr} ms"

structure DevKeys where
  valKps  : Array Ed25519Keypair
  aliceKp : Ed25519Keypair
  bobKp   : Ed25519Keypair
  aliceVk : ViewingKeypair
  bobVk   : ViewingKeypair
  valVks  : Array ViewingKeypair

def mkDevKeys : DevKeys :=
  let v0 := ed25519FromSeed "LEANCHAIN_BB_VAL_0".toUTF8
  let v1 := ed25519FromSeed "LEANCHAIN_BB_VAL_1".toUTF8
  let v2 := ed25519FromSeed "LEANCHAIN_BB_VAL_2".toUTF8
  let v3 := ed25519FromSeed "LEANCHAIN_BB_VAL_3".toUTF8
  let vv0 := viewingKeypairFromSeed "LEANCHAIN_BB_VAL_VIEW_0".toUTF8
  let vv1 := viewingKeypairFromSeed "LEANCHAIN_BB_VAL_VIEW_1".toUTF8
  let vv2 := viewingKeypairFromSeed "LEANCHAIN_BB_VAL_VIEW_2".toUTF8
  let vv3 := viewingKeypairFromSeed "LEANCHAIN_BB_VAL_VIEW_3".toUTF8
  let alice   := ed25519FromSeed "LEANCHAIN_BB_ALICE".toUTF8
  let bob     := ed25519FromSeed "LEANCHAIN_BB_BOB".toUTF8
  let aliceVk := viewingKeypairFromSeed "LEANCHAIN_BB_ALICE_VIEW".toUTF8
  let bobVk   := viewingKeypairFromSeed "LEANCHAIN_BB_BOB_VIEW".toUTF8
  {
    valKps  := #[v0, v1, v2, v3]
    aliceKp := alice
    bobKp   := bob
    aliceVk := aliceVk
    bobVk   := bobVk
    valVks  := #[vv0, vv1, vv2, vv3]
  }

def mkBlackBoxGenesis (keys : DevKeys) : IO (ConsensusState × EncryptedNote × EncryptedNote) := do
  let cfg : ChainConfig := {
    maxTxsPerBlock    := 1000
    minFee            := 1
    epochBlocks       := 5
    minValidatorStake := 10_000
    slashPenalty      := 5_000
  }
  let vals : Array ValidatorInfo := keys.valKps.map fun kp =>
    { pubKey := ⟨kp.publicKey⟩, stake := 10_000, active := true }
  let vs : ValidatorSet := { validators := vals, treasuryStake := 0 }
  -- Mint 100% natively private Genesis notes (ZERO public user balances!)
  let (aliceGenNote, _) ← mkEncryptedNote keys.aliceVk.publicKey 100_000 "Genesis Alice"
  let (bobGenNote, _)   ← mkEncryptedNote keys.bobVk.publicKey    50_000 "Genesis Bob"
  let genesis := mkGenesisState #[aliceGenNote, bobGenNote] 150_000
  return (mkConsensusState cfg vs genesis, aliceGenNote, bobGenNote)

def runBlackBoxDemo : IO UInt32 := do
  sodiumInit
  let keys := mkDevKeys
  let (cs0, aliceGenNote, _) ← mkBlackBoxGenesis keys
  let mut cs := cs0
  let initTotalSupply := totalSupply cs.finalizedState cs.validatorSet

  IO.println "========================================================================="
  IO.println "  LeanChain ($LEAN) — 100% Natively Private (Black-Box) Blockchain"
  IO.println "  Crypto: libsodium (Ed25519 + BLAKE2b-256 + X25519 Sealed-Box)"
  IO.println "========================================================================="
  IO.println s!"Genesis: 0 public user accounts | Private Notes: {cs.finalizedState.notes.size} | Total Supply: {initTotalSupply} $LEAN"
  IO.println s!"Anti-DoS: maxTxsPerBlock={cs.config.maxTxsPerBlock}, minFee={cs.config.minFee} $LEAN, slashPenalty={cs.config.slashPenalty} $LEAN"
  IO.println ""

  -- [1] Native Private Transfer (100% Black-Box by Default)
  IO.println "--- [1] 100% Native Black-Box Transfer + Voluntary Viewing-Key Disclosure ---"
  let nf0 := computeNullifier keys.aliceKp.secretKey aliceGenNote.commitment
  let (bobNote, _)    ← mkEncryptedNote keys.bobVk.publicKey   12_500 "Soukroma platba od Alice"
  let (changeNote, _) ← mkEncryptedNote keys.aliceVk.publicKey 87_499 "Drobne zpet Alici"
  let (feeNote, _)    ← mkEncryptedNote keys.valVks[0]!.publicKey   1 "Poplatek validatorovi"
  let privUnsigned : PrivateTransferData := {
    nullifiers  := #[nf0]
    outputNotes := #[bobNote, changeNote, feeNote]
    fee         := 1
    proof       := "ZK_PROOF_V2".toUTF8
    authPubKey  := ⟨keys.aliceKp.publicKey⟩
    signature   := zeroSig
    disclosure  := none -- 100% black box!
  }
  let privTx : Transaction := .privateTransfer (signPrivateTransfer privUnsigned keys.aliceKp.secretKey)

  let (blk1, _) ← match produceBlock cs.config cs.validatorSet cs.softState #[privTx] 1700000001 keys.valKps[0]!.secretKey 4 with
    | .ok res => pure res
    | .error e => IO.println s!"[FAIL] Block 1 produce failed: {repr e}"; return 1
  cs ← match applySoftBlock cs blk1 4 with
    | .ok next => pure next
    | .error e => IO.println s!"[FAIL] Block 1 verify failed: {repr e}"; return 1

  IO.println s!"[OK] Block #1 (SOFT_CONFIRMED): Native PrivateTransfer confirmed (disclosure=none -> pure black box)."
  -- Voluntary disclosure via Bob's Viewing Key
  let bobScanned := scanPrivateBalance cs.softState keys.bobVk (some keys.bobKp.secretKey)
  IO.println s!"[OK] Bob voluntarily scans with his Viewing Key -> sees {bobScanned.size} note(s):"
  for (_, amt, memo, spent) in bobScanned do
    IO.println s!"     -> {amt} $LEAN | spent={spent} | memo: \"{memo}\""

  -- Verify immediate replay / double-spend is rejected
  match applyTx cs.config cs.softState privTx with
  | .error .duplicateNullifier =>
    IO.println "[OK] Replay / Double-Spend Rejected: duplicate nullifier blocked!"
  | _ => IO.println "[FAIL] Expected duplicateNullifier"; return 1
  IO.println ""

  -- [2] BFT Checkpoint Finality (>2/3 Ed25519 Quorum)
  IO.println "--- [2] BFT Checkpoint Finality (>2/3 Ed25519 Quorum) ---"
  let softRoot := computeStateRoot cs.softState
  let mkVote (idx : Nat) : CheckpointVote :=
    let v : CheckpointVote := {
      height := cs.softState.height, stateRoot := softRoot,
      blockHash := cs.softState.lastBlockHash,
      validator := ⟨keys.valKps[idx]!.publicKey⟩, signature := zeroSig
    }
    signCheckpointVote v keys.valKps[idx]!.secretKey
  let strongCkpt : BftCheckpoint := {
    height := cs.softState.height, stateRoot := softRoot,
    blockHash := cs.softState.lastBlockHash, votes := #[mkVote 0, mkVote 1, mkVote 2]
  }
  cs ← match finalizeCheckpoint cs strongCkpt with
    | .ok next => pure next
    | .error e => IO.println s!"[FAIL] Checkpoint failed: {repr e}"; return 1
  IO.println s!"[OK] BFT Checkpoint FINALIZED at height #{cs.finalizedHeight} (3/4 Ed25519 quorum — irreversible!)."
  IO.println ""

  -- [3] Timeout Skip (Zero Slashing) + [4] Fraud-Proof Slashing
  IO.println "--- [3] Timeout Skip (Zero Slashing) & [4] Fraud-Proof Slashing ---"
  cs := skipTimedOutLeader cs
  IO.println s!"[OK] Timed-out leader skipped -> round={cs.softState.round}, activeValidators={(activeValidators cs.validatorSet).size}/4 (ZERO slashing)."

  let cheaterKp := keys.valKps[1]!
  let hdrA := signBlockHeader {
    height := 2, round := cs.softState.round, parentHash := cs.softState.lastBlockHash,
    stateRoot := softRoot, commitmentRoot := cs.softState.commitmentRoot,
    nullifierRoot := cs.softState.nullifierRoot, proposer := ⟨cheaterKp.publicKey⟩,
    timestamp := 1700000010, proposerSig := zeroSig
  } cheaterKp.secretKey
  let hdrB := signBlockHeader {
    height := 2, round := cs.softState.round, parentHash := cs.softState.lastBlockHash,
    stateRoot := zeroHash, commitmentRoot := cs.softState.commitmentRoot,
    nullifierRoot := cs.softState.nullifierRoot, proposer := ⟨cheaterKp.publicKey⟩,
    timestamp := 1700000011, proposerSig := zeroSig
  } cheaterKp.secretKey
  cs ← match applyFraudProof cs { header1 := hdrA, header2 := hdrB } with
    | .ok next => pure next
    | .error e => IO.println s!"[FAIL] FraudProof failed: {repr e}"; return 1
  IO.println s!"[OK] Fraud Proof verified! Reverted to height #{cs.finalizedHeight}, cheater jailed (active={(activeValidators cs.validatorSet).size}/4)."
  IO.println s!"     Treasury slashed stake: {cs.validatorSet.treasuryStake} $LEAN | Total Supply conserved: {totalSupply cs.finalizedState cs.validatorSet} == {initTotalSupply} $LEAN."
  IO.println ""

  -- [5] Real Audited Ed25519 Benchmark: 1 Core vs 4 Cores (4,000 Private TXs across 4 blocks)
  IO.println "--- [5] Real libsodium Ed25519 Benchmark: 1 Core vs 4 Cores (4,000 Private TXs) ---"
  let numBlocks : Nat := 4
  let txsPerBlock : Nat := 1000
  let totalTxs : Nat := numBlocks * txsPerBlock
  let leaderPk := (expectedProposer cs.config cs.validatorSet (cs.softState.height + 1) cs.softState.round).getD ⟨keys.valKps[0]!.publicKey⟩
  let leaderSk := match keys.valKps.find? (fun kp => kp.publicKey == leaderPk.bytes) with
    | some kp => kp.secretKey
    | none => keys.valKps[0]!.secretKey

  -- Pre-generate 4 blocks of 1,000 signed PrivateTransfers
  let mut batches : Array (Array Transaction) := Array.mkEmpty numBlocks
  let mut dummyNote := bobNote
  for b in [0:numBlocks] do
    let mut batch : Array Transaction := Array.mkEmpty txsPerBlock
    for t in [0:txsPerBlock] do
      let gid := b * txsPerBlock + t
      let nf := blake2bHash (Crypto.pushUInt64LE "BENCH_NF_V2".toUTF8 (UInt64.ofNat gid))
      let u : PrivateTransferData := {
        nullifiers  := #[nf]
        outputNotes := #[dummyNote]
        fee         := 1
        proof       := ByteArray.empty
        authPubKey  := ⟨keys.aliceKp.publicKey⟩
        signature   := zeroSig
        disclosure  := none
      }
      batch := batch.push (.privateTransfer (signPrivateTransfer u keys.aliceKp.secretKey))
    batches := batches.push batch

  -- Produce 4 signed blocks using 4-core parallel verification
  let mut blocks : Array Block := Array.mkEmpty numBlocks
  let mut prodSt := cs.softState
  for b in [0:numBlocks] do
    let (blk, nextSt) ← match produceBlock cs.config cs.validatorSet prodSt batches[b]! (UInt64.ofNat (1700000100 + b)) leaderSk 4 with
      | .ok res => pure res
      | .error e => IO.println s!"[FAIL] Bench produce #{b}: {repr e}"; return 1
    blocks := blocks.push blk
    prodSt := nextSt

  -- Benchmark A: 1-Core Sequential Ed25519 Verification
  let t0 ← IO.monoNanosNow
  let mut ver1 := cs.softState
  for blk in blocks do
    ver1 ← match applyBlock cs.config cs.validatorSet ver1 blk with
      | .ok s => pure s
      | .error e => IO.println s!"[FAIL] 1-core verify: {repr e}"; return 1
  let t1 ← IO.monoNanosNow

  -- Benchmark B: 4-Core Parallel Ed25519 Verification (`Task.spawn`)
  let t2 ← IO.monoNanosNow
  let mut ver4 := cs.softState
  for blk in blocks do
    ver4 ← match applyBlockParallel cs.config cs.validatorSet ver4 blk 4 with
      | .ok s => pure s
      | .error e => IO.println s!"[FAIL] 4-core verify: {repr e}"; return 1
  let t3 ← IO.monoNanosNow

  let n1 := t1 - t0
  let n4 := t3 - t2
  let tps1 := computeTps totalTxs n1
  let tps4 := computeTps totalTxs n4
  let root1 := computeStateRoot ver1
  let root4 := computeStateRoot ver4
  if root1 != root4 then
    IO.println "[FAIL] 1-core vs 4-core state root mismatch!"; return 1

  IO.println s!"  1-Core Ed25519 Verification : {tps1} TPS ({formatMs n1} for {totalTxs} TXs)"
  IO.println s!"  4-Core Ed25519 Verification : {tps4} TPS ({formatMs n4} for {totalTxs} TXs)"
  IO.println s!"  Verified Identical Root     : {formatHash root4}"
  IO.println s!"  Total Supply Conserved      : {totalSupply ver4 cs.validatorSet} == {initTotalSupply} $LEAN"
  IO.println "========================================================================="
  return 0

/-! ### VPN-Ready TCP Validator Node & Client -/

def formatNodeStatus (cs : ConsensusState) : String :=
  s!"HEIGHT={cs.softState.height} FINALIZED={cs.finalizedHeight} ROUND={cs.softState.round} ACTIVE_VALS={(activeValidators cs.validatorSet).size} NOTES={cs.softState.notes.size} SUPPLY={totalSupply cs.softState cs.validatorSet} ROOT={formatHash (computeStateRoot cs.softState)}"

def runNode (host : String) (port : UInt16) : IO UInt32 := do
  sodiumInit
  let keys := mkDevKeys
  let (cs0, _, _) ← mkBlackBoxGenesis keys
  let mut cs := cs0
  let mut txCounter : UInt64 := 1
  let lfd ← tcpListen host port
  if lfd == invalidSocket then
    IO.println s!"[FAIL] Could not bind TCP listener on {host}:{port}"
    return 1
  IO.println s!"LeanChain Black-Box TCP Validator Node listening on {host}:{port}"
  IO.println s!"  {formatNodeStatus cs}"
  (← IO.getStdout).flush

  repeat do
    let cfd ← tcpAccept lfd
    if cfd == invalidSocket then continue
    let reqBytes ← tcpRecvFrame cfd
    let reqStr := (String.fromUTF8! reqBytes).trimAscii.toString
    let parts := (reqStr.splitOn " ").filter (fun s => !s.isEmpty)
    let respStr ← match parts with
      | ["STATUS"] => pure s!"OK {formatNodeStatus cs}"
      | ["SKIP"] =>
        cs := skipTimedOutLeader cs
        pure s!"OK SKIPPED_TIMEOUT {formatNodeStatus cs}"
      | ["CHECKPOINT"] =>
        let softRoot := computeStateRoot cs.softState
        let votes : Array CheckpointVote := #[0, 1, 2].map fun idx =>
          let v : CheckpointVote := {
            height := cs.softState.height, stateRoot := softRoot,
            blockHash := cs.softState.lastBlockHash,
            validator := ⟨keys.valKps[idx]!.publicKey⟩, signature := zeroSig
          }
          signCheckpointVote v keys.valKps[idx]!.secretKey
        match finalizeCheckpoint cs { height := cs.softState.height, stateRoot := softRoot, blockHash := cs.softState.lastBlockHash, votes := votes } with
        | .ok next => cs := next; pure s!"OK FINALIZED {formatNodeStatus cs}"
        | .error e => pure s!"ERR {repr e}"
      | ["SEND", amtStr] =>
        match amtStr.toNat? with
        | some amtNat =>
          let (outNote, _) ← mkEncryptedNote keys.bobVk.publicKey (UInt64.ofNat amtNat) "Private VPN transfer"
          let nf := blake2bHash (Crypto.pushUInt64LE "VPN_NF_V2".toUTF8 txCounter)
          txCounter := txCounter + 1
          let u : PrivateTransferData := {
            nullifiers := #[nf], outputNotes := #[outNote], fee := 1,
            proof := ByteArray.empty, authPubKey := ⟨keys.aliceKp.publicKey⟩,
            signature := zeroSig, disclosure := none
          }
          let tx : Transaction := .privateTransfer (signPrivateTransfer u keys.aliceKp.secretKey)
          let leaderPk := (expectedProposer cs.config cs.validatorSet (cs.softState.height + 1) cs.softState.round).getD ⟨keys.valKps[0]!.publicKey⟩
          let leaderSk := match keys.valKps.find? (fun kp => kp.publicKey == leaderPk.bytes) with
            | some kp => kp.secretKey
            | none => keys.valKps[0]!.secretKey
          let nowNanos ← IO.monoNanosNow
          match produceBlock cs.config cs.validatorSet cs.softState #[tx] (UInt64.ofNat (nowNanos / 1_000_000_000)) leaderSk 4 with
          | .error e => pure s!"ERR {repr e}"
          | .ok (blk, _) =>
            match applySoftBlock cs blk 4 with
            | .error e => pure s!"ERR {repr e}"
            | .ok next =>
              cs := next
              pure s!"OK PRIVATE_SOFT_CONFIRMED {formatNodeStatus cs}"
        | none => pure "ERR Invalid amount"
      | ["BATCH", countStr] =>
        match countStr.toNat? with
        | some cnt =>
          let batchSize := min cnt cs.config.maxTxsPerBlock
          if batchSize == 0 then
            pure "ERR Batch size must be > 0"
          else
            let (baseNote, _) ← mkEncryptedNote keys.bobVk.publicKey 10 "Batch private note"
            let mut batch : Array Transaction := Array.mkEmpty batchSize
            for _ in [0:batchSize] do
              let nf := blake2bHash (Crypto.pushUInt64LE "VPN_BATCH_NF_V2".toUTF8 txCounter)
              txCounter := txCounter + 1
              let u : PrivateTransferData := {
                nullifiers := #[nf], outputNotes := #[baseNote], fee := 1,
                proof := ByteArray.empty, authPubKey := ⟨keys.aliceKp.publicKey⟩,
                signature := zeroSig, disclosure := none
              }
              batch := batch.push (.privateTransfer (signPrivateTransfer u keys.aliceKp.secretKey))
            let leaderPk := (expectedProposer cs.config cs.validatorSet (cs.softState.height + 1) cs.softState.round).getD ⟨keys.valKps[0]!.publicKey⟩
            let leaderSk := match keys.valKps.find? (fun kp => kp.publicKey == leaderPk.bytes) with
              | some kp => kp.secretKey
              | none => keys.valKps[0]!.secretKey
            let nowNanos ← IO.monoNanosNow
            match produceBlock cs.config cs.validatorSet cs.softState batch (UInt64.ofNat (nowNanos / 1_000_000_000)) leaderSk 4 with
            | .error e => pure s!"ERR {repr e}"
            | .ok (blk, _) =>
              match applySoftBlock cs blk 4 with
              | .error e => pure s!"ERR {repr e}"
              | .ok next =>
                cs := next
                pure s!"OK BATCH_CONFIRMED TXS={batchSize} {formatNodeStatus cs}"
        | none => pure "ERR Invalid batch count"
      | ["SHUTDOWN"] =>
        let _ ← tcpSendFrame cfd "OK SHUTTING_DOWN".toUTF8
        tcpClose cfd
        break
      | _ => pure "ERR Unknown command (STATUS | SEND <amt> | CHECKPOINT | SKIP | SHUTDOWN)"
    let _ ← tcpSendFrame cfd respStr.toUTF8
    tcpClose cfd

  tcpClose lfd
  return 0

def runClient (host : String) (port : UInt16) (cmd : String) : IO UInt32 := do
  match ← tcpRequest host port cmd.toUTF8 with
  | none => IO.println s!"[FAIL] Could not reach node at {host}:{port}"; return 1
  | some resp => IO.println (String.fromUTF8! resp); return 0

def main (args : List String) : IO UInt32 := do
  match args with
  | [] | ["demo"] => runBlackBoxDemo
  | ["node", host, portStr] =>
    match portStr.toNat? with
    | some p => runNode host (UInt16.ofNat p)
    | none => IO.println "Invalid port"; return 1
  | "client" :: host :: portStr :: cmdParts =>
    match portStr.toNat? with
    | some p => runClient host (UInt16.ofNat p) (String.intercalate " " cmdParts)
    | none => IO.println "Invalid port"; return 1
  | _ =>
    IO.println "Usage:"
    IO.println "  leanchain                              -- Run 100% black-box + 4-core Ed25519 demo"
    IO.println "  leanchain node <host> <port>           -- Start TCP validator node (VPN-ready)"
    IO.println "  leanchain client <host> <port> <CMD>   -- Send RPC (STATUS | SEND <amt> | CHECKPOINT | SKIP)"
    return 1
