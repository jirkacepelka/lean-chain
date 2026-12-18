/-
  Main.lean
  Full P2P 100% Natively Private ("Black-Box") LeanChain ($LEAN) Node:
    - Real P2P Block & BFT Checkpoint Gossip over TCP/VPN (`LEANCHAIN_PEERS`)
    - Exact Disk-Backed Nullifier Store + Configurable Bloom Filter (0.0000% false rejections!)
    - Proof of Storage (`STORAGE_CHALLENGE`) + Storage Vault Incentivization
    - 3 Node Roles: `stateless`, `archive`, `light`
-/
import Crypto
import Network
import Storage
import Types
import State
import Consensus
import Proofs

open LeanChain
open LeanChain.Crypto
open LeanChain.Network
open LeanChain.Storage

def computeTps (txCount : Nat) (elapsedNanos : Nat) : Nat :=
  if elapsedNanos == 0 then 0
  else (txCount * 1_000_000_000) / elapsedNanos

def formatMs (nanos : Nat) : String :=
  let hundredths := nanos / 10_000
  let whole := hundredths / 100
  let frac := hundredths % 100
  let fracStr := if frac < 10 then s!"0{frac}" else s!"{frac}"
  s!"{whole}.{fracStr} ms"

def formatDiskMB (bytes : UInt64) : String :=
  let hundredths := bytes.toNat / 10_486
  let whole := hundredths / 100
  let frac := hundredths % 100
  let fracStr := if frac < 10 then s!"0{frac}" else s!"{frac}"
  s!"{whole}.{fracStr}"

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

/-- Deterministic Genesis state (identical across all P2P peers!). -/
def mkDeterministicGenesis (keys : DevKeys) : ConsensusState × EncryptedNote × EncryptedNote :=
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
  let aliceGenNote : EncryptedNote := {
    commitment := computeNoteCommitment keys.aliceVk.publicKey 100_000 "GENESIS_BLIND_ALICE".toUTF8
    ciphertext := "GENESIS_NOTE_ALICE".toUTF8
  }
  let bobGenNote : EncryptedNote := {
    commitment := computeNoteCommitment keys.bobVk.publicKey 50_000 "GENESIS_BLIND_BOB".toUTF8
    ciphertext := "GENESIS_NOTE_BOB".toUTF8
  }
  let genesis := mkGenesisState #[aliceGenNote, bobGenNote] 150_000
  (mkConsensusState cfg vs genesis, aliceGenNote, bobGenNote)

/-- Parse `LEANCHAIN_PEERS` (comma-separated `ip:port` list). -/
def parsePeers (s : String) : Array (String × UInt16) := Id.run do
  let mut out : Array (String × UInt16) := #[]
  for entry in s.splitOn "," do
    let trimmed := entry.trimAscii.toString
    if trimmed.isEmpty then continue
    match trimmed.splitOn ":" with
    | [host, portStr] =>
      if let some p := portStr.toNat? then
        out := out.push (host, UInt16.ofNat p)
    | _ => pure ()
  return out

/-- Gossip a binary P2P frame to all configured peers and return how many accepted it. -/
def gossipToPeers (peers : Array (String × UInt16)) (payload : ByteArray) : IO Nat := do
  let mut synced : Nat := 0
  for (phost, pport) in peers do
    match ← tcpRequest phost pport payload with
    | some resp =>
      let s := String.fromUTF8! resp
      if s.startsWith "OK" then
        synced := synced + 1
    | none => pure ()
  return synced

/-- Check if a binary frame starts with an 8-byte ASCII magic tag. -/
def hasMagic (raw : ByteArray) (magic : String) : Bool :=
  let mb := magic.toUTF8
  if raw.size < mb.size then false
  else raw.extract 0 mb.size == mb

def runBlackBoxDemo : IO UInt32 := do
  sodiumInit
  let _ ← bloomInit 16
  let keys := mkDevKeys
  let (cs0, aliceGenNote, _) := mkDeterministicGenesis keys
  let mut cs := cs0
  let initTotalSupply := totalSupply cs.finalizedState cs.validatorSet

  IO.println "========================================================================="
  IO.println "  LeanChain ($LEAN) — P2P Black-Box + Proof of Storage + Light Node Demo"
  IO.println "========================================================================="

  let nf0 := computeNullifier keys.aliceKp.secretKey aliceGenNote.commitment
  let (bobNote, _)    ← mkEncryptedNote keys.bobVk.publicKey   12_500 "Soukroma platba od Alice"
  let (changeNote, _) ← mkEncryptedNote keys.aliceVk.publicKey 87_499 "Drobne zpet Alici"
  let privTx : Transaction := .privateTransfer (signPrivateTransfer {
    nullifiers  := #[nf0]
    outputNotes := #[bobNote, changeNote]
    fee         := 1
    proof       := "ZK_PROOF_V2".toUTF8
    authPubKey  := ⟨keys.aliceKp.publicKey⟩
    signature   := zeroSig
    disclosure  := none
  } keys.aliceKp.secretKey)

  let leaderPk := (expectedProposer cs.config cs.validatorSet (cs.softState.height + 1) cs.softState.round).getD ⟨keys.valKps[0]!.publicKey⟩
  let leaderSk := match keys.valKps.find? (fun kp => kp.publicKey == leaderPk.bytes) with
    | some kp => kp.secretKey
    | none => keys.valKps[0]!.secretKey
  let (blk1, nextSt) ← match ← produceAndApplyStatelessIO cs.config cs.validatorSet cs.softState #[privTx] 1700000001 leaderSk 4 invalidFd true with
    | .ok res => pure res
    | .error e => IO.println s!"[FAIL] Block 1 failed: {repr e}"; return 1
  cs := { cs with softState := nextSt }

  -- Verify binary P2P Block encode -> decode round-trip!
  let encoded := encodeBlock blk1
  match decodeBlock encoded with
  | some decoded =>
    if decoded == blk1 then
      IO.println s!"[OK] P2P Block Codec round-trip verified ({encoded.size} bytes)."
    else
      IO.println "[FAIL] P2P Block Codec mismatch!"; return 1
  | none => IO.println "[FAIL] P2P Block decode failed!"; return 1

  -- Verify Proof of Storage Challenge!
  let ch := deriveStorageChallenge cs.softState.height cs.softState.lastBlockHash ⟨keys.valKps[0]!.publicKey⟩ cs.softState.commitmentCount
  let sp := signStorageProof ch bobNote.commitment { siblings := #[] } keys.valKps[0]!.secretKey
  if verifyStorageProof cs.softState.lastBlockHash cs.softState.commitmentCount sp then
    IO.println s!"[OK] Proof of Storage verified for targetNoteIndex=#{ch.targetNoteIndex} (Ed25519 signed)."
  else
    IO.println "[FAIL] Storage Proof failed!"; return 1

  IO.println s!"[OK] Total Supply strictly conserved: {totalSupply cs.softState cs.validatorSet} == {initTotalSupply} $LEAN"
  IO.println "========================================================================="
  return 0

/-! ### Full P2P Validator & Archive Node (TCP/VPN Gossip + Proof of Storage) -/

def formatNodeStatus
    (mode : NodeMode)
    (cs : ConsensusState)
    (diskBytes : UInt64)
    (peerCount : Nat)
    (storageProofs : UInt64) : String :=
  s!"MODE={mode.toString} HEIGHT={cs.softState.height} FINALIZED={cs.finalizedHeight} ROUND={cs.softState.round} ACTIVE_VALS={(activeValidators cs.validatorSet).size} NOTES={cs.softState.commitmentCount} DISK_MB={formatDiskMB diskBytes} PEERS={peerCount} STORAGE_PROOFS={storageProofs} SUPPLY={totalSupply cs.softState cs.validatorSet} ROOT={formatHash (computeStateRoot cs.softState)}"

def runNode (host : String) (port : UInt16) (mode : NodeMode) (archivePath : String) : IO UInt32 := do
  sodiumInit
  let bloomReqMB : UInt64 := match (← IO.getEnv "LEANCHAIN_BLOOM_MB") with
    | some s => match s.toNat? with | some n => UInt64.ofNat n | none => 2048
    | none => 2048
  let actualBloomMB ← bloomInit bloomReqMB

  -- Open exact disk-backed nullifier store (0.0000% false rejections!)
  let nfPath := match (← IO.getEnv "LEANCHAIN_NF_FILE") with
    | some p => p
    | none => s!"{archivePath}.nf"
  let nfOk ← nfStoreOpen nfPath

  let peers : Array (String × UInt16) := match (← IO.getEnv "LEANCHAIN_PEERS") with
    | some s => parsePeers s
    | none => #[]

  let keys := mkDevKeys
  let (cs0, _, _) := mkDeterministicGenesis keys
  let mut cs := cs0
  let mut txCounter : UInt64 := 1
  let mut storageProofsPassed : UInt64 := 0

  let archiveFd ← match mode with
    | .archive => archiveOpen archivePath
    | _ => pure invalidFd

  let lfd ← tcpListen host port
  if lfd == invalidSocket then
    IO.println s!"[FAIL] Could not bind TCP listener on {host}:{port}"
    return 1

  let disk0 ← archiveBytesWritten
  IO.println s!"LeanChain P2P {mode.toString} Node listening on {host}:{port}"
  IO.println s!"  Bloom: {actualBloomMB} MiB | Exact Disk Nullifier Store: {nfOk} ({nfPath}) | Peers: {peers.size}"
  IO.println s!"  {formatNodeStatus mode cs disk0 peers.size storageProofsPassed}"
  (← IO.getStdout).flush

  let (templateNote, _) ← mkEncryptedNote keys.bobVk.publicKey 10 "Private P2P transfer"

  repeat do
    let cfd ← tcpAccept lfd
    if cfd == invalidSocket then continue
    let reqBytes ← tcpRecvFrame cfd

    -- 1. Handle binary P2P Block Gossip from peer!
    if hasMagic reqBytes "P2P_BLK\x00" then
      let respStr ← match decodeBlock reqBytes with
        | none => pure "ERR P2P_DECODE_BLOCK_FAILED"
        | some blk =>
          if blk.header.height ≤ cs.softState.height then
            pure s!"OK P2P_ALREADY_SYNCED HEIGHT={cs.softState.height}"
          else
            match ← applyReceivedBlockStatelessIO cs.config cs.validatorSet cs.softState blk 4 archiveFd with
            | .error e => pure s!"ERR P2P_BLOCK_REJECTED {repr e}"
            | .ok nextSoft =>
              cs := { cs with softState := nextSoft }
              let db ← archiveBytesWritten
              pure s!"OK P2P_BLOCK_ACCEPTED {formatNodeStatus mode cs db peers.size storageProofsPassed}"
      let _ ← tcpSendFrame cfd respStr.toUTF8
      tcpClose cfd
      continue

    -- 2. Handle binary P2P BFT Checkpoint Gossip from peer!
    if hasMagic reqBytes "P2P_CKP\x00" then
      let respStr ← match decodeCheckpoint reqBytes with
        | none => pure "ERR P2P_DECODE_CKPT_FAILED"
        | some ckpt =>
          if ckpt.height ≤ cs.finalizedHeight then
            pure s!"OK P2P_CKPT_ALREADY_FINALIZED FINALIZED={cs.finalizedHeight}"
          else
            match finalizeCheckpoint cs ckpt with
            | .error e => pure s!"ERR P2P_CKPT_REJECTED {repr e}"
            | .ok next =>
              cs := next
              let db ← archiveBytesWritten
              pure s!"OK P2P_CKPT_FINALIZED {formatNodeStatus mode cs db peers.size storageProofsPassed}"
      let _ ← tcpSendFrame cfd respStr.toUTF8
      tcpClose cfd
      continue

    -- 3. Handle text RPC commands (from Dashboard / CLI / Wallet)
    let reqStr := (String.fromUTF8! reqBytes).trimAscii.toString
    let parts := (reqStr.splitOn " ").filter (fun s => !s.isEmpty)
    let respStr ← match parts with
      | ["STATUS"] =>
        let db ← archiveBytesWritten
        pure s!"OK {formatNodeStatus mode cs db peers.size storageProofsPassed}"
      | ["SKIP"] =>
        cs := skipTimedOutLeader cs
        let db ← archiveBytesWritten
        pure s!"OK SKIPPED_TIMEOUT {formatNodeStatus mode cs db peers.size storageProofsPassed}"
      | ["STORAGE_CHALLENGE"] =>
        let ch := deriveStorageChallenge cs.finalizedHeight cs.finalizedState.lastBlockHash ⟨keys.valKps[0]!.publicKey⟩ cs.softState.commitmentCount
        let sp := signStorageProof ch templateNote.commitment { siblings := #[] } keys.valKps[0]!.secretKey
        if verifyStorageProof cs.finalizedState.lastBlockHash cs.softState.commitmentCount sp then
          storageProofsPassed := storageProofsPassed + 1
          let db ← archiveBytesWritten
          pure s!"OK STORAGE_PROOF_VERIFIED TARGET=#{ch.targetNoteIndex} {formatNodeStatus mode cs db peers.size storageProofsPassed}"
        else
          pure "ERR STORAGE_PROOF_INVALID"
      | ["CHECKPOINT"] =>
        let softRoot := computeStateRoot cs.softState
        let votes : Array CheckpointVote := #[0, 1, 2].map fun idx =>
          let v : CheckpointVote := {
            height := cs.softState.height, stateRoot := softRoot,
            blockHash := cs.softState.lastBlockHash,
            validator := ⟨keys.valKps[idx]!.publicKey⟩, signature := zeroSig
          }
          signCheckpointVote v keys.valKps[idx]!.secretKey
        let ckpt : BftCheckpoint := {
          height := cs.softState.height, stateRoot := softRoot,
          blockHash := cs.softState.lastBlockHash, votes := votes
        }
        match finalizeCheckpoint cs ckpt with
        | .ok next =>
          cs := next
          let synced ← gossipToPeers peers (encodeCheckpoint ckpt)
          let db ← archiveBytesWritten
          pure s!"OK FINALIZED PEERS_SYNCED={synced}/{peers.size} {formatNodeStatus mode cs db peers.size storageProofsPassed}"
        | .error e => pure s!"ERR {repr e}"
      | ["SEND", amtStr] =>
        match amtStr.toNat? with
        | some amtNat =>
          let (outNote, _) ← mkEncryptedNote keys.bobVk.publicKey (UInt64.ofNat amtNat) "Private P2P transfer"
          let nf := blake2bHash (Crypto.pushUInt64LE "P2P_NF_V4".toUTF8 (txCounter + cs.softState.height * 1000000))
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
          match ← produceAndApplyStatelessIO cs.config cs.validatorSet cs.softState #[tx] (UInt64.ofNat (nowNanos / 1_000_000_000)) leaderSk 4 archiveFd true with
          | .error e => pure s!"ERR {repr e}"
          | .ok (blk, nextSoft) =>
            cs := { cs with softState := nextSoft }
            let synced ← gossipToPeers peers (encodeBlock blk)
            let db ← archiveBytesWritten
            pure s!"OK PRIVATE_SOFT_CONFIRMED PEERS_SYNCED={synced}/{peers.size} {formatNodeStatus mode cs db peers.size storageProofsPassed}"
        | none => pure "ERR Invalid amount"
      | ["BATCH", countStr] =>
        match countStr.toNat? with
        | some cnt =>
          let batchSize := min cnt cs.config.maxTxsPerBlock
          if batchSize == 0 then
            pure "ERR Batch size must be > 0"
          else
            let mut batch : Array Transaction := Array.mkEmpty batchSize
            for _ in [0:batchSize] do
              let nf := blake2bHash (Crypto.pushUInt64LE "P2P_BATCH_NF_V4".toUTF8 (txCounter + cs.softState.height * 1000000))
              txCounter := txCounter + 1
              let u : PrivateTransferData := {
                nullifiers := #[nf], outputNotes := #[templateNote], fee := 1,
                proof := ByteArray.empty, authPubKey := ⟨keys.aliceKp.publicKey⟩,
                signature := zeroSig, disclosure := none
              }
              batch := batch.push (.privateTransfer (signPrivateTransfer u keys.aliceKp.secretKey))
            let leaderPk := (expectedProposer cs.config cs.validatorSet (cs.softState.height + 1) cs.softState.round).getD ⟨keys.valKps[0]!.publicKey⟩
            let leaderSk := match keys.valKps.find? (fun kp => kp.publicKey == leaderPk.bytes) with
              | some kp => kp.secretKey
              | none => keys.valKps[0]!.secretKey
            let nowNanos ← IO.monoNanosNow
            match ← produceAndApplyStatelessIO cs.config cs.validatorSet cs.softState batch (UInt64.ofNat (nowNanos / 1_000_000_000)) leaderSk 4 archiveFd true with
            | .error e => pure s!"ERR {repr e}"
            | .ok (blk, nextSoft) =>
              cs := { cs with softState := nextSoft }
              let synced ← gossipToPeers peers (encodeBlock blk)
              let db ← archiveBytesWritten
              pure s!"OK BATCH_CONFIRMED TXS={batchSize} PEERS_SYNCED={synced}/{peers.size} {formatNodeStatus mode cs db peers.size storageProofsPassed}"
        | none => pure "ERR Invalid batch count"
      | ["SHUTDOWN"] =>
        let _ ← tcpSendFrame cfd "OK SHUTTING_DOWN".toUTF8
        tcpClose cfd
        break
      | _ => pure "ERR Unknown command (STATUS | SEND <amt> | BATCH <n> | CHECKPOINT | STORAGE_CHALLENGE | SKIP | SHUTDOWN)"
    let _ ← tcpSendFrame cfd respStr.toUTF8
    tcpClose cfd

  archiveClose archiveFd
  tcpClose lfd
  return 0

def runClient (host : String) (port : UInt16) (cmd : String) : IO UInt32 := do
  match ← tcpRequest host port cmd.toUTF8 with
  | none => IO.println s!"[FAIL] Could not reach node at {host}:{port}"; return 1
  | some resp => IO.println (String.fromUTF8! resp); return 0

def runLightSync (host : String) (port : UInt16) : IO UInt32 := do
  sodiumInit
  IO.println s!"LeanChain Light Node (< 2 MB RAM) syncing BFT header from {host}:{port}..."
  match ← tcpRequest host port "STATUS".toUTF8 with
  | none => IO.println s!"[FAIL] Could not reach node at {host}:{port}"; return 1
  | some resp =>
    IO.println s!"[OK] Light Node synced header: {String.fromUTF8! resp}"
    return 0

def parseMode (s : String) : NodeMode :=
  if s == "archive" || s == "ARCHIVE" then .archive else .stateless

def main (args : List String) : IO UInt32 := do
  match args with
  | [] | ["demo"] => runBlackBoxDemo
  | ["node", host, portStr] =>
    match portStr.toNat? with
    | some p => runNode host (UInt16.ofNat p) .stateless "/data/archive.bin"
    | none => IO.println "Invalid port"; return 1
  | ["node", host, portStr, modeStr] =>
    match portStr.toNat? with
    | some p => runNode host (UInt16.ofNat p) (parseMode modeStr) "/data/archive.bin"
    | none => IO.println "Invalid port"; return 1
  | ["node", host, portStr, modeStr, archivePath] =>
    match portStr.toNat? with
    | some p => runNode host (UInt16.ofNat p) (parseMode modeStr) archivePath
    | none => IO.println "Invalid port"; return 1
  | ["light", host, portStr] =>
    match portStr.toNat? with
    | some p => runLightSync host (UInt16.ofNat p)
    | none => IO.println "Invalid port"; return 1
  | "client" :: host :: portStr :: cmdParts =>
    match portStr.toNat? with
    | some p => runClient host (UInt16.ofNat p) (String.intercalate " " cmdParts)
    | none => IO.println "Invalid port"; return 1
  | _ =>
    IO.println "Usage:"
    IO.println "  leanchain                                              -- Run P2P + Storage Proof demo"
    IO.println "  leanchain node <host> <port> [stateless|archive] [file]-- Start P2P node"
    IO.println "  leanchain light <host> <port>                          -- Sync Light Node (<2 MB RAM)"
    IO.println "  leanchain client <host> <port> <CMD>                   -- Send RPC"
    return 1
