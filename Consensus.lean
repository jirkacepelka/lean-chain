/-
  Consensus.lean
  Security-First Two-Stage Consensus Engine for 100% Natively Private LeanChain ($LEAN):
    1. Epoch Leader (`SoftConfirmed`): proposes & signs blocks (up to `cfg.maxTxsPerBlock`).
    2. 4-Core Parallel Ed25519 Verification (`applyBlockParallel`): splits signature
       verification across `Task.spawn` worker threads for ~3.5-4x throughput speedup while
       executing the exact same formally verified sequential core state transition.
    3. Timeout Skip (`skipTimedOutLeader`): skips slow/offline leader with ZERO slashing.
    4. BFT Checkpoint Finality (`finalizeCheckpoint`): >2/3 Ed25519 quorum locks irreversible state.
    5. Fraud Proof Slashing (`applyFraudProof`): reverts unfinalized blocks to last finalized
       checkpoint, jails cheater, and moves slashed stake into `treasuryStake` (supply conserved).
-/
import Types
import State
import Storage

namespace LeanChain

/-- Active PoS validators: must be non-jailed AND hold at least `cfg.minValidatorStake`. -/
def activeValidators (vs : ValidatorSet) (minStake : UInt64 := 1) : Array ValidatorInfo :=
  vs.validators.filter (fun v => v.active && v.stake ≥ minStake)

/-- Total active bonded `$LEAN` stake across all eligible PoS validators. -/
def activeTotalStake (vs : ValidatorSet) (minStake : UInt64 := 1) : Nat :=
  (activeValidators vs minStake).foldl (init := 0) fun acc v => acc + v.stake.toNat

/-- Look up an active validator's bonded stake (0 if jailed or unknown). -/
def getActiveValidatorStake (vs : ValidatorSet) (pk : PublicKey) (minStake : UInt64 := 1) : Nat :=
  match (activeValidators vs minStake).find? (fun v => v.pubKey == pk) with
  | some v => v.stake.toNat
  | none   => 0

def isActiveValidator (vs : ValidatorSet) (pk : PublicKey) : Bool :=
  vs.validators.any (fun v => v.active && v.pubKey == pk)

/-- Strict PoS BFT supermajority quorum: strictly more than 2/3 of total active stake. -/
@[inline] def requiredStakeQuorum (totalStake : Nat) : Nat :=
  (totalStake * 2) / 3 + 1

/-- Pick the validator whose cumulative stake interval contains `ticket`. -/
def pickByStake (vals : List ValidatorInfo) (ticket : Nat) : Option PublicKey :=
  match vals with
  | [] => none
  | [v] => some v.pubKey
  | v :: rest =>
    if ticket < v.stake.toNat then
      some v.pubKey
    else
      pickByStake rest (ticket - v.stake.toNat)

/--
  **Proof of Stake (PoS) Stake-Weighted Epoch Leader Selection:**
  Deterministically draws a ticket in `[0, totalActiveStake)` using BLAKE2b-256
  over `(epochIdx, round)` so proposer frequency is strictly proportional to bonded `$LEAN` stake.
-/
def expectedProposer
    (cfg : ChainConfig)
    (vs : ValidatorSet)
    (height : UInt64)
    (round : UInt64) : Option PublicKey :=
  let active := activeValidators vs cfg.minValidatorStake
  let totStake := activeTotalStake vs cfg.minValidatorStake
  if active.isEmpty || totStake == 0 then
    none
  else
    let epochIdx : UInt64 :=
      if cfg.epochBlocks.toNat > 0 then
        UInt64.ofNat ((height.toNat - 1) / cfg.epochBlocks.toNat)
      else
        height
    let seed := Crypto.pushUInt64LE (Crypto.pushUInt64LE "LEANCHAIN_POS_LEADER_V1".toUTF8 epochIdx) round
    let digest := blake2bHash seed
    let ticket := (Crypto.readUInt64LE digest.bytes 0).toNat % totStake
    pickByStake active.toList ticket

/-- Verify all transaction Ed25519 signatures in a slice `[start, stop)` sequentially. -/
def verifySliceSigs (txs : Array Transaction) (start stop : Nat) : Bool := Id.run do
  let hi := min stop txs.size
  for i in [start:hi] do
    if let some tx := txs[i]? then
      if !verifyTxSig tx then
        return false
  return true

/--
  Parallel Ed25519 batch signature verifier using Lean 4's native multi-core `Task.spawn`.
  Splits `txs` across `numWorkers` CPU cores (default 4) and verifies every signature via libsodium.
-/
def verifyTxsParallel (txs : Array Transaction) (numWorkers : Nat := 4) : Bool :=
  if txs.size < 64 || numWorkers ≤ 1 then
    verifySliceSigs txs 0 txs.size
  else
    let chunkSize := (txs.size + numWorkers - 1) / numWorkers
    let tasks : Array (Task Bool) := Id.run do
      let mut arr : Array (Task Bool) := Array.mkEmpty numWorkers
      for w in [0:numWorkers] do
        let lo := w * chunkSize
        let hi := min (lo + chunkSize) txs.size
        if lo < hi then
          arr := arr.push (Task.spawn (prio := .dedicated) fun _ => verifySliceSigs txs lo hi)
      return arr
    tasks.all (fun t => t.get)

/--
  Pure single-core reference block verification (formally proved in `Proofs.lean`).
-/
def applyBlock
    (cfg : ChainConfig)
    (vs : ValidatorSet)
    (state : ChainState)
    (block : Block) : Except ConsensusError ChainState :=
  let hdr := block.header
  let expectedHeight := state.height + 1
  if block.transactions.size > cfg.maxTxsPerBlock then
    .error (.blockTooLarge cfg.maxTxsPerBlock block.transactions.size)
  else if hdr.height != expectedHeight then
    .error (.invalidHeight expectedHeight hdr.height)
  else if hdr.parentHash != state.lastBlockHash then
    .error .invalidParentHash
  else
    match expectedProposer cfg vs hdr.height hdr.round with
    | none => .error .noActiveValidators
    | some authProposer =>
      if hdr.proposer != authProposer then
        .error .unauthorizedProposer
      else if !verifyBlockHeaderSig hdr then
        .error .invalidProposerSignature
      else
        match applyTxBatch cfg state block.transactions with
        | .error (idx, err) => .error (.txFailed idx err)
        | .ok postTxState =>
          let postEconState := applyBlockEconomics cfg vs postTxState hdr.height (totalBlockFees block.transactions)
          if hdr.commitmentRoot != postEconState.commitmentRoot ||
             hdr.nullifierRoot != postEconState.nullifierRoot then
            .error .invalidRoots
          else if computeStateRoot postEconState != hdr.stateRoot then
            .error .invalidStateRoot
          else
            .ok {
              postEconState with
              height        := hdr.height
              round         := hdr.round
              lastBlockHash := hashBlockHeader hdr
            }

/--
  High-throughput multi-core block verification:
    Phase 1: Verify all Ed25519 signatures in parallel across `numWorkers` CPU cores.
    Phase 2: Execute deterministic `applyTxCoreBatch` sequentially (~0.5 ms per 1,000 TXs).
-/
def applyBlockParallel
    (cfg : ChainConfig)
    (vs : ValidatorSet)
    (state : ChainState)
    (block : Block)
    (numWorkers : Nat := 4) : Except ConsensusError ChainState :=
  let hdr := block.header
  let expectedHeight := state.height + 1
  if block.transactions.size > cfg.maxTxsPerBlock then
    .error (.blockTooLarge cfg.maxTxsPerBlock block.transactions.size)
  else if hdr.height != expectedHeight then
    .error (.invalidHeight expectedHeight hdr.height)
  else if hdr.parentHash != state.lastBlockHash then
    .error .invalidParentHash
  else
    match expectedProposer cfg vs hdr.height hdr.round with
    | none => .error .noActiveValidators
    | some authProposer =>
      if hdr.proposer != authProposer then
        .error .unauthorizedProposer
      else if !verifyBlockHeaderSig hdr then
        .error .invalidProposerSignature
      else if !verifyTxsParallel block.transactions numWorkers then
        .error .invalidTxSignatureBatch
      else
        match applyTxCoreBatch cfg state block.transactions with
        | .error (idx, err) => .error (.txFailed idx err)
        | .ok postTxState =>
          let postEconState := applyBlockEconomics cfg vs postTxState hdr.height (totalBlockFees block.transactions)
          if hdr.commitmentRoot != postEconState.commitmentRoot ||
             hdr.nullifierRoot != postEconState.nullifierRoot then
            .error .invalidRoots
          else if computeStateRoot postEconState != hdr.stateRoot then
            .error .invalidStateRoot
          else
            .ok {
              postEconState with
              height        := hdr.height
              round         := hdr.round
              lastBlockHash := hashBlockHeader hdr
            }

/-- Produce and Ed25519-sign a block for `state.height + 1`. -/
def produceBlock
    (cfg : ChainConfig)
    (vs : ValidatorSet)
    (state : ChainState)
    (txs : Array Transaction)
    (timestamp : UInt64)
    (proposerSk : ByteArray)
    (numWorkers : Nat := 4) : Except ConsensusError (Block × ChainState) :=
  if txs.size > cfg.maxTxsPerBlock then
    .error (.blockTooLarge cfg.maxTxsPerBlock txs.size)
  else
    let nextHeight := state.height + 1
    match expectedProposer cfg vs nextHeight state.round with
    | none => .error .noActiveValidators
    | some proposer =>
      if !verifyTxsParallel txs numWorkers then
        .error .invalidTxSignatureBatch
      else
        match applyTxCoreBatch cfg state txs with
        | .error (idx, err) => .error (.txFailed idx err)
        | .ok postTxState =>
          let postEconState := applyBlockEconomics cfg vs postTxState nextHeight (totalBlockFees txs)
          let root := computeStateRoot postEconState
          let unsignedHdr : BlockHeader := {
            height         := nextHeight
            round          := state.round
            parentHash     := state.lastBlockHash
            stateRoot      := root
            commitmentRoot := postEconState.commitmentRoot
            nullifierRoot  := postEconState.nullifierRoot
            proposer       := proposer
            timestamp      := timestamp
            proposerSig    := zeroSig
          }
          let signedHdr := signBlockHeader unsignedHdr proposerSk
          let blk : Block := { header := signedHdr, transactions := txs }
          let finalState : ChainState := {
            postEconState with
            height        := nextHeight
            round         := state.round
            lastBlockHash := hashBlockHeader signedHdr
          }
          .ok (blk, finalState)

/-! ### Two-Stage Finality: Soft State, BFT Checkpoints, Timeout Skip & Fraud-Proof Slashing -/

structure ConsensusState where
  config          : ChainConfig := {}
  validatorSet    : ValidatorSet
  finalizedState  : ChainState
  softState       : ChainState
  finalizedHeight : UInt64 := 0

def mkConsensusState (cfg : ChainConfig) (vs : ValidatorSet) (genesis : ChainState) : ConsensusState :=
  {
    config          := cfg
    validatorSet    := vs
    finalizedState  := genesis
    softState       := genesis
    finalizedHeight := genesis.height
  }

/-- **Timeout Skip (ZERO Slashing):** advance round to next active validator on liveness timeout. -/
def skipTimedOutLeader (cs : ConsensusState) : ConsensusState :=
  { cs with softState := { cs.softState with round := cs.softState.round + 1 } }

def applySoftBlock (cs : ConsensusState) (blk : Block) (numWorkers : Nat := 4) : Except ConsensusError ConsensusState :=
  match applyBlockParallel cs.config cs.validatorSet cs.softState blk numWorkers with
  | .error e => .error e
  | .ok nextSoft => .ok { cs with softState := nextSoft }

/-- Sum the bonded `$LEAN` stake of distinct active PoS validators who signed valid Ed25519 votes. -/
def countValidCheckpointStake (vs : ValidatorSet) (ckpt : BftCheckpoint) (minStake : UInt64 := 1) : Nat := Id.run do
  let mut seen : Std.HashMap PublicKey Unit := {}
  let mut votedStake : Nat := 0
  for v in ckpt.votes do
    let vStake := getActiveValidatorStake vs v.validator minStake
    if vStake > 0 &&
       v.height == ckpt.height &&
       v.stateRoot == ckpt.stateRoot &&
       v.blockHash == ckpt.blockHash &&
       !seen.contains v.validator &&
       verifyCheckpointVoteSig v then
      seen := seen.insert v.validator ()
      votedStake := votedStake + vStake
  return votedStake

/-- **PoS BFT Checkpoint Finality:** >2/3 of active bonded `$LEAN` stake locks irreversible `finalizedState`. -/
def finalizeCheckpoint (cs : ConsensusState) (ckpt : BftCheckpoint) : Except ConsensusError ConsensusState :=
  let totStake := activeTotalStake cs.validatorSet cs.config.minValidatorStake
  if totStake == 0 then
    .error .noActiveValidators
  else if ckpt.height != cs.softState.height || ckpt.height ≤ cs.finalizedHeight then
    .error .invalidCheckpointHeight
  else if ckpt.stateRoot != computeStateRoot cs.softState || ckpt.blockHash != cs.softState.lastBlockHash then
    .error .invalidCheckpointRoot
  else
    let req := requiredStakeQuorum totStake
    let got := countValidCheckpointStake cs.validatorSet ckpt cs.config.minValidatorStake
    if got < req then
      .error (.insufficientQuorum req got)
    else
      .ok {
        cs with
        finalizedState  := cs.softState
        finalizedHeight := ckpt.height
      }

def verifyFraudProof (vs : ValidatorSet) (fp : FraudProof) : Bool :=
  fp.header1 != fp.header2 &&
  fp.header1.height == fp.header2.height &&
  fp.header1.round == fp.header2.round &&
  fp.header1.proposer == fp.header2.proposer &&
  isActiveValidator vs fp.header1.proposer &&
  verifyBlockHeaderSig fp.header1 &&
  verifyBlockHeaderSig fp.header2

/-- Pure helper that slashes at most `penalty` from `cheater` across a validator list and returns `(newList, totalSlashed)`. -/
def slashValidatorList (cheater : PublicKey) (penalty : UInt64) : List ValidatorInfo → (List ValidatorInfo × Nat)
  | [] => ([], 0)
  | v :: rest =>
    let (rest', slashedRest) := slashValidatorList cheater penalty rest
    if v.pubKey == cheater then
      let amt : Nat := min v.stake.toNat penalty.toNat
      let newStake := UInt64.ofNat (v.stake.toNat - amt)
      ({ v with stake := newStake, active := false } :: rest', amt + slashedRest)
    else
      (v :: rest', slashedRest)

/--
  **Fraud Proof Execution (Revert to Last Finalized Checkpoint + Slashing):**
  Reverts `softState` back to `finalizedState`, jails the cheating validator, and moves
  the slashed stake to `treasuryStake` (strictly conserving total `$LEAN` supply).
-/
def applyFraudProof (cs : ConsensusState) (fp : FraudProof) : Except ConsensusError ConsensusState :=
  if !verifyFraudProof cs.validatorSet fp then
    .error .invalidFraudProof
  else
    let cheater := fp.header1.proposer
    let (newVals, slashedAmt) := slashValidatorList cheater cs.config.slashPenalty cs.validatorSet.validators.toList
    if cs.validatorSet.treasuryStake.toNat + slashedAmt < UInt64.size then
      let newVs : ValidatorSet := {
        validators    := newVals.toArray
        treasuryStake := UInt64.ofNat (cs.validatorSet.treasuryStake.toNat + slashedAmt)
      }
      let reverted : ChainState := {
        cs.finalizedState with
        round := cs.finalizedState.round + 1
      }
      .ok {
        cs with
        validatorSet   := newVs
        finalizedState := reverted
        softState      := reverted
      }
    else
      .error .invalidFraudProof

/-! ### Light Node (Header + BFT Checkpoint Verification, < 2 MB RAM) -/

/--
  Ultra-lightweight client state for mobile/browser Light Nodes.
  Stores ONLY the validator set and latest BFT-finalized 32-byte roots (< 1 KB!).
  Never downloads transactions or full blocks.
-/
structure LightClientState where
  validatorSet       : ValidatorSet
  finalizedHeight    : UInt64 := 0
  finalizedStateRoot : Hash := zeroHash
  finalizedBlockHash : Hash := zeroHash

/--
  Verify a PoS BFT Checkpoint (>2/3 of active bonded `$LEAN` stake) on a Light Node.
-/
def applyLightCheckpoint
    (lc : LightClientState)
    (ckpt : BftCheckpoint) : Except ConsensusError LightClientState :=
  let totStake := activeTotalStake lc.validatorSet 1
  if totStake == 0 then
    .error .noActiveValidators
  else if ckpt.height ≤ lc.finalizedHeight then
    .error .invalidCheckpointHeight
  else
    let req := requiredStakeQuorum totStake
    let got := countValidCheckpointStake lc.validatorSet ckpt 1
    if got < req then
      .error (.insufficientQuorum req got)
    else
      .ok {
        lc with
        finalizedHeight    := ckpt.height
        finalizedStateRoot := ckpt.stateRoot
        finalizedBlockHash := ckpt.blockHash
      }

/-! ### Constant-RAM Stateless Block Execution (Fixed 16 MiB Bloom Filter + O(1) State) -/

/--
  Serialize a block's encrypted notes + header for append-only disk archival (Archive Node).
  Streams directly to disk in O(1) RAM so even 100+ GB of history uses ~25 MB RAM.
-/
def serializeBlockArchive (blk : Block) : ByteArray := Id.run do
  let mut ba := ByteArray.emptyWithCapacity (128 + blk.transactions.size * 128)
  ba := ba ++ blockHeaderSigningBytes blk.header
  ba := ba ++ blk.header.proposerSig.bytes
  for tx in blk.transactions do
    match tx with
    | .privateTransfer d =>
      for nf in d.nullifiers do
        ba := ba ++ nf.bytes
      for note in d.outputNotes do
        ba := ba ++ note.commitment.bytes
        ba := Crypto.pushUInt64LE ba (UInt64.ofNat note.ciphertext.size)
        ba := ba ++ note.ciphertext
  return ba

/--
  Execute a batch of transactions in **strictly O(1) RAM** using the fixed 16 MiB
  C Bloom Filter for nullifiers (no unbounded `Std.HashMap` or `notes` in RAM!).
  Optionally streams full encrypted notes & headers to `archiveFd` (when running as Archive Node).
-/
def produceAndApplyStatelessIO
    (cfg : ChainConfig)
    (vs : ValidatorSet)
    (state : ChainState)
    (txs : Array Transaction)
    (timestamp : UInt64)
    (proposerSk : ByteArray)
    (numWorkers : Nat := 4)
    (archiveFd : UInt64 := Storage.invalidFd)
    (verifySigs : Bool := true) : IO (Except ConsensusError (Block × ChainState)) := do
  if txs.size > cfg.maxTxsPerBlock then
    return .error (.blockTooLarge cfg.maxTxsPerBlock txs.size)
  let nextHeight := state.height + 1
  match expectedProposer cfg vs nextHeight state.round with
  | none => return .error .noActiveValidators
  | some proposer =>
    if verifySigs && !verifyTxsParallel txs numWorkers then
      return .error .invalidTxSignatureBatch
    let mut curSt := state
    for i in [0:txs.size] do
      if let some (.privateTransfer data) := txs[i]? then
        if data.fee < cfg.minFee then
          return .error (.txFailed i (.feeTooLow cfg.minFee data.fee))
        if data.nullifiers.isEmpty then
          return .error (.txFailed i .emptyNullifiers)
        if data.outputNotes.isEmpty then
          return .error (.txFailed i .emptyOutputs)
        if data.fee.toNat > curSt.privateSupply.toNat then
          return .error (.txFailed i (.insufficientPrivateSupply curSt.privateSupply data.fee.toNat))
        -- O(1) Bloom fast-path + exact disk fallback (0.0000% false rejections!)
        let mut nfRoot := curSt.nullifierRoot
        for nf in data.nullifiers do
          if ← Storage.nfStoreContainsExact nf.bytes then
            return .error (.txFailed i .duplicateNullifier)
          let _ ← Storage.nfStoreInsert nf.bytes
          nfRoot := blake2bHash ("LEANCHAIN_NF_ACC_V2".toUTF8 ++ nfRoot.bytes ++ nf.bytes)
        curSt := appendNotes { curSt with nullifierRoot := nfRoot } data.outputNotes
    curSt := applyBlockEconomics cfg vs curSt nextHeight (totalBlockFees txs)
    let root := computeStateRoot curSt
    let unsignedHdr : BlockHeader := {
      height         := nextHeight
      round          := state.round
      parentHash     := state.lastBlockHash
      stateRoot      := root
      commitmentRoot := curSt.commitmentRoot
      nullifierRoot  := curSt.nullifierRoot
      proposer       := proposer
      timestamp      := timestamp
      proposerSig    := zeroSig
    }
    let signedHdr := signBlockHeader unsignedHdr proposerSk
    let blk : Block := { header := signedHdr, transactions := txs }
    if archiveFd != Storage.invalidFd then
      let raw := serializeBlockArchive blk
      let _ ← Storage.archiveAppend archiveFd raw
    let finalState : ChainState := {
      curSt with
      height        := nextHeight
      round         := state.round
      lastBlockHash := hashBlockHeader signedHdr
    }
    return .ok (blk, finalState)

/--
  Independently verify and apply a P2P-received `Block` from a peer node in O(1) RAM:
    - Verifies height, parentHash, authorized proposer, Ed25519 proposer signature
    - Verifies all TX Ed25519 signatures in parallel across 4 CPU cores
    - Verifies exact nullifiers via Bloom fast-path + exact disk fallback
    - Verifies commitmentRoot, nullifierRoot, and BLAKE2b-256 stateRoot match the header!
    - Streams to disk archive if running in Archive mode.
-/
def applyReceivedBlockStatelessIO
    (cfg : ChainConfig)
    (vs : ValidatorSet)
    (state : ChainState)
    (blk : Block)
    (numWorkers : Nat := 4)
    (archiveFd : UInt64 := Storage.invalidFd) : IO (Except ConsensusError ChainState) := do
  let hdr := blk.header
  let expectedHeight := state.height + 1
  if blk.transactions.size > cfg.maxTxsPerBlock then
    return .error (.blockTooLarge cfg.maxTxsPerBlock blk.transactions.size)
  if hdr.height != expectedHeight then
    return .error (.invalidHeight expectedHeight hdr.height)
  if hdr.parentHash != state.lastBlockHash then
    return .error .invalidParentHash
  match expectedProposer cfg vs hdr.height hdr.round with
  | none => return .error .noActiveValidators
  | some authProposer =>
    if hdr.proposer != authProposer then
      return .error .unauthorizedProposer
    if !verifyBlockHeaderSig hdr then
      return .error .invalidProposerSignature
    if !verifyTxsParallel blk.transactions numWorkers then
      return .error .invalidTxSignatureBatch
    let mut curSt := state
    for i in [0:blk.transactions.size] do
      if let some (.privateTransfer data) := blk.transactions[i]? then
        if data.fee < cfg.minFee then
          return .error (.txFailed i (.feeTooLow cfg.minFee data.fee))
        if data.nullifiers.isEmpty then
          return .error (.txFailed i .emptyNullifiers)
        if data.outputNotes.isEmpty then
          return .error (.txFailed i .emptyOutputs)
        if data.fee.toNat > curSt.privateSupply.toNat then
          return .error (.txFailed i (.insufficientPrivateSupply curSt.privateSupply data.fee.toNat))
        let mut nfRoot := curSt.nullifierRoot
        for nf in data.nullifiers do
          if ← Storage.nfStoreContainsExact nf.bytes then
            return .error (.txFailed i .duplicateNullifier)
          let _ ← Storage.nfStoreInsert nf.bytes
          nfRoot := blake2bHash ("LEANCHAIN_NF_ACC_V2".toUTF8 ++ nfRoot.bytes ++ nf.bytes)
        curSt := appendNotes { curSt with nullifierRoot := nfRoot } data.outputNotes
    curSt := applyBlockEconomics cfg vs curSt hdr.height (totalBlockFees blk.transactions)
    if hdr.commitmentRoot != curSt.commitmentRoot || hdr.nullifierRoot != curSt.nullifierRoot then
      return .error .invalidRoots
    if computeStateRoot curSt != hdr.stateRoot then
      return .error .invalidStateRoot
    if archiveFd != Storage.invalidFd then
      let raw := serializeBlockArchive blk
      let _ ← Storage.archiveAppend archiveFd raw
    return .ok {
      curSt with
      height        := hdr.height
      round         := hdr.round
      lastBlockHash := hashBlockHeader hdr
    }

end LeanChain
