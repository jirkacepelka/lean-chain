/-
  State.lean
  100% Natively Private ("Black-Box") State Model for LeanChain ($LEAN).
  There are ZERO public user accounts and ZERO plaintext user balances on-chain.
  All `$LEAN` circulates natively as encrypted notes from Genesis onward; nothing is
  visible unless a user voluntarily shares their Viewing Key or attaches a disclosure.
-/
import Std.Data.HashMap
import Crypto
import Types

namespace LeanChain

/-- Fast O(1) spent-nullifier set preventing any double-spending of private notes. -/
abbrev NullifierSet := Std.HashMap Hash Unit

/--
  Native Black-Box Chain State (O(1) RAM for commitments — ZERO `notes` stored in RAM!):
    - `privateSupply`: total `$LEAN` circulating in encrypted private notes
    - `commitmentRoot`, `nullifierRoot`: 32-byte BLAKE2b-256 cryptographic accumulators
    - `commitmentCount`: total private notes ever created
    - `nullifiers`: spent private note nullifiers (used in pure formal specification;
      live stateless/archive nodes also run the fixed 16 MiB C Bloom Filter + disk log)
-/
structure ChainState where
  privateSupply   : UInt64 := 0
  commitmentRoot  : Hash := zeroHash
  nullifierRoot   : Hash := zeroHash
  commitmentCount : UInt64 := 0
  nullifiers      : NullifierSet := {}
  height          : UInt64 := 0
  round           : UInt64 := 0
  lastBlockHash   : Hash := zeroHash

/-- Total validator bonded stake (including slashed stake held in treasury). -/
def totalValidatorStake (vs : ValidatorSet) : Nat :=
  (vs.validators.toList.map (fun v => v.stake.toNat)).sum + vs.treasuryStake.toNat

/--
  Total `$LEAN` supply across the entire protocol:
  all private circulating notes + all consensus validator bonds (including treasury).
-/
def totalSupply (state : ChainState) (vs : ValidatorSet) : Nat :=
  state.privateSupply.toNat + totalValidatorStake vs

/-- Cryptographic BLAKE2b-256 state root committing to the entire black-box state. -/
def computeStateRoot (state : ChainState) : Hash :=
  let b := "LEANCHAIN_BLACKBOX_ROOT_V2".toUTF8
  let b := Crypto.pushUInt64LE b state.privateSupply
  let b := b ++ state.commitmentRoot.bytes
  let b := b ++ state.nullifierRoot.bytes
  blake2bHash (Crypto.pushUInt64LE b state.commitmentCount)

/-- Check and insert a list of nullifiers into `NullifierSet`, rejecting any duplicate. -/
def insertNullifiers (ns : NullifierSet) (root : Hash) : List Hash → Except TxError (NullifierSet × Hash)
  | [] => .ok (ns, root)
  | n :: rest =>
    if ns.contains n then
      .error .duplicateNullifier
    else
      let newRoot := blake2bHash ("LEANCHAIN_NF_ACC_V2".toUTF8 ++ root.bytes ++ n.bytes)
      insertNullifiers (ns.insert n ()) newRoot rest

/-- Update the BLAKE2b-256 commitment root & count in O(1) RAM (notes are streamed to disk on archive nodes). -/
def appendNotes (state : ChainState) (newNotes : Array EncryptedNote) : ChainState :=
  newNotes.foldl (init := state) fun st note =>
    let newRoot := blake2bHash ("LEANCHAIN_CM_ACC_V2".toUTF8 ++ st.commitmentRoot.bytes ++ note.commitment.bytes)
    {
      st with
      commitmentRoot  := newRoot
      commitmentCount := st.commitmentCount + 1
    }

/-- Construct a 100% natively private Genesis state directly from encrypted genesis notes. -/
def mkGenesisState (genesisNotes : Array EncryptedNote) (genesisPrivateSupply : UInt64) : ChainState :=
  let base : ChainState := { privateSupply := genesisPrivateSupply }
  let seeded := appendNotes base genesisNotes
  { seeded with lastBlockHash := computeStateRoot seeded }

/--
  Pure single-transaction state transition (executes after signature check).
  Separated so parallel 4-core signature verification and sequential state execution
  share the exact same formally verified core transition!
-/
def applyTxCore
    (cfg : ChainConfig)
    (state : ChainState)
    (tx : Transaction) : Except TxError ChainState :=
  match tx with
  | .privateTransfer data =>
    if data.fee < cfg.minFee then
      .error (.feeTooLow cfg.minFee data.fee)
    else if data.nullifiers.isEmpty then
      .error .emptyNullifiers
    else if data.outputNotes.isEmpty then
      .error .emptyOutputs
    else if data.fee.toNat ≤ state.privateSupply.toNat then
      match insertNullifiers state.nullifiers state.nullifierRoot data.nullifiers.toList with
      | .error e => .error e
      | .ok (newNullifiers, newNfRoot) =>
        let st1 := {
          state with
          nullifiers    := newNullifiers
          nullifierRoot := newNfRoot
        }
        .ok (appendNotes st1 data.outputNotes)
    else
      .error (.insufficientPrivateSupply state.privateSupply data.fee.toNat)

/--
  Full pure single-transaction state transition:
  verifies the libsodium Ed25519 signature and executes `applyTxCore`.
-/
def applyTx
    (cfg : ChainConfig)
    (state : ChainState)
    (tx : Transaction) : Except TxError ChainState :=
  if !verifyTxSig tx then
    .error .invalidSignature
  else
    applyTxCore cfg state tx

/-- Pure sequential execution of a list of transactions (with signature check). -/
def applyTxList
    (cfg : ChainConfig)
    (state : ChainState)
    (txs : List Transaction)
    (idx : Nat := 0) : Except (Nat × TxError) ChainState :=
  match txs with
  | [] => .ok state
  | tx :: rest =>
    match applyTx cfg state tx with
    | .error e => .error (idx, e)
    | .ok nextState => applyTxList cfg nextState rest (idx + 1)

/-- Pure sequential core execution (when Ed25519 signatures were already verified in parallel). -/
def applyTxCoreList
    (cfg : ChainConfig)
    (state : ChainState)
    (txs : List Transaction)
    (idx : Nat := 0) : Except (Nat × TxError) ChainState :=
  match txs with
  | [] => .ok state
  | tx :: rest =>
    match applyTxCore cfg state tx with
    | .error e => .error (idx, e)
    | .ok nextState => applyTxCoreList cfg nextState rest (idx + 1)

def applyTxBatch (cfg : ChainConfig) (state : ChainState) (txs : Array Transaction) : Except (Nat × TxError) ChainState :=
  applyTxList cfg state txs.toList 0

def applyTxCoreBatch (cfg : ChainConfig) (state : ChainState) (txs : Array Transaction) : Except (Nat × TxError) ChainState :=
  applyTxCoreList cfg state txs.toList 0

/--
  Wallet / Voluntary Disclosure scanner (scans an array of notes fetched from an Archive Node):
  Decrypts ONLY the notes belonging to `vk` (or voluntarily disclosed via `vk`).
-/
def scanPrivateNotes
    (notes : Array EncryptedNote)
    (state : ChainState)
    (vk : Crypto.ViewingKeypair)
    (spendingSk? : Option ByteArray := none) : Array (Hash × UInt64 × String × Bool) := Id.run do
  let mut found : Array (Hash × UInt64 × String × Bool) := #[]
  for note in notes do
    match openEncryptedNote note vk with
    | some (amt, _, memo) =>
      let spent := match spendingSk? with
        | some sk => state.nullifiers.contains (computeNullifier sk note.commitment)
        | none => false
      found := found.push (note.commitment, amt, memo, spent)
    | none => pure ()
  return found

/-! ### Persistent Node State Snapshot Codec (Rolling Zero-Reset Upgrades) -/

structure PersistedNodeState where
  softState           : ChainState
  finalizedState      : ChainState
  finalizedHeight     : UInt64
  validatorSet        : ValidatorSet
  txCounter           : UInt64
  storageProofsPassed : UInt64

private def encodeChainStateCore (ba : ByteArray) (st : ChainState) : ByteArray :=
  let ba := Crypto.pushUInt64LE ba st.height
  let ba := Crypto.pushUInt64LE ba st.round
  let ba := ba ++ st.lastBlockHash.bytes
  let ba := ba ++ st.commitmentRoot.bytes
  let ba := ba ++ st.nullifierRoot.bytes
  let ba := Crypto.pushUInt64LE ba st.commitmentCount
  Crypto.pushUInt64LE ba st.privateSupply

private def decodeChainStateCore (r : BinReader) : Option (ChainState × BinReader) := do
  let (h, r)   ← r.readUInt64
  let (rd, r)  ← r.readUInt64
  let (lbh, r) ← r.readBytes 32
  let (cr, r)  ← r.readBytes 32
  let (nr, r)  ← r.readBytes 32
  let (cc, r)  ← r.readUInt64
  let (ps, r)  ← r.readUInt64
  return ({
    height := h, round := rd, lastBlockHash := ⟨lbh⟩,
    commitmentRoot := ⟨cr⟩, nullifierRoot := ⟨nr⟩,
    commitmentCount := cc, privateSupply := ps,
    nullifiers := {}
  }, r)

/-- Encode full O(1) node consensus state (~500 bytes) with a 32-byte BLAKE2b-256 integrity checksum. -/
def encodePersistedState (ps : PersistedNodeState) : ByteArray := Id.run do
  let mut ba := "LC_ST_V1".toUTF8
  ba := encodeChainStateCore ba ps.softState
  ba := encodeChainStateCore ba ps.finalizedState
  ba := Crypto.pushUInt64LE ba ps.finalizedHeight
  ba := Crypto.pushUInt64LE ba ps.validatorSet.treasuryStake
  ba := Crypto.pushUInt64LE ba (UInt64.ofNat ps.validatorSet.validators.size)
  for v in ps.validatorSet.validators do
    ba := ba ++ v.pubKey.bytes
    ba := Crypto.pushUInt64LE ba v.stake
    ba := Crypto.pushUInt64LE ba (if v.active then 1 else 0)
  ba := Crypto.pushUInt64LE ba ps.txCounter
  ba := Crypto.pushUInt64LE ba ps.storageProofsPassed
  let checksum := blake2bHash ("LEANCHAIN_STATE_SNAP_V1".toUTF8 ++ ba)
  return ba ++ checksum.bytes

/-- Decode and verify BLAKE2b-256 checksum of a persisted state snapshot. -/
def decodePersistedState (raw : ByteArray) : Option PersistedNodeState := do
  if raw.size < 40 then none
  let payload := raw.extract 0 (raw.size - 32)
  let storedSum := raw.extract (raw.size - 32) raw.size
  let expectedSum := (blake2bHash ("LEANCHAIN_STATE_SNAP_V1".toUTF8 ++ payload)).bytes
  if storedSum != expectedSum then none
  if payload.extract 0 8 != "LC_ST_V1".toUTF8 then none
  let r : BinReader := { buf := payload, pos := 8 }
  let (softSt, r) ← decodeChainStateCore r
  let (finSt, r)  ← decodeChainStateCore r
  let (finH, r)   ← r.readUInt64
  let (treas, r)  ← r.readUInt64
  let (vc64, r)   ← r.readUInt64
  let mut cur := r
  let mut vals : Array ValidatorInfo := Array.mkEmpty vc64.toNat
  for _ in [0:vc64.toNat] do
    let (pk, r1)  ← cur.readBytes 32
    let (stk, r2) ← r1.readUInt64
    let (act, r3) ← r2.readUInt64
    cur := r3
    vals := vals.push { pubKey := ⟨pk⟩, stake := stk, active := act != 0 }
  let (txc, cur1) ← cur.readUInt64
  let (spp, _)    ← cur1.readUInt64
  return {
    softState := softSt,
    finalizedState := finSt,
    finalizedHeight := finH,
    validatorSet := { validators := vals, treasuryStake := treas },
    txCounter := txc,
    storageProofsPassed := spp
  }

end LeanChain
