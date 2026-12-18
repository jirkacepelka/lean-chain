/-
  Types.lean
  100% Natively Private ("Black-Box") Blockchain Core Types for LeanChain ($LEAN).
  Powered by audited libsodium cryptography (Ed25519, BLAKE2b-256, X25519 Sealed-Box).

  Design:
    - ZERO public user accounts and ZERO "deposit into pool" bridge.
    - Every user balance and transfer from Genesis onward is natively an encrypted
      private note (`EncryptedNote`) committed on-chain via BLAKE2b-256 and spent via
      unique `Nullifier`s.
    - Voluntary Disclosure: nothing is visible unless a user consciously attaches an
      optional `PublicDisclosure` or shares their read-only `ViewingKeypair`.
    - Consensus: Epoch Leader (`SoftConfirmed`) + BFT Checkpoint Finality (>2/3 Ed25519)
      + Timeout Skip (Zero Slashing) + Cryptographic Fraud-Proof Slashing.
-/
import Crypto

namespace LeanChain

/-- `DecidableEq` for `ByteArray` via its underlying `Array UInt8`. -/
instance : DecidableEq ByteArray := fun a b =>
  match decEq a.data b.data with
  | isTrue h => isTrue (by cases a; cases b; simp only [ByteArray.mk.injEq]; exact h)
  | isFalse h => isFalse (by intro heq; apply h; cases heq; rfl)

/-- Fast O(1) hash for 32-byte cryptographic keys/digests (first 8 bytes LE). -/
instance : Hashable ByteArray where
  hash ba := Crypto.readUInt64LE ba 0

/-- 32-byte Ed25519 public key (used for validator identities and ephemeral spend keys). -/
structure PublicKey where
  bytes : ByteArray
  deriving DecidableEq, Inhabited

instance : Hashable PublicKey where
  hash k := hash k.bytes

instance : Repr PublicKey where
  reprPrec k _ := f!"PubKey({Crypto.bytesToHex k.bytes 8}...)"

/-- 32-byte BLAKE2b-256 cryptographic digest (block hashes, state roots, commitments, nullifiers). -/
structure Hash where
  bytes : ByteArray
  deriving DecidableEq, Inhabited

instance : Hashable Hash where
  hash h := hash h.bytes

instance : Repr Hash where
  reprPrec h _ := f!"Hash({Crypto.bytesToHex h.bytes 8}...)"

def zeroHash : Hash := ⟨ByteArray.mk (Array.replicate 32 0)⟩

/-- 64-byte Ed25519 detached signature. -/
structure Signature where
  bytes : ByteArray
  deriving DecidableEq, Inhabited

instance : Repr Signature where
  reprPrec s _ := f!"Sig({Crypto.bytesToHex s.bytes 8}...)"

def zeroSig : Signature := ⟨ByteArray.mk (Array.replicate 64 0)⟩

def formatHash (h : Hash) : String :=
  Crypto.bytesToHex h.bytes 16

def formatPubKey (k : PublicKey) : String :=
  Crypto.bytesToHex k.bytes 8

/-- Extensible native asset identifier (currently `$LEAN`, ready for multi-asset private notes). -/
inductive AssetId where
  | LEAN
  deriving Hashable, DecidableEq, Repr, Inhabited

/--
  Native encrypted private note stored on-chain.
  Nobody on-chain can see the owner or amount; only the recipient (or anyone they
  voluntarily share their `ViewingKeypair` with) can decrypt `ciphertext`.
-/
structure EncryptedNote where
  commitment : Hash
  ciphertext : ByteArray -- X25519 + XSalsa20-Poly1305 sealed box
  deriving DecidableEq

instance : Repr EncryptedNote where
  reprPrec n _ := f!"EncryptedNote(commit={Crypto.bytesToHex n.commitment.bytes 6}..., bytes={n.ciphertext.size})"

/--
  Optional voluntary public disclosure ("public as an option").
  Absent (`none`) by default so every transaction is a black box unless the user
  consciously decides to disclose details.
-/
structure PublicDisclosure where
  label           : String
  disclosedAmount : UInt64
  memo            : String
  deriving DecidableEq, Repr

/--
  The single native transaction type of LeanChain: 100% private by default.
    - Spends existing private notes via unique `nullifiers` (prevents double-spends
      without revealing which notes were spent).
    - Produces new encrypted `outputNotes` (recipient note, sender change note,
      and encrypted fee note for the block proposer).
    - `disclosure` is `none` by default (pure black box); set `some ...` only if the
      user consciously opts into public visibility.
-/
structure PrivateTransferData where
  nullifiers  : Array Hash
  outputNotes : Array EncryptedNote
  fee         : UInt64
  proof       : ByteArray                -- ZK-SNARK proof hook (Groth16 / Halo2)
  authPubKey  : PublicKey                -- Ephemeral Ed25519 spend-authorization key
  signature   : Signature                -- Ed25519 signature over the transaction
  disclosure  : Option PublicDisclosure := none
  deriving DecidableEq

instance : Repr PrivateTransferData where
  reprPrec d _ :=
    f!"PrivateTransfer(nullifiers={d.nullifiers.size}, outputs={d.outputNotes.size}, fee={d.fee}, disclosed={d.disclosure.isSome})"

/-- Extensible transaction enum (natively private). -/
inductive Transaction where
  | privateTransfer (tx : PrivateTransferData)
  deriving DecidableEq, Repr

/-- Deterministic transaction execution errors. -/
inductive TxError where
  | invalidSignature
  | feeTooLow (minFee : UInt64) (got : UInt64)
  | insufficientPrivateSupply (available : UInt64) (required : Nat)
  | duplicateNullifier
  | emptyNullifiers
  | emptyOutputs
  deriving DecidableEq, Repr

/-- Anti-DoS, consensus security, and USDC-native L3 parameters (zero native token inflation). -/
structure ChainConfig where
  maxTxsPerBlock    : Nat    := 1000
  minFee            : UInt64 := 1
  epochBlocks       : UInt64 := 20
  minValidatorStake : UInt64 := 10_000
  slashPenalty      : UInt64 := 5_000
  maxSupply         : UInt64 := 1_000_000_000_000 -- 1M USDC cap in micro-USDC (6 decimals)
  baseBlockReward   : UInt64 := 0                 -- Zero inflation: 100% USDC fee-funded L3
  halvingInterval   : UInt64 := 1_050_000
  deriving DecidableEq, Repr

/-- Validator consensus identity and bonded stake (only validator bonds are public for slashing). -/
structure ValidatorInfo where
  pubKey : PublicKey
  stake  : UInt64
  active : Bool := true
  deriving DecidableEq, Repr, Inhabited

/-- Validator set with a treasury bond balance that receives slashed stake (conserving supply). -/
structure ValidatorSet where
  validators    : Array ValidatorInfo
  treasuryStake : UInt64 := 0
  deriving DecidableEq, Repr

/-- Block header committing to the black-box private ledger roots and signed with Ed25519. -/
structure BlockHeader where
  height         : UInt64
  round          : UInt64
  parentHash     : Hash
  stateRoot      : Hash
  commitmentRoot : Hash
  nullifierRoot  : Hash
  proposer       : PublicKey
  timestamp      : UInt64
  proposerSig    : Signature
  deriving DecidableEq, Repr

/-- A block carrying a header and an ordered batch of native private transactions. -/
structure Block where
  header       : BlockHeader
  transactions : Array Transaction
  deriving DecidableEq, Repr

/-- Ed25519-signed BFT checkpoint vote from an active validator. -/
structure CheckpointVote where
  height    : UInt64
  stateRoot : Hash
  blockHash : Hash
  validator : PublicKey
  signature : Signature
  deriving DecidableEq, Repr

/-- BFT Checkpoint proving >2/3 supermajority finality. -/
structure BftCheckpoint where
  height    : UInt64
  stateRoot : Hash
  blockHash : Hash
  votes     : Array CheckpointVote
  deriving DecidableEq, Repr

/-- Cryptographic Fraud Proof: two distinct Ed25519-signed headers at the same `(height, round)`. -/
structure FraudProof where
  header1 : BlockHeader
  header2 : BlockHeader
  deriving DecidableEq, Repr

/-- Deterministic consensus validation errors. -/
inductive ConsensusError where
  | noActiveValidators
  | blockTooLarge (maxTxs : Nat) (got : Nat)
  | invalidHeight (expected : UInt64) (got : UInt64)
  | invalidParentHash
  | unauthorizedProposer
  | invalidProposerSignature
  | invalidTxSignatureBatch
  | invalidRoots
  | invalidStateRoot
  | txFailed (txIndex : Nat) (err : TxError)
  | insufficientQuorum (required : Nat) (got : Nat)
  | invalidCheckpointHeight
  | invalidCheckpointRoot
  | invalidFraudProof
  deriving DecidableEq, Repr

/-! ### Cryptographic Domain-Separated Hashing & Ed25519 Signatures (libsodium) -/

@[inline] def blake2bHash (data : ByteArray) : Hash :=
  ⟨Crypto.blake2b256 data⟩

/-- Canonical signing bytes for a `PrivateTransferData`. -/
def privateTransferSigningBytes (tx : PrivateTransferData) : ByteArray := Id.run do
  let mut b := "LEANCHAIN_PRIV_TX_V2".toUTF8
  for n in tx.nullifiers do
    b := b ++ n.bytes
  for out in tx.outputNotes do
    b := b ++ out.commitment.bytes
  b := Crypto.pushUInt64LE b tx.fee
  b := b ++ tx.authPubKey.bytes
  return b

def signPrivateTransfer (tx : PrivateTransferData) (sk : ByteArray) : PrivateTransferData :=
  { tx with signature := ⟨Crypto.ed25519Sign (privateTransferSigningBytes tx) sk⟩ }

@[inline] def verifyPrivateTransferSig (tx : PrivateTransferData) : Bool :=
  Crypto.ed25519Verify tx.signature.bytes (privateTransferSigningBytes tx) tx.authPubKey.bytes

def verifyTxSig : Transaction → Bool
  | .privateTransfer d => verifyPrivateTransferSig d

/-- Canonical signing bytes for a `BlockHeader`. -/
def blockHeaderSigningBytes (hdr : BlockHeader) : ByteArray :=
  let b := "LEANCHAIN_BLK_HDR_V2".toUTF8
  let b := Crypto.pushUInt64LE b hdr.height
  let b := Crypto.pushUInt64LE b hdr.round
  let b := b ++ hdr.parentHash.bytes
  let b := b ++ hdr.stateRoot.bytes
  let b := b ++ hdr.commitmentRoot.bytes
  let b := b ++ hdr.nullifierRoot.bytes
  let b := b ++ hdr.proposer.bytes
  Crypto.pushUInt64LE b hdr.timestamp

def signBlockHeader (hdr : BlockHeader) (sk : ByteArray) : BlockHeader :=
  { hdr with proposerSig := ⟨Crypto.ed25519Sign (blockHeaderSigningBytes hdr) sk⟩ }

@[inline] def verifyBlockHeaderSig (hdr : BlockHeader) : Bool :=
  Crypto.ed25519Verify hdr.proposerSig.bytes (blockHeaderSigningBytes hdr) hdr.proposer.bytes

def hashBlockHeader (hdr : BlockHeader) : Hash :=
  blake2bHash ("LEANCHAIN_BLK_HASH_V2".toUTF8 ++ blockHeaderSigningBytes hdr ++ hdr.proposerSig.bytes)

def checkpointVoteSigningBytes (v : CheckpointVote) : ByteArray :=
  let b := "LEANCHAIN_BFT_CKPT_V2".toUTF8
  let b := Crypto.pushUInt64LE b v.height
  let b := b ++ v.stateRoot.bytes
  let b := b ++ v.blockHash.bytes
  b ++ v.validator.bytes

def signCheckpointVote (v : CheckpointVote) (sk : ByteArray) : CheckpointVote :=
  { v with signature := ⟨Crypto.ed25519Sign (checkpointVoteSigningBytes v) sk⟩ }

@[inline] def verifyCheckpointVoteSig (v : CheckpointVote) : Bool :=
  Crypto.ed25519Verify v.signature.bytes (checkpointVoteSigningBytes v) v.validator.bytes

/-- Compute a BLAKE2b-256 note commitment `H("NOTE" || recipientViewPk || amount || blinding)`. -/
def computeNoteCommitment (recipientViewPk : ByteArray) (amount : UInt64) (blinding : ByteArray) : Hash :=
  let b := "LEANCHAIN_NOTE_COMMIT_V2".toUTF8 ++ recipientViewPk
  let b := Crypto.pushUInt64LE b amount
  blake2bHash (b ++ blinding)

/-- Compute a BLAKE2b-256 nullifier `H("NULL" || spendingSk || commitment)`. -/
def computeNullifier (spendingSk : ByteArray) (commitment : Hash) : Hash :=
  blake2bHash ("LEANCHAIN_NULLIFIER_V2".toUTF8 ++ spendingSk ++ commitment.bytes)

/-- Create an encrypted private note readable ONLY with `recipientViewPk`'s Viewing Key. -/
def mkEncryptedNote (recipientViewPk : ByteArray) (amount : UInt64) (memo : String := "") : IO (EncryptedNote × ByteArray) := do
  let blinding ← Crypto.randomBytes 32
  let commit := computeNoteCommitment recipientViewPk amount blinding
  let payload := Crypto.pushUInt64LE ByteArray.empty amount ++ blinding ++ memo.toUTF8
  let ct ← Crypto.boxSeal payload recipientViewPk
  return ({ commitment := commit, ciphertext := ct }, blinding)

/--
  Decrypt a private note using a `ViewingKeypair` (either by the owner's wallet
  or by an auditor to whom the owner voluntarily disclosed their Viewing Key).
-/
def openEncryptedNote (note : EncryptedNote) (vk : Crypto.ViewingKeypair) : Option (UInt64 × ByteArray × String) :=
  let pt := Crypto.boxSealOpen note.ciphertext vk.publicKey vk.secretKey
  if pt.size < 40 then none
  else
    let amount := Crypto.readUInt64LE pt 0
    let blinding := pt.extract 8 40
    let memo := String.fromUTF8! (pt.extract 40 pt.size)
    if computeNoteCommitment vk.publicKey amount blinding == note.commitment then
      some (amount, blinding, memo)
    else
      none

/--
  Stateless Merkle Inclusion Proof (`siblings` with left/right direction bit).
  Allows a Stateless Validator or Light Node holding ONLY a 32-byte `commitmentRoot`
  to cryptographically verify that a private note exists in the ledger with ZERO disk I/O!
-/
structure MerkleProof where
  siblings : Array (Hash × Bool) -- `(siblingHash, isLeftSibling)`
  deriving DecidableEq, Repr

/-- Hash two 32-byte Merkle tree children with domain separation. -/
def merkleHashPair (left right : Hash) : Hash :=
  blake2bHash ("LEANCHAIN_MERKLE_NODE_V2".toUTF8 ++ left.bytes ++ right.bytes)

/-- Pure stateless verification of a `MerkleProof` against a 32-byte `root`. -/
def verifyMerkleProof (root leaf : Hash) (proof : MerkleProof) : Bool :=
  let computed := proof.siblings.foldl (init := leaf) fun cur (sib, isLeft) =>
    if isLeft then merkleHashPair sib cur else merkleHashPair cur sib
  computed == root

/-- Node operating role for deployment (Stateless Validator, Archive Node, or Light Node). -/
inductive NodeMode where
  | stateless -- O(1) RAM: 32B roots + 16 MiB Bloom filter, zero notes in RAM
  | archive   -- O(1) RAM + append-only disk archive (notes + headers streamed to /data)
  | light     -- < 2 MB RAM: verifies BFT Checkpoint headers (>2/3 Ed25519) + Merkle proofs only
  deriving DecidableEq, Repr

/-- Format a `NodeMode` cleanly for RPC and Web GUI. -/
def NodeMode.toString : NodeMode → String
  | .stateless => "STATELESS"
  | .archive   => "ARCHIVE"
  | .light     => "LIGHT"

/-! ### Storage Incentivization (Proof of Storage + Automated Dynamic Storage Vaults) -/

/-- Staked archive provider participating in the incentivized storage layer. -/
structure StorageProvider where
  pubKey           : PublicKey
  stake            : UInt64
  pricePerGbMonth  : UInt64
  challengesPassed : UInt64 := 0
  active           : Bool := true
  deriving DecidableEq, Repr

/-- Unpredictable epoch storage challenge derived from `finalizedBlockHash || providerPubKey`. -/
structure StorageChallenge where
  epochHeight     : UInt64
  epochBlockHash  : Hash
  provider        : PublicKey
  targetNoteIndex : UInt64
  deriving DecidableEq, Repr

/-- Ed25519-signed Proof of Storage proving an Archive Node holds historical encrypted data. -/
structure StorageProof where
  challenge   : StorageChallenge
  commitment  : Hash
  merkleProof : MerkleProof
  signature   : Signature
  deriving DecidableEq, Repr

/-- User's automated dynamic monthly Storage Vault (replicates encrypted history across N providers). -/
structure StorageVault where
  ownerPubKey       : PublicKey
  reserveBalance    : UInt64
  maxMonthlyFee     : UInt64
  replicationFactor : UInt64 := 100
  deriving DecidableEq, Repr

/-- Deterministically derive an unpredictable note index challenge from the finalized block hash. -/
def deriveStorageChallenge
    (epochHeight : UInt64)
    (epochBlockHash : Hash)
    (provider : PublicKey)
    (totalCommitments : UInt64) : StorageChallenge :=
  let digest := blake2bHash ("LEANCHAIN_STORAGE_CHAL_V1".toUTF8 ++ epochBlockHash.bytes ++ provider.bytes)
  let rawIdx := Crypto.readUInt64LE digest.bytes 0
  let target := if totalCommitments == 0 then 0 else rawIdx % totalCommitments
  {
    epochHeight     := epochHeight
    epochBlockHash  := epochBlockHash
    provider        := provider
    targetNoteIndex := target
  }

def storageProofSigningBytes (ch : StorageChallenge) (commitment : Hash) : ByteArray :=
  let b := "LEANCHAIN_STORAGE_PROOF_V1".toUTF8
  let b := Crypto.pushUInt64LE b ch.epochHeight
  let b := b ++ ch.epochBlockHash.bytes
  let b := b ++ ch.provider.bytes
  let b := Crypto.pushUInt64LE b ch.targetNoteIndex
  b ++ commitment.bytes

def signStorageProof (ch : StorageChallenge) (commitment : Hash) (mp : MerkleProof) (sk : ByteArray) : StorageProof :=
  {
    challenge   := ch
    commitment  := commitment
    merkleProof := mp
    signature   := ⟨Crypto.ed25519Sign (storageProofSigningBytes ch commitment) sk⟩
  }

def verifyStorageProof
    (expectedBlockHash : Hash)
    (totalCommitments : UInt64)
    (sp : StorageProof) : Bool :=
  let expected := deriveStorageChallenge sp.challenge.epochHeight expectedBlockHash sp.challenge.provider totalCommitments
  sp.challenge == expected &&
  Crypto.ed25519Verify sp.signature.bytes (storageProofSigningBytes sp.challenge sp.commitment) sp.challenge.provider.bytes

/-! ### Canonical Binary P2P Wire Codecs (Blocks & BFT Checkpoints) -/

/-- Binary reader cursor over `ByteArray`. -/
structure BinReader where
  buf : ByteArray
  pos : Nat := 0

def BinReader.readUInt64 (r : BinReader) : Option (UInt64 × BinReader) :=
  if r.pos + 8 > r.buf.size then none
  else some (Crypto.readUInt64LE r.buf r.pos, { r with pos := r.pos + 8 })

def BinReader.readBytes (r : BinReader) (n : Nat) : Option (ByteArray × BinReader) :=
  if r.pos + n > r.buf.size then none
  else some (r.buf.extract r.pos (r.pos + n), { r with pos := r.pos + n })

def BinReader.readVarBytes (r : BinReader) : Option (ByteArray × BinReader) := do
  let (len64, r1) ← r.readUInt64
  r1.readBytes len64.toNat

def encodeBlockHeader (ba : ByteArray) (h : BlockHeader) : ByteArray :=
  let ba := Crypto.pushUInt64LE ba h.height
  let ba := Crypto.pushUInt64LE ba h.round
  let ba := ba ++ h.parentHash.bytes
  let ba := ba ++ h.stateRoot.bytes
  let ba := ba ++ h.commitmentRoot.bytes
  let ba := ba ++ h.nullifierRoot.bytes
  let ba := ba ++ h.proposer.bytes
  let ba := Crypto.pushUInt64LE ba h.timestamp
  ba ++ h.proposerSig.bytes

def decodeBlockHeader (r : BinReader) : Option (BlockHeader × BinReader) := do
  let (height, r)     ← r.readUInt64
  let (round, r)      ← r.readUInt64
  let (parentHash, r) ← r.readBytes 32
  let (stateRoot, r)  ← r.readBytes 32
  let (commitRoot, r) ← r.readBytes 32
  let (nfRoot, r)     ← r.readBytes 32
  let (proposer, r)   ← r.readBytes 32
  let (timestamp, r)  ← r.readUInt64
  let (sig, r)        ← r.readBytes 64
  return ({
    height := height, round := round, parentHash := ⟨parentHash⟩,
    stateRoot := ⟨stateRoot⟩, commitmentRoot := ⟨commitRoot⟩,
    nullifierRoot := ⟨nfRoot⟩, proposer := ⟨proposer⟩,
    timestamp := timestamp, proposerSig := ⟨sig⟩
  }, r)

def encodeBlock (blk : Block) : ByteArray := Id.run do
  let mut ba := "P2P_BLK\x00".toUTF8
  ba := encodeBlockHeader ba blk.header
  ba := Crypto.pushUInt64LE ba (UInt64.ofNat blk.transactions.size)
  for tx in blk.transactions do
    match tx with
    | .privateTransfer d =>
      ba := Crypto.pushUInt64LE ba (UInt64.ofNat d.nullifiers.size)
      for nf in d.nullifiers do ba := ba ++ nf.bytes
      ba := Crypto.pushUInt64LE ba (UInt64.ofNat d.outputNotes.size)
      for note in d.outputNotes do
        ba := ba ++ note.commitment.bytes
        ba := Crypto.pushUInt64LE ba (UInt64.ofNat note.ciphertext.size)
        ba := ba ++ note.ciphertext
      ba := Crypto.pushUInt64LE ba d.fee
      ba := Crypto.pushUInt64LE ba (UInt64.ofNat d.proof.size)
      ba := ba ++ d.proof
      ba := ba ++ d.authPubKey.bytes
      ba := ba ++ d.signature.bytes
  return ba

def decodeBlock (raw : ByteArray) : Option Block := do
  if raw.size < 8 then none
  let (hdr, r0) ← decodeBlockHeader { buf := raw, pos := 8 }
  let (txCount64, r1) ← r0.readUInt64
  let mut r := r1
  let mut txs : Array Transaction := Array.mkEmpty txCount64.toNat
  for _ in [0:txCount64.toNat] do
    let (nfCount64, r') ← r.readUInt64
    r := r'
    let mut nfs : Array Hash := Array.mkEmpty nfCount64.toNat
    for _ in [0:nfCount64.toNat] do
      let (nfb, r') ← r.readBytes 32
      r := r'
      nfs := nfs.push ⟨nfb⟩
    let (outCount64, r') ← r.readUInt64
    r := r'
    let mut outs : Array EncryptedNote := Array.mkEmpty outCount64.toNat
    for _ in [0:outCount64.toNat] do
      let (cm, r') ← r.readBytes 32
      let (ct, r'') ← r'.readVarBytes
      r := r''
      outs := outs.push { commitment := ⟨cm⟩, ciphertext := ct }
    let (fee, r') ← r.readUInt64
    let (proof, rP) ← r'.readVarBytes
    let (pk, r'') ← rP.readBytes 32
    let (sig, r''') ← r''.readBytes 64
    r := r'''
    txs := txs.push (.privateTransfer {
      nullifiers := nfs, outputNotes := outs, fee := fee,
      proof := proof, authPubKey := ⟨pk⟩,
      signature := ⟨sig⟩, disclosure := none
    })
  return { header := hdr, transactions := txs }

def encodeCheckpoint (ckpt : BftCheckpoint) : ByteArray := Id.run do
  let mut ba := "P2P_CKP\x00".toUTF8
  ba := Crypto.pushUInt64LE ba ckpt.height
  ba := ba ++ ckpt.stateRoot.bytes
  ba := ba ++ ckpt.blockHash.bytes
  ba := Crypto.pushUInt64LE ba (UInt64.ofNat ckpt.votes.size)
  for v in ckpt.votes do
    ba := Crypto.pushUInt64LE ba v.height
    ba := ba ++ v.stateRoot.bytes
    ba := ba ++ v.blockHash.bytes
    ba := ba ++ v.validator.bytes
    ba := ba ++ v.signature.bytes
  return ba

def decodeCheckpoint (raw : ByteArray) : Option BftCheckpoint := do
  if raw.size < 8 then none
  let r : BinReader := { buf := raw, pos := 8 }
  let (height, r) ← r.readUInt64
  let (sr, r)     ← r.readBytes 32
  let (bh, r)     ← r.readBytes 32
  let (vc64, r)   ← r.readUInt64
  let mut cur := r
  let mut votes : Array CheckpointVote := Array.mkEmpty vc64.toNat
  for _ in [0:vc64.toNat] do
    let (vh, r1)  ← cur.readUInt64
    let (vsr, r2) ← r1.readBytes 32
    let (vbh, r3) ← r2.readBytes 32
    let (vpk, r4) ← r3.readBytes 32
    let (vsig, r5) ← r4.readBytes 64
    cur := r5
    votes := votes.push {
      height := vh, stateRoot := ⟨vsr⟩, blockHash := ⟨vbh⟩,
      validator := ⟨vpk⟩, signature := ⟨vsig⟩
    }
  return { height := height, stateRoot := ⟨sr⟩, blockHash := ⟨bh⟩, votes := votes }

/-! ### Coordinated On-Chain Software Upgrade (>2/3 PoS Stake Consensus) -/

/-- Scheduled protocol upgrade proposal (sourced from GitHub Release manifest). -/
structure UpgradePlan where
  version      : String
  targetHeight : UInt64
  downloadUrl  : String := ""
  sha256Hex    : String := ""
  deriving DecidableEq, Repr

/-- Ed25519-signed validator approval vote for a coordinated upgrade at `targetHeight`. -/
structure UpgradeVote where
  version      : String
  targetHeight : UInt64
  validator    : PublicKey
  signature    : Signature
  deriving DecidableEq, Repr

def upgradeVoteSigningBytes (version : String) (targetHeight : UInt64) : ByteArray :=
  let vb := version.toUTF8
  let b := "LEANCHAIN_UPGRADE_VOTE_V1".toUTF8
  let b := Crypto.pushUInt64LE b (UInt64.ofNat vb.size) ++ vb
  Crypto.pushUInt64LE b targetHeight

def signUpgradeVote (version : String) (targetHeight : UInt64) (pk : PublicKey) (sk : ByteArray) : UpgradeVote :=
  {
    version := version,
    targetHeight := targetHeight,
    validator := pk,
    signature := ⟨Crypto.ed25519Sign (upgradeVoteSigningBytes version targetHeight) sk⟩
  }

def verifyUpgradeVote (v : UpgradeVote) : Bool :=
  Crypto.ed25519Verify v.signature.bytes (upgradeVoteSigningBytes v.version v.targetHeight) v.validator.bytes

/-- Binary P2P wire codec for `UpgradeVote` (magic `P2P_UPG\x00`). -/
def encodeUpgradeVote (v : UpgradeVote) : ByteArray :=
  let vb := v.version.toUTF8
  let ba := "P2P_UPG\x00".toUTF8
  let ba := Crypto.pushUInt64LE ba (UInt64.ofNat vb.size) ++ vb
  let ba := Crypto.pushUInt64LE ba v.targetHeight
  let ba := ba ++ v.validator.bytes
  ba ++ v.signature.bytes

def decodeUpgradeVote (raw : ByteArray) : Option UpgradeVote := do
  if raw.size < 8 then none
  if raw.extract 0 8 != "P2P_UPG\x00".toUTF8 then none
  let r : BinReader := { buf := raw, pos := 8 }
  let (vb, r)   ← r.readVarBytes
  let (th, r)   ← r.readUInt64
  let (pk, r)   ← r.readBytes 32
  let (sig, _)  ← r.readBytes 64
  return {
    version := String.fromUTF8! vb,
    targetHeight := th,
    validator := ⟨pk⟩,
    signature := ⟨sig⟩
  }

end LeanChain
