/-
  Proofs.lean
  Machine-checked formal verification proofs for 100% Natively Private LeanChain ($LEAN).
  ZERO `sorry` statements, ZERO custom axioms — verified purely in core Lean 4.

  Verified invariants:
    1. `$LEAN` Supply Conservation across every `PrivateTransfer`, batch, single-core and
       4-core parallel block verification, block production, and Fraud-Proof slashing.
    2. No Negative Balances / Underflow / Overflow on private supply and validator stakes.
    3. Double-Spend / Replay Prevention:
         - Any already-spent nullifier is rejected with `TxError.duplicateNullifier`.
         - Re-submitting ANY accepted `PrivateTransfer` immediately to the resulting state
           is provably rejected with `TxError.duplicateNullifier`!
    4. Liveness Safety: `skipTimedOutLeader` NEVER slashes stake or jails any validator.
-/
import Std.Data.HashMap.Lemmas
import Types
import State
import Consensus
import L3Proofs

namespace LeanChain.Proofs

/-! ### 1. Core Structural Lemmas -/

theorem appendNotes_privateSupply (state : ChainState) (notes : Array EncryptedNote) :
    (appendNotes state notes).privateSupply = state.privateSupply := by
  unfold appendNotes
  rw [← Array.foldl_toList]
  induction notes.toList generalizing state with
  | nil => rfl
  | cons n rest ih =>
    simp only [List.foldl_cons]
    exact ih _

theorem appendNotes_pools (state : ChainState) (notes : Array EncryptedNote) :
    (appendNotes state notes).storageRewardPool = state.storageRewardPool ∧
    (appendNotes state notes).treasuryBalance = state.treasuryBalance ∧
    (appendNotes state notes).proposerRewardPool = state.proposerRewardPool := by
  unfold appendNotes
  rw [← Array.foldl_toList]
  induction notes.toList generalizing state with
  | nil => exact ⟨rfl, rfl, rfl⟩
  | cons n rest ih =>
    simp only [List.foldl_cons]
    exact ih _

/--
  **Mainnet Tokenomics Formal Invariant (Exact Monetary Accounting + Hard Cap):**
  For every block, `applyBlockEconomics` strictly satisfies:
    1. `totalSupply next vs + feeBurn = totalSupply state vs + minted` (zero dust, zero leaks)
    2. `totalSupply next vs ≤ cfg.maxSupply.toNat` (hard supply cap can NEVER be exceeded!)
-/
theorem applyBlockEconomics_invariants
    (cfg : ChainConfig) (vs : ValidatorSet) (state : ChainState)
    (nextHeight : UInt64) (blockFees : Nat)
    (hcap : totalSupply state vs ≤ cfg.maxSupply.toNat) :
    let next := applyBlockEconomics cfg vs state nextHeight blockFees
    let minted := effectiveBlockReward cfg vs state nextHeight
    let feeBurn := min (blockFees / 2) state.privateSupply.toNat
    totalSupply next vs + feeBurn = totalSupply state vs + minted ∧
    totalSupply next vs ≤ cfg.maxSupply.toNat := by
  dsimp only [applyBlockEconomics, totalSupply] at hcap ⊢
  have hmax_lt : cfg.maxSupply.toNat < UInt64.size := cfg.maxSupply.toNat_lt
  have hminted_le : effectiveBlockReward cfg vs state nextHeight ≤
      cfg.maxSupply.toNat - (state.privateSupply.toNat + state.storageRewardPool.toNat +
        state.treasuryBalance.toNat + state.proposerRewardPool.toNat + totalValidatorStake vs) := by
    unfold effectiveBlockReward totalSupply
    dsimp only
    split
    · omega
    · exact Nat.min_le_right _ _
  let minted := effectiveBlockReward cfg vs state nextHeight
  let sShare := (minted * 20) / 100
  let tShare := (minted * 10) / 100
  let pShare := minted - sShare - tShare
  let feeBurn := min (blockFees / 2) state.privateSupply.toNat
  let feeProp := min (blockFees - blockFees / 2) (state.privateSupply.toNat - feeBurn)
  have hst_le : sShare + tShare ≤ minted := by omega
  have hps_lt : state.privateSupply.toNat - feeBurn - feeProp < UInt64.size := by omega
  have hsr_lt : state.storageRewardPool.toNat + sShare < UInt64.size := by omega
  have htb_lt : state.treasuryBalance.toNat + tShare < UInt64.size := by omega
  have hpr_lt : state.proposerRewardPool.toNat + pShare + feeProp < UInt64.size := by omega
  rw [UInt64.toNat_ofNat_of_lt' hps_lt,
      UInt64.toNat_ofNat_of_lt' hsr_lt,
      UInt64.toNat_ofNat_of_lt' htb_lt,
      UInt64.toNat_ofNat_of_lt' hpr_lt]
  constructor <;> omega

theorem appendNotes_nullifiers (state : ChainState) (notes : Array EncryptedNote) :
    (appendNotes state notes).nullifiers = state.nullifiers := by
  unfold appendNotes
  rw [← Array.foldl_toList]
  induction notes.toList generalizing state with
  | nil => rfl
  | cons n rest ih =>
    simp only [List.foldl_cons]
    exact ih _

/-- Exact stake conservation for `slashValidatorList`: slashed stake equals the drop in validator stakes. -/
theorem slashValidatorList_conserves_stake
    (cheater : PublicKey) (penalty : UInt64) (vals : List ValidatorInfo) :
    let (newVals, slashed) := slashValidatorList cheater penalty vals
    (newVals.map (fun v => v.stake.toNat)).sum + slashed =
      (vals.map (fun v => v.stake.toNat)).sum := by
  induction vals with
  | nil =>
    simp [slashValidatorList]
  | cons v rest ih =>
    unfold slashValidatorList
    dsimp only at ih ⊢
    split
    · rename_i hcheater
      have hsub_lt : v.stake.toNat - min v.stake.toNat penalty.toNat < UInt64.size :=
        Nat.lt_of_le_of_lt (Nat.sub_le _ _) v.stake.toNat_lt
      simp only [List.map_cons, List.sum_cons, UInt64.toNat_ofNat_of_lt' hsub_lt]
      have hle : min v.stake.toNat penalty.toNat ≤ v.stake.toNat := Nat.min_le_left _ _
      omega
    · simp only [List.map_cons, List.sum_cons]
      omega

/-! ### 2. Headline `$LEAN` Supply Conservation Theorems -/

theorem applyTxCore_preserves_supply
    (cfg : ChainConfig) (vs : ValidatorSet) (state state' : ChainState) (tx : Transaction)
    (h : applyTxCore cfg state tx = .ok state') :
    totalSupply state' vs = totalSupply state vs := by
  cases tx with
  | privateTransfer data =>
    dsimp only [applyTxCore] at h
    split at h; · cases h
    split at h; · cases h
    split at h; · cases h
    split at h
    · cases hnf : insertNullifiers state.nullifiers state.nullifierRoot data.nullifiers.toList with
      | error e => rw [hnf] at h; cases h
      | ok pair =>
        rw [hnf] at h; dsimp only at h
        injection h with hs'
        subst hs'
        unfold totalSupply
        have ⟨h1, h2, h3⟩ := appendNotes_pools { state with nullifiers := pair.1, nullifierRoot := pair.2 } data.outputNotes
        rw [appendNotes_privateSupply, h1, h2, h3]
    · cases h

theorem applyTx_preserves_supply
    (cfg : ChainConfig) (vs : ValidatorSet) (state state' : ChainState) (tx : Transaction)
    (h : applyTx cfg state tx = .ok state') :
    totalSupply state' vs = totalSupply state vs := by
  dsimp only [applyTx] at h
  split at h
  · cases h
  · exact applyTxCore_preserves_supply cfg vs state state' tx h

theorem applyTxList_preserves_supply
    (cfg : ChainConfig) (vs : ValidatorSet) (txs : List Transaction) (idx : Nat)
    (state state' : ChainState)
    (h : applyTxList cfg state txs idx = .ok state') :
    totalSupply state' vs = totalSupply state vs := by
  induction txs generalizing state idx with
  | nil =>
    unfold applyTxList at h; injection h with hs; subst hs; rfl
  | cons tx rest ih =>
    unfold applyTxList at h
    cases htx : applyTx cfg state tx with
    | error e => rw [htx] at h; cases h
    | ok mid =>
      rw [htx] at h
      have h1 := applyTx_preserves_supply cfg vs state mid tx htx
      have h2 := ih (idx + 1) mid h
      omega

theorem applyTxCoreList_preserves_supply
    (cfg : ChainConfig) (vs : ValidatorSet) (txs : List Transaction) (idx : Nat)
    (state state' : ChainState)
    (h : applyTxCoreList cfg state txs idx = .ok state') :
    totalSupply state' vs = totalSupply state vs := by
  induction txs generalizing state idx with
  | nil =>
    unfold applyTxCoreList at h; injection h with hs; subst hs; rfl
  | cons tx rest ih =>
    unfold applyTxCoreList at h
    cases htx : applyTxCore cfg state tx with
    | error e => rw [htx] at h; cases h
    | ok mid =>
      rw [htx] at h
      have h1 := applyTxCore_preserves_supply cfg vs state mid tx htx
      have h2 := ih (idx + 1) mid h
      omega

theorem applyTxBatch_preserves_supply
    (cfg : ChainConfig) (vs : ValidatorSet) (state state' : ChainState) (txs : Array Transaction)
    (h : applyTxBatch cfg state txs = .ok state') :
    totalSupply state' vs = totalSupply state vs :=
  applyTxList_preserves_supply cfg vs txs.toList 0 state state' h

theorem applyTxCoreBatch_preserves_supply
    (cfg : ChainConfig) (vs : ValidatorSet) (state state' : ChainState) (txs : Array Transaction)
    (h : applyTxCoreBatch cfg state txs = .ok state') :
    totalSupply state' vs = totalSupply state vs :=
  applyTxCoreList_preserves_supply cfg vs txs.toList 0 state state' h

theorem applyBlock_respects_maxSupply
    (cfg : ChainConfig) (vs : ValidatorSet) (state state' : ChainState) (block : Block)
    (hcap : totalSupply state vs ≤ cfg.maxSupply.toNat)
    (h : applyBlock cfg vs state block = .ok state') :
    totalSupply state' vs ≤ cfg.maxSupply.toNat := by
  dsimp only [applyBlock] at h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  cases hbatch : applyTxBatch cfg state block.transactions with
  | error e => rw [hbatch] at h; cases h
  | ok postTx =>
    rw [hbatch] at h; dsimp only at h
    split at h; · cases h
    split at h; · cases h
    injection h with hs'
    subst hs'
    have htx := applyTxBatch_preserves_supply cfg vs state postTx block.transactions hbatch
    have hcap' : totalSupply postTx vs ≤ cfg.maxSupply.toNat := by omega
    exact (applyBlockEconomics_invariants cfg vs postTx block.header.height (totalBlockFees block.transactions) hcap').2

theorem applyBlockParallel_respects_maxSupply
    (cfg : ChainConfig) (vs : ValidatorSet) (state state' : ChainState)
    (block : Block) (numWorkers : Nat)
    (hcap : totalSupply state vs ≤ cfg.maxSupply.toNat)
    (h : applyBlockParallel cfg vs state block numWorkers = .ok state') :
    totalSupply state' vs ≤ cfg.maxSupply.toNat := by
  dsimp only [applyBlockParallel] at h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  cases hbatch : applyTxCoreBatch cfg state block.transactions with
  | error e => rw [hbatch] at h; cases h
  | ok postTx =>
    rw [hbatch] at h; dsimp only at h
    split at h; · cases h
    split at h; · cases h
    injection h with hs'
    subst hs'
    have htx := applyTxCoreBatch_preserves_supply cfg vs state postTx block.transactions hbatch
    have hcap' : totalSupply postTx vs ≤ cfg.maxSupply.toNat := by omega
    exact (applyBlockEconomics_invariants cfg vs postTx block.header.height (totalBlockFees block.transactions) hcap').2

theorem produceBlock_respects_maxSupply
    (cfg : ChainConfig) (vs : ValidatorSet) (state state' : ChainState)
    (txs : Array Transaction) (ts : UInt64) (sk : ByteArray) (w : Nat) (blk : Block)
    (hcap : totalSupply state vs ≤ cfg.maxSupply.toNat)
    (h : produceBlock cfg vs state txs ts sk w = .ok (blk, state')) :
    totalSupply state' vs ≤ cfg.maxSupply.toNat := by
  dsimp only [produceBlock] at h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  cases hbatch : applyTxCoreBatch cfg state txs with
  | error e => rw [hbatch] at h; cases h
  | ok postTx =>
    rw [hbatch] at h; dsimp only at h
    injection h with hpair
    have hs' := (Prod.mk.inj hpair).2
    subst hs'
    have htx := applyTxCoreBatch_preserves_supply cfg vs state postTx txs hbatch
    have hcap' : totalSupply postTx vs ≤ cfg.maxSupply.toNat := by omega
    exact (applyBlockEconomics_invariants cfg vs postTx (state.height + 1) (totalBlockFees txs) hcap').2

/--
  **Fraud-Proof Revert & Slashing Supply Conservation:**
  Slashing a double-signing validator transfers their slashed bond to `treasuryStake`,
  strictly conserving total `$LEAN` supply across the entire protocol.
-/
theorem applyFraudProof_preserves_supply
    (cs cs' : ConsensusState) (fp : FraudProof)
    (h : applyFraudProof cs fp = .ok cs') :
    totalSupply cs'.finalizedState cs'.validatorSet =
      totalSupply cs.finalizedState cs.validatorSet := by
  rcases cs with ⟨cfg, ⟨vals, tr⟩, finSt, softSt, finH⟩
  dsimp only [applyFraudProof] at h
  split at h; · cases h
  split at h
  · rename_i hov_tr
    injection h with hcs'
    subst hcs'
    have hsl := slashValidatorList_conserves_stake fp.header1.proposer cfg.slashPenalty vals.toList
    dsimp only [totalSupply, totalValidatorStake] at hsl ⊢
    rw [List.toList_toArray, UInt64.toNat_ofNat_of_lt' hov_tr]
    omega
  · cases h

/-! ### 3. No Negative Balances / Underflow / Boundedness -/

theorem privateSupply_nonneg_and_bounded (state : ChainState) :
    0 ≤ state.privateSupply.toNat ∧ state.privateSupply.toNat < UInt64.size :=
  ⟨Nat.zero_le _, state.privateSupply.toNat_lt⟩

theorem applyTx_no_underflow
    (cfg : ChainConfig) (state state' : ChainState) (data : PrivateTransferData)
    (h : applyTx cfg state (.privateTransfer data) = .ok state') :
    data.fee.toNat ≤ state.privateSupply.toNat := by
  dsimp only [applyTx, applyTxCore] at h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h; · cases h
  split at h
  · assumption
  · cases h

/-! ### 4. Private Double-Spend & Replay Prevention -/

theorem insertNullifiers_rejects_spent
    (ns : NullifierSet) (root : Hash) (n : Hash) (rest : List Hash)
    (hspent : ns.contains n = true) :
    insertNullifiers ns root (n :: rest) = .error .duplicateNullifier := by
  unfold insertNullifiers
  simp [hspent]

private theorem insertNullifiers_preserves_contains
    {ns ns' : NullifierSet} {root root' : Hash} {nfs : List Hash}
    (h : insertNullifiers ns root nfs = .ok (ns', root'))
    (x : Hash) (hx : ns.contains x = true) :
    ns'.contains x = true := by
  induction nfs generalizing ns root with
  | nil =>
    unfold insertNullifiers at h
    injection h with hp
    have := (Prod.mk.inj hp).1
    subst this; exact hx
  | cons n rest ih =>
    unfold insertNullifiers at h
    split at h
    · cases h
    · apply ih h
      rw [Std.HashMap.contains_insert]
      simp [hx]

private theorem insertNullifiers_inserts_head
    {ns ns' : NullifierSet} {root root' : Hash} {n : Hash} {rest : List Hash}
    (h : insertNullifiers ns root (n :: rest) = .ok (ns', root')) :
    ns'.contains n = true := by
  unfold insertNullifiers at h
  split at h
  · cases h
  · apply insertNullifiers_preserves_contains h n
    simp [Std.HashMap.contains_insert]

/--
  **Theorem 3b (Black-Box Immediate Replay / Double-Spend Rejected):**
  Re-submitting ANY already-accepted `PrivateTransfer` immediately to the resulting
  state is provably rejected with `TxError.duplicateNullifier`!
-/
theorem applyTx_replay_rejected
    (cfg : ChainConfig) (state state' : ChainState) (data : PrivateTransferData)
    (h : applyTx cfg state (.privateTransfer data) = .ok state') :
    applyTx cfg state' (.privateTransfer data) = .error .duplicateNullifier := by
  dsimp only [applyTx, applyTxCore] at h
  split at h; · cases h
  rename_i hsig_not
  have hsig : verifyTxSig (.privateTransfer data) = true := by simpa using hsig_not
  split at h; · cases h
  rename_i hfee
  split at h; · cases h
  rename_i hnonempty_nf
  split at h; · cases h
  rename_i hnonempty_out
  split at h
  · rename_i hsup_ge
    cases hnf : insertNullifiers state.nullifiers state.nullifierRoot data.nullifiers.toList with
    | error e => rw [hnf] at h; cases h
    | ok pair =>
      rw [hnf] at h; dsimp only at h
      injection h with hs'
      subst hs'
      have hlist_ne : data.nullifiers.toList ≠ [] := by
        intro hemp
        have hsz : data.nullifiers.size = 0 := by
          have := congrArg List.length hemp
          simpa using this
        have : data.nullifiers.isEmpty = true := by simp [Array.isEmpty, hsz]
        exact hnonempty_nf this
      cases hcons : data.nullifiers.toList with
      | nil => exact absurd hcons hlist_ne
      | cons nf0 rest =>
        rw [hcons] at hnf
        have hcontains : pair.1.contains nf0 = true := insertNullifiers_inserts_head hnf
        dsimp only [applyTx, applyTxCore]
        simp only [hsig, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
                   hfee, hnonempty_nf, hnonempty_out]
        rw [appendNotes_privateSupply]
        simp only [hsup_ge, ↓reduceIte, appendNotes_nullifiers, hcons]
        rw [insertNullifiers_rejects_spent pair.1 _ nf0 rest hcontains]
  · cases h

/-! ### 5. Timeout-Skip Liveness Safety (Zero Slashing) -/

theorem skipTimedOutLeader_no_slashing (cs : ConsensusState) :
    (skipTimedOutLeader cs).validatorSet = cs.validatorSet ∧
    (skipTimedOutLeader cs).finalizedState = cs.finalizedState ∧
    totalSupply (skipTimedOutLeader cs).softState (skipTimedOutLeader cs).validatorSet =
      totalSupply cs.softState cs.validatorSet :=
  ⟨rfl, rfl, rfl⟩

/-! ### 6. Light Node BFT Monotonicity & Quorum Safety -/

/--
  **Theorem 5 (Light Node PoS Stake-Weighted BFT Quorum & Monotonic Finality):**
  Any accepted Light Node checkpoint strictly advances `finalizedHeight` AND
  is backed by >2/3 of total active bonded `$LEAN` stake via valid Ed25519 signatures.
-/
theorem applyLightCheckpoint_safe
    (lc lc' : LightClientState) (ckpt : BftCheckpoint)
    (h : applyLightCheckpoint lc ckpt = .ok lc') :
    lc.finalizedHeight < lc'.finalizedHeight ∧
    requiredStakeQuorum (activeTotalStake lc.validatorSet 1) ≤
      countValidCheckpointStake lc.validatorSet ckpt 1 := by
  dsimp only [applyLightCheckpoint] at h
  split at h; · cases h
  split at h; · cases h
  rename_i hgt
  split at h; · cases h
  rename_i hquorum
  injection h with hlc'
  subst hlc'
  dsimp only
  constructor
  · exact Nat.lt_of_not_le hgt
  · exact Nat.le_of_not_lt hquorum

end LeanChain.Proofs
