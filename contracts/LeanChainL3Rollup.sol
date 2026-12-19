// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20 {
    function transfer(address to, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
    function approve(address spender, uint256 value) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

interface ILeanChainVerifier {
    function verifyBatchProof(
        uint64 prevHeight,
        uint64 newHeight,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes32 newCommitmentRoot,
        bytes32 newNullifierRoot,
        bytes32 withdrawalRoot,
        uint64 processedDeposits,
        bytes calldata proof
    ) external view returns (bool);
}

/**
 * @title LeanChainL3Rollup
 * @notice Minimalist, immutable-core Validium L3 Settlement & USDC Escrow contract on Arbitrum.
 *         - All transaction execution & 100% Black-Box privacy lives in pure Lean 4 off-chain.
 *         - Only 32-byte roots + cryptographic proof are posted to Arbitrum (pennies per 10,000 TXs).
 *         - Escrow accounting, deposit queue, withdrawal nullifiers, and Escape Hatch are IMMUTABLE.
 *         - Only the `verifier` contract is upgradeable, strictly gated by a public Timelock.
 */
contract LeanChainL3Rollup {
    IERC20 public immutable usdc;
    uint256 public immutable timelockDelay;
    uint256 public constant ESCAPE_HATCH_TIMEOUT = 24 hours;

    address public governance;
    address public verifier;

    // Timelocked Verifier Upgrade state (zero silent upgrades!)
    address public pendingVerifier;
    uint256 public pendingVerifierEta;

    // Verified LeanChain L3 State Roots
    uint64 public l3Height;
    bytes32 public stateRoot;
    bytes32 public commitmentRoot;
    bytes32 public nullifierRoot;
    uint256 public lastBatchTimestamp;

    // USDC Escrow & Deposit Queue
    uint256 public totalEscrowedUSDC;
    uint64 public nextDepositId;
    uint64 public processedDepositCount;

    struct DepositRecord {
        address depositor;
        uint256 amount;
        bytes32 noteCommitment;
        bool refunded;
    }
    mapping(uint64 => DepositRecord) public deposits;

    // Instant Trustless Withdrawals (Merkle root per settled batch + nullifier replay protection)
    mapping(uint64 => bytes32) public withdrawalRoots;
    mapping(bytes32 => bool) public withdrawalClaimed;

    // Reentrancy guard (1 = unlocked, 2 = locked)
    uint256 private _reentrancyStatus = 1;

    event Deposited(
        uint64 indexed depositId,
        address indexed depositor,
        uint256 amount,
        bytes32 noteCommitment,
        bytes ciphertext
    );
    event DepositedWithHook(
        uint64 indexed depositId,
        address indexed depositor,
        uint256 amount,
        bytes32 noteCommitment,
        bytes ciphertext,
        bytes encryptedHook
    );
    event BatchSettled(
        uint64 indexed newHeight,
        bytes32 stateRoot,
        bytes32 commitmentRoot,
        bytes32 nullifierRoot,
        bytes32 withdrawalRoot,
        uint64 processedDeposits
    );
    event Withdrawn(
        uint64 indexed batchHeight,
        address indexed recipient,
        uint256 amount,
        bytes32 indexed nullifier
    );
    event WithdrawnWithHook(
        uint64 indexed batchHeight,
        address indexed recipient,
        uint256 amount,
        bytes32 indexed nullifier,
        address targetContract
    );
    event WithdrawnHookFallback(
        uint64 indexed batchHeight,
        address indexed recipient,
        uint256 amount,
        bytes32 indexed nullifier,
        address targetContract
    );
    event EmergencyRefund(uint64 indexed depositId, address indexed depositor, uint256 amount);
    event EmergencyStateExit(address indexed recipient, uint256 amount, bytes32 indexed nullifier);
    event VerifierUpgradeProposed(address indexed newVerifier, uint256 executeAfter);
    event VerifierUpgraded(address indexed oldVerifier, address indexed newVerifier);
    event VerifierUpgradeCancelled(address indexed cancelledVerifier);

    modifier onlyGovernance() {
        require(msg.sender == governance, "NOT_GOVERNANCE");
        _;
    }

    modifier nonReentrant() {
        require(_reentrancyStatus == 1, "REENTRANT");
        _reentrancyStatus = 2;
        _;
        _reentrancyStatus = 1;
    }

    constructor(
        address _usdc,
        address _verifier,
        address _governance,
        uint256 _timelockDelay,
        bytes32 _genesisStateRoot
    ) {
        require(_usdc != address(0) && _verifier != address(0) && _governance != address(0), "ZERO_ADDR");
        usdc = IERC20(_usdc);
        verifier = _verifier;
        governance = _governance;
        timelockDelay = _timelockDelay;
        stateRoot = _genesisStateRoot;
        lastBatchTimestamp = block.timestamp;
    }

    /// @notice Deposit USDC on Arbitrum into the LeanChain L3 100% Black-Box privacy ledger.
    function depositUSDC(
        uint256 amount,
        bytes32 noteCommitment,
        bytes calldata ciphertext
    ) external nonReentrant returns (uint64 depositId) {
        require(amount > 0, "ZERO_AMOUNT");
        require(noteCommitment != bytes32(0), "ZERO_COMMITMENT");
        require(ciphertext.length <= 2048, "CIPHERTEXT_TOO_LARGE");

        uint256 balBefore = usdc.balanceOf(address(this));
        require(usdc.transferFrom(msg.sender, address(this), amount), "USDC_TRANSFER_FAILED");
        uint256 received = usdc.balanceOf(address(this)) - balBefore;
        require(received == amount, "UNEXPECTED_TOKEN_DELTA");
        totalEscrowedUSDC += received;

        depositId = nextDepositId++;
        deposits[depositId] = DepositRecord({
            depositor: msg.sender,
            amount: received,
            noteCommitment: noteCommitment,
            refunded: false
        });

        emit Deposited(depositId, msg.sender, received, noteCommitment, ciphertext);
    }

    /// @notice Deposit USDC on Arbitrum with an X25519-encrypted L3 hook (e.g. auto-forward to shielded address).
    ///         Arbitrum sees only opaque ciphertext; LeanChain L3 decrypts & executes atomically inside Black-Box.
    function depositUSDCWithHook(
        uint256 amount,
        bytes32 noteCommitment,
        bytes calldata ciphertext,
        bytes calldata encryptedHook
    ) external nonReentrant returns (uint64 depositId) {
        require(amount > 0, "ZERO_AMOUNT");
        require(noteCommitment != bytes32(0), "ZERO_COMMITMENT");
        require(ciphertext.length <= 2048 && encryptedHook.length <= 2048, "PAYLOAD_TOO_LARGE");

        uint256 balBefore = usdc.balanceOf(address(this));
        require(usdc.transferFrom(msg.sender, address(this), amount), "USDC_TRANSFER_FAILED");
        uint256 received = usdc.balanceOf(address(this)) - balBefore;
        require(received == amount, "UNEXPECTED_TOKEN_DELTA");
        totalEscrowedUSDC += received;

        depositId = nextDepositId++;
        deposits[depositId] = DepositRecord({
            depositor: msg.sender,
            amount: received,
            noteCommitment: noteCommitment,
            refunded: false
        });

        emit DepositedWithHook(depositId, msg.sender, received, noteCommitment, ciphertext, encryptedHook);
    }

    /// @notice Settle a Validium batch of Lean 4 blocks onto Arbitrum (only 32B roots + proof).
    function submitBatch(
        uint64 newHeight,
        bytes32 newStateRoot,
        bytes32 newCommitmentRoot,
        bytes32 newNullifierRoot,
        bytes32 withdrawalRoot,
        uint64 processedDeposits,
        bytes calldata proof
    ) external {
        require(newHeight > l3Height, "HEIGHT_NOT_INCREASING");
        require(processedDeposits >= processedDepositCount && processedDeposits <= nextDepositId, "INVALID_DEPOSIT_COUNT");

        bool ok = ILeanChainVerifier(verifier).verifyBatchProof(
            l3Height,
            newHeight,
            stateRoot,
            newStateRoot,
            newCommitmentRoot,
            newNullifierRoot,
            withdrawalRoot,
            processedDeposits,
            proof
        );
        require(ok, "INVALID_BATCH_PROOF");

        l3Height = newHeight;
        stateRoot = newStateRoot;
        commitmentRoot = newCommitmentRoot;
        nullifierRoot = newNullifierRoot;
        processedDepositCount = processedDeposits;
        lastBatchTimestamp = block.timestamp;

        if (withdrawalRoot != bytes32(0)) {
            withdrawalRoots[newHeight] = withdrawalRoot;
        }

        emit BatchSettled(
            newHeight,
            newStateRoot,
            newCommitmentRoot,
            newNullifierRoot,
            withdrawalRoot,
            processedDeposits
        );
    }

    /// @notice Trustlessly withdraw USDC on Arbitrum using a Merkle proof from any settled batch.
    function withdrawUSDC(
        uint64 batchHeight,
        address recipient,
        uint256 amount,
        bytes32 nullifier,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        require(recipient != address(0) && amount > 0, "INVALID_WITHDRAWAL");
        require(!withdrawalClaimed[nullifier], "ALREADY_CLAIMED");
        bytes32 root = withdrawalRoots[batchHeight];
        require(root != bytes32(0), "UNKNOWN_WITHDRAWAL_ROOT");

        bytes32 leaf = keccak256(abi.encodePacked("LC_WD_V2", recipient, amount, nullifier));
        require(_verifyMerkleProof(merkleProof, root, leaf), "INVALID_MERKLE_PROOF");

        withdrawalClaimed[nullifier] = true;
        require(totalEscrowedUSDC >= amount, "INSUFFICIENT_ESCROW");
        totalEscrowedUSDC -= amount;

        require(usdc.transfer(recipient, amount), "USDC_TRANSFER_FAILED");
        emit Withdrawn(batchHeight, recipient, amount, nullifier);
    }

    /// @notice Trustlessly withdraw USDC from LeanChain Black-Box and atomically execute an Arbitrum DeFi/Bridge hook
    ///         (e.g. Aave V3 supply or cross-chain Optimism bridge).
    ///         H4 Hardening:
    ///         - Reentrancy guarded & Checks-Effects-Interactions before external call.
    ///         - Strict balance-delta cap: external call can NEVER drain more than `amount`.
    ///         - Allowance strictly reset to 0 after call.
    ///         - Safe fallback: if the external hook reverts, `amount` is transferred directly to `recipient`
    ///           so user funds can NEVER be trapped by a failing target contract!
    function withdrawUSDCWithHook(
        uint64 batchHeight,
        address recipient,
        uint256 amount,
        bytes32 nullifier,
        address targetContract,
        bytes calldata hookCallData,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        require(recipient != address(0) && targetContract != address(0) && amount > 0, "INVALID_HOOK_WITHDRAWAL");
        require(targetContract != address(this) && targetContract != address(usdc), "FORBIDDEN_TARGET");
        require(!withdrawalClaimed[nullifier], "ALREADY_CLAIMED");
        bytes32 root = withdrawalRoots[batchHeight];
        require(root != bytes32(0), "UNKNOWN_WITHDRAWAL_ROOT");

        bytes32 leaf = keccak256(
            abi.encodePacked("LC_HOOK_V2", recipient, amount, nullifier, targetContract, keccak256(hookCallData))
        );
        require(_verifyMerkleProof(merkleProof, root, leaf), "INVALID_MERKLE_PROOF");

        withdrawalClaimed[nullifier] = true;
        require(totalEscrowedUSDC >= amount, "INSUFFICIENT_ESCROW");
        totalEscrowedUSDC -= amount;

        if (_executeSafeHook(recipient, amount, targetContract, hookCallData)) {
            emit WithdrawnWithHook(batchHeight, recipient, amount, nullifier, targetContract);
        } else {
            emit WithdrawnHookFallback(batchHeight, recipient, amount, nullifier, targetContract);
        }
    }

    function _executeSafeHook(
        address recipient,
        uint256 amount,
        address targetContract,
        bytes calldata hookCallData
    ) internal returns (bool) {
        uint256 balBefore = usdc.balanceOf(address(this));
        require(usdc.approve(targetContract, 0), "USDC_APPROVE_ZERO_FAILED");
        require(usdc.approve(targetContract, amount), "USDC_APPROVE_FAILED");
        (bool ok, ) = targetContract.call(hookCallData);
        require(usdc.approve(targetContract, 0), "USDC_APPROVE_RESET_FAILED");
        uint256 balAfter = usdc.balanceOf(address(this));

        if (!ok) {
            require(balAfter >= balBefore, "HOOK_REVERT_BALANCE_MISMATCH");
            require(usdc.transfer(recipient, amount), "USDC_FALLBACK_FAILED");
            return false;
        }
        uint256 spent = balBefore > balAfter ? (balBefore - balAfter) : 0;
        require(spent <= amount, "HOOK_OVERSPEND");
        if (spent < amount) {
            require(usdc.transfer(recipient, amount - spent), "USDC_LEFTOVER_FAILED");
        }
        return true;
    }

    /// @notice Escape Hatch (Unprocessed Deposits): if the L3 sequencer halts for >24h, reclaim unprocessed deposits directly on Arbitrum.
    function emergencyWithdrawDeposit(uint64 depositId) external nonReentrant {
        require(block.timestamp >= lastBatchTimestamp + ESCAPE_HATCH_TIMEOUT, "SEQUENCER_ACTIVE");
        require(depositId >= processedDepositCount && depositId < nextDepositId, "ALREADY_PROCESSED");
        DepositRecord storage rec = deposits[depositId];
        require(rec.depositor == msg.sender, "NOT_DEPOSITOR");
        require(!rec.refunded, "ALREADY_REFUNDED");

        rec.refunded = true;
        totalEscrowedUSDC -= rec.amount;
        require(usdc.transfer(msg.sender, rec.amount), "USDC_REFUND_FAILED");
        emit EmergencyRefund(depositId, msg.sender, rec.amount);
    }

    /// @notice General Escape Hatch (Processed Balances — H4): if the L3 sequencer halts for >24h,
    ///         ANY user with a settled balance committed in the latest `commitmentRoot` can exit
    ///         directly from Arbitrum Escrow using a Merkle inclusion proof.
    function emergencyExitFromCommitmentRoot(
        address recipient,
        uint256 amount,
        bytes32 nullifier,
        bytes32[] calldata merkleProof
    ) external nonReentrant {
        require(block.timestamp >= lastBatchTimestamp + ESCAPE_HATCH_TIMEOUT, "SEQUENCER_ACTIVE");
        require(recipient != address(0) && amount > 0, "INVALID_EXIT");
        require(!withdrawalClaimed[nullifier], "ALREADY_CLAIMED");
        require(commitmentRoot != bytes32(0), "NO_COMMITMENT_ROOT");

        bytes32 leaf = keccak256(abi.encodePacked("LC_EXIT_V2", recipient, amount, nullifier));
        require(_verifyMerkleProof(merkleProof, commitmentRoot, leaf), "INVALID_MERKLE_PROOF");

        withdrawalClaimed[nullifier] = true;
        require(totalEscrowedUSDC >= amount, "INSUFFICIENT_ESCROW");
        totalEscrowedUSDC -= amount;

        require(usdc.transfer(recipient, amount), "USDC_EXIT_FAILED");
        emit EmergencyStateExit(recipient, amount, nullifier);
    }

    // --- Timelocked Verifier Upgrade Governance ---

    function proposeVerifierUpgrade(address newVerifier) external onlyGovernance {
        require(newVerifier != address(0), "ZERO_VERIFIER");
        pendingVerifier = newVerifier;
        pendingVerifierEta = block.timestamp + timelockDelay;
        emit VerifierUpgradeProposed(newVerifier, pendingVerifierEta);
    }

    function executeVerifierUpgrade() external onlyGovernance {
        require(pendingVerifier != address(0), "NO_PENDING_UPGRADE");
        require(block.timestamp >= pendingVerifierEta, "TIMELOCK_ACTIVE");
        address old = verifier;
        verifier = pendingVerifier;
        pendingVerifier = address(0);
        pendingVerifierEta = 0;
        emit VerifierUpgraded(old, verifier);
    }

    function cancelVerifierUpgrade() external onlyGovernance {
        address cancelled = pendingVerifier;
        require(cancelled != address(0), "NO_PENDING_UPGRADE");
        pendingVerifier = address(0);
        pendingVerifierEta = 0;
        emit VerifierUpgradeCancelled(cancelled);
    }

    function _verifyMerkleProof(
        bytes32[] calldata proof,
        bytes32 root,
        bytes32 leaf
    ) internal pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 sibling = proof[i];
            if (computed <= sibling) {
                computed = keccak256(abi.encodePacked(computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(sibling, computed));
            }
        }
        return computed == root;
    }
}
