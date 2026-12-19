// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./LeanChainL3Rollup.sol";

/**
 * @title LeanChainQuorumVerifier
 * @notice Threshold (M-of-N) ECDSA Verifier for LeanChain L3 batches on Arbitrum.
 *         - Supports 1-of-1 bootstrapping as well as production M-of-N validator quorums (e.g. 2-of-3, 3-of-5).
 *         - Enforces EIP-2 low-s malleability protection and strictly increasing distinct signers.
 *         - Supports timelocked signer rotation & emergency pause circuit breaker.
 *         - Seamlessly swappable via the Rollup's Timelock to a full BN254 Groth16 / Plonky3 ZK Verifier.
 */
contract LeanChainQuorumVerifier is ILeanChainVerifier {
    uint256 private constant HALF_CURVE_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    uint256 public immutable l3ChainId;
    uint256 public immutable timelockDelay;
    address public governance;
    bool public paused;

    mapping(address => bool) public isSigner;
    uint256 public signerCount;
    uint256 public threshold;

    // Timelocked signer/threshold rotation
    bytes32 public pendingUpdateHash;
    uint256 public pendingUpdateEta;

    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);
    event ThresholdUpdated(uint256 oldThreshold, uint256 newThreshold);
    event SignerUpdateProposed(bytes32 indexed updateHash, uint256 executeAfter);
    event SignerUpdateCancelled(bytes32 indexed updateHash);
    event PausedSet(bool paused);

    modifier onlyGovernance() {
        require(msg.sender == governance, "NOT_GOVERNANCE");
        _;
    }

    constructor(
        address[] memory _signers,
        uint256 _threshold,
        uint256 _l3ChainId,
        address _governance,
        uint256 _timelockDelay
    ) {
        require(_signers.length > 0, "NO_SIGNERS");
        require(_threshold > 0 && _threshold <= _signers.length, "INVALID_THRESHOLD");
        require(_governance != address(0), "ZERO_GOV");
        l3ChainId = _l3ChainId;
        governance = _governance;
        timelockDelay = _timelockDelay;
        threshold = _threshold;
        for (uint256 i = 0; i < _signers.length; i++) {
            address s = _signers[i];
            require(s != address(0) && !isSigner[s], "INVALID_OR_DUP_SIGNER");
            isSigner[s] = true;
            signerCount++;
            emit SignerAdded(s);
        }
    }

    function setPaused(bool _paused) external onlyGovernance {
        paused = _paused;
        emit PausedSet(_paused);
    }

    function proposeSignerUpdate(
        address[] calldata toAdd,
        address[] calldata toRemove,
        uint256 newThreshold
    ) external onlyGovernance {
        bytes32 h = keccak256(abi.encode(toAdd, toRemove, newThreshold));
        pendingUpdateHash = h;
        pendingUpdateEta = block.timestamp + timelockDelay;
        emit SignerUpdateProposed(h, pendingUpdateEta);
    }

    function executeSignerUpdate(
        address[] calldata toAdd,
        address[] calldata toRemove,
        uint256 newThreshold
    ) external onlyGovernance {
        bytes32 h = keccak256(abi.encode(toAdd, toRemove, newThreshold));
        require(pendingUpdateHash != bytes32(0) && pendingUpdateHash == h, "MISMATCH_PENDING");
        require(block.timestamp >= pendingUpdateEta, "TIMELOCK_ACTIVE");
        pendingUpdateHash = bytes32(0);
        pendingUpdateEta = 0;

        for (uint256 i = 0; i < toRemove.length; i++) {
            address s = toRemove[i];
            if (isSigner[s]) {
                isSigner[s] = false;
                signerCount--;
                emit SignerRemoved(s);
            }
        }
        for (uint256 i = 0; i < toAdd.length; i++) {
            address s = toAdd[i];
            require(s != address(0) && !isSigner[s], "INVALID_OR_DUP_SIGNER");
            isSigner[s] = true;
            signerCount++;
            emit SignerAdded(s);
        }
        require(newThreshold > 0 && newThreshold <= signerCount, "INVALID_THRESHOLD");
        uint256 oldT = threshold;
        threshold = newThreshold;
        emit ThresholdUpdated(oldT, newThreshold);
    }

    function cancelSignerUpdate() external onlyGovernance {
        bytes32 h = pendingUpdateHash;
        require(h != bytes32(0), "NO_PENDING_UPDATE");
        pendingUpdateHash = bytes32(0);
        pendingUpdateEta = 0;
        emit SignerUpdateCancelled(h);
    }

    function batchDigest(
        uint64 prevHeight,
        uint64 newHeight,
        bytes32 prevStateRoot,
        bytes32 newStateRoot,
        bytes32 newCommitmentRoot,
        bytes32 newNullifierRoot,
        bytes32 withdrawalRoot,
        uint64 processedDeposits
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "LEANCHAIN_L3_BATCH_V1",
                l3ChainId,
                prevHeight,
                newHeight,
                prevStateRoot,
                newStateRoot,
                newCommitmentRoot,
                newNullifierRoot,
                withdrawalRoot,
                processedDeposits
            )
        );
    }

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
    ) external view override returns (bool) {
        if (paused) return false;
        if (proof.length == 0 || proof.length % 65 != 0) return false;
        uint256 sigCount = proof.length / 65;
        if (sigCount < threshold) return false;

        bytes32 digest = batchDigest(
            prevHeight,
            newHeight,
            prevStateRoot,
            newStateRoot,
            newCommitmentRoot,
            newNullifierRoot,
            withdrawalRoot,
            processedDeposits
        );
        bytes32 ethSigned = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        address lastSigner = address(0);
        uint256 validCount = 0;
        for (uint256 i = 0; i < sigCount; i++) {
            uint256 off = i * 65;
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly {
                r := calldataload(add(proof.offset, off))
                s := calldataload(add(proof.offset, add(off, 32)))
                v := byte(0, calldataload(add(proof.offset, add(off, 64))))
            }
            if (uint256(s) > HALF_CURVE_ORDER) return false;
            if (v < 27) v += 27;
            if (v != 27 && v != 28) return false;
            address recovered = ecrecover(ethSigned, v, r, s);
            if (recovered == address(0) || recovered <= lastSigner) return false;
            lastSigner = recovered;
            if (isSigner[recovered]) {
                validCount++;
            }
        }
        return validCount >= threshold;
    }
}
