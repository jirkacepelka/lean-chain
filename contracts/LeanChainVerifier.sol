// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./LeanChainL3Rollup.sol";

/**
 * @title LeanChainQuorumVerifier
 * @notice Testnet/Bootstrapping Verifier for LeanChain L3 batches on Arbitrum Sepolia.
 *         Verifies ECDSA attestation signatures from authorized L3 Sequencer/Validator signers
 *         over the exact Lean 4 batch commitment digest.
 *         Designed to be seamlessly swapped via the Rollup's Timelock to a full BN254 Groth16
 *         ZK-SNARK Verifier without migrating a single USDC in Escrow!
 */
contract LeanChainQuorumVerifier is ILeanChainVerifier {
    address public immutable signer;
    uint256 public immutable l3ChainId;

    constructor(address _signer, uint256 _l3ChainId) {
        require(_signer != address(0), "ZERO_SIGNER");
        signer = _signer;
        l3ChainId = _l3ChainId;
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
        if (proof.length != 65) return false;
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
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(proof.offset)
            s := calldataload(add(proof.offset, 32))
            v := byte(0, calldataload(add(proof.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return false;
        address recovered = ecrecover(ethSigned, v, r, s);
        return recovered != address(0) && recovered == signer;
    }
}
