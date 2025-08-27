// SPDX-Identifier-License: MIT

pragma solidity ^0.8.24;

import { IVerifier } from "./IVerifier.sol";
import { IncrementalMerkleTree } from "./IncrementalMerkleTree.sol";

contract Mixer is IncrementalMerkleTree {
    IVerifier public immutable i_verifier;

    uint256 public constant DENOMINATION = 0.001 ether;

    // mapping of commitments to their status
    mapping(bytes32 => bool) public s_commitments;
    mapping(bytes32 => bool) public s_nullifierHashes;

    // events
    event Deposit(bytes32 indexed commitment, uint32 indexed leafIndex, uint256 timestamp);
    event Withdrawal(address to, bytes32 nullifierHash);

    // errors
    error Mixer__CommitmentAlreadyAdded(bytes32 commitment);
    error Mixer__DepositAmountNotCorrect(uint256 amountSent, uint256 amountExpected);
    error Mixer__UnknownRoot(bytes32 root);

    constructor(IVerifier _verifier, uint32 _merkleTreeDepth, Poseidon2 _hasher) IncrementalMerkleTree(_merkleTreeDepth, _hasher) {
        i_verifier = _verifier;
    }

    /// @dev Deposit funds into the contract. The caller must send (for ETH) or approve (for ERC20) value equal to or `denomination` of this instance.
    /// @param _commitment the poseiden commitment (nullifier + secret) -  generated off-chain
    function deposit(bytes32 _commitment) external payable {
        // Check if commitment has already been used so we can prevent double spending
        if (s_commitments[_commitment]) {
            revert Mixer__CommitmentAlreadyAdded(_commitment);
        }
        // allow to user to send ETH and make sure it's correct fixed amount (denomination)
        if (msg.value != DENOMINATION) {
            revert Mixer__DepositAmountNotCorrect(msg.value, DENOMINATION);
        }

        // add the commitment to the added commitments mapping
        s_commitments[_commitment] = true;

        // insert the commitment into the Merkle tree
        uint32 insertedIndex = _insert(_commitment);

        emit Deposit(_commitment, insertedIndex, block.timestamp);
    }

    /// @notice Withdraw funds from the mixer in a private way
    /// @param _proof the zk-SNARK proof that the user is allowed to withdraw
    /// @notice public input: proposed root, nullifier hash
    /// @notice private input: secret, nullifier, merkle proof (intermediate nodes should reconstruct the tr, boolean to say wheather the node has an even index
    function withdraw(bytes _proof, bytes32 _root, bytes32 _nullifierHash) external {
        // Check that the root that was used in the proof matches the root on-chain
        if (_root != s_root) {
            revert Mixer__UnknownRoot(_root);
        }
        // Check if the nullifier hasn't been used yet to prevent double spending
        if (s_nullifierHashes[_nullifierHash]) {
            revert Mixer__NullifierAlreadyAdded(_nullifierHash);
        }
        // Check if _proof is valid by calling the verifier contract
        s_nullifierHashes[_nullifierHash] = true
        // Send them the funds
    }
}