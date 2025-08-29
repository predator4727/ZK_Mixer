// SPDX-Identifier-License: MIT

pragma solidity ^0.8.24;

/**
 * @title Mixer (Educational adaptation of Tornado Cash)
 * @notice Do not deploy this contract to mainnet or use it for handling real funds.
 *         This contract is unaudited and intended for demonstration only.
 * @notice This smart contract is a simplified and modified version of the Tornado Cash protocol,
 *         developed purely for educational purposes. It is not intended for production use.
 * @dev The original design and cryptographic structure are inspired by Tornado Cash:
 *      https://github.com/tornadocash/tornado-core
 */

import { IVerifier } from "./Verifier.sol";
import { IncrementalMerkleTree, Poseidon2 } from "./IncrementalMerkleTree.sol";
import { ReentrancyGuard } from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract Mixer is IncrementalMerkleTree, ReentrancyGuard {
    IVerifier public immutable i_verifier;

    uint256 public constant DENOMINATION = 0.001 ether;

    // mapping of commitments to their status
    mapping(bytes32 => bool) public s_commitments;
    mapping(bytes32 => bool) public s_nullifierHashes;

    // events
    event Deposit(bytes32 indexed commitment, uint32 insertedIndex, uint256 timestamp);
    event Withdrawal(address indexed recipient, bytes32 nullifierHash);

    // errors
    error Mixer__CommitmentAlreadyAdded(bytes32 commitment);
    error Mixer__DepositAmountNotCorrect(uint256 amountSent, uint256 amountExpected);
    error Mixer__UnknownRoot(bytes32 root);
    error Mixer__InvalidProof(bytes proof);
    error Mixer__PaymentFailed(address recipient, uint256 amount);
    error Mixer__NullifierAlreadyAdded(bytes32 nullifier);

    constructor(IVerifier _verifier, Poseidon2 _hasher, uint32 _merkleTreeDepth) IncrementalMerkleTree(_merkleTreeDepth, _hasher) {
        i_verifier = _verifier;
    }

    /// @dev Deposit funds into the contract. The caller must send (for ETH) or approve (for ERC20) value equal to or `denomination` of this instance.
    /// @param _commitment the poseiden commitment (nullifier + secret) -  generated off-chain
    function deposit(bytes32 _commitment) external payable nonReentrant {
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
    /// @notice public input: proposed root, nullifier hash
    /// @notice private input: secret, nullifier, merkle proof (intermediate nodes should reconstruct the tree), boolean to say whether the node has an even index
    /// @param _proof the zk-SNARK proof that the user is allowed to withdraw
    /// @param _root the root of the Merkle tree that was used to generate the proof
    /// @param _nullifierHash the nullifier hash that is used to prevent double spending
    /// @param _recipient the address of the recipient
    /// @dev The proof is generated off-chain using
    function withdraw(bytes memory _proof, bytes32 _root, bytes32 _nullifierHash, address payable _recipient) external nonReentrant {
        // Check that the root that was used in the proof matches the root on-chain
        if (!isKnownRoot(_root)) {
            revert Mixer__UnknownRoot(_root);
        }
        // Check if the nullifier hasn't been used yet to prevent double spending
        if (s_nullifierHashes[_nullifierHash]) {
            revert Mixer__NullifierAlreadyAdded(_nullifierHash);
        }
        // Check if _proof is valid by calling the verifier contract
        bytes32[] memory publicInputs = new bytes32[](3);
        publicInputs[0] = _root;
        publicInputs[1] = _nullifierHash;
        publicInputs[2] = bytes32(uint256(uint160(address(_recipient)))); // convert address to bytes32

        if (!i_verifier.verify(_proof, publicInputs)) {
            revert Mixer__InvalidProof(_proof);
        }

        s_nullifierHashes[_nullifierHash] = true;

        // Send them the funds
        (bool success, ) = _recipient.call{ value: DENOMINATION }("");
        if (!success) {
            revert Mixer__PaymentFailed(_recipient, DENOMINATION);
        }

        emit Withdrawal(_recipient, _nullifierHash);
    }
}