// SPDX-Identifier-License: MIT

pragma solidity ^0.8.24;

contract Mixer {
    IVerifier public immutable i_verifier;

    uint256 public constant DENOMINATION = 0.001 ether;

    // mapping of commitments to their status
    mapping(bytes32 => bool) public s_commitments;

    // events
    event Deposit(bytes32 indexed commitment, uint256 amount);
    event Withdraw(bytes32 indexed commitment, uint256 amount);

    // errors
    error Mixer__CommitmentAlreadyAdded(bytes32 commitment);
    error Mixer__DepositAmountNotCorrect(uint256 amountSent, uint256 amountExpected);

    constructor(IVerifier _verifier) {
        i_verifier = _verifier;
    }

    /// @notice Deposit funds into the mixer
    /// @param _commitment the poseiden commitment of the nullifier and secret (generated off-chain)
    function deposit(bytes32 _commitment) external payable {
        // Check if commitment has already been used so we can prevent double spending
        if (s_commitments[_commitment]) {
            revert Mixer__CommitmentAlreadyAdded(_commitment);
        }
        // allow to user to send ETH and make sure it's correct fixed amount (denomination)
        if (msg.value != DENOMINATION) {
            revert Mixer__DepositAmountNotCorrect(msg.value, DENOMINATION);
        }
        // add a commitment to the on-chain incremental Merkle Tree containing all of the commitments
        _insert(_commitment);
        s_commitments[_commitment] = true;
    }

    /// @notice Withdraw funds from the mixer in a private way
    /// @param _proof the zk-SNARK proof that the user is allowed to withdraw
    function withdraw(bytes _proof) external {
        // Check if _proof is valid by calling the verifier contract
        // Check if the nullifier hasn't been used yet to prevent double spending
        // Send them the funds
    }
}