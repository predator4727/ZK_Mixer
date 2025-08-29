#![allow(unused)]

use poseidon;
mod merkle_tree;

fn main(
    // Public inputs
    root: pub Field,
    nullifier_hash: pub Field,
    // @param recipient is against front-running attacks
    recipient: pub Field,
    // Private inputs
    nullifier: Field,
    secret: Field,
    merkle_proof: [Field; 20],
    is_even: [bool; 20],
) {
    // compute the commitment Poseidon (nullifier, secret)
    let commitment: Field = poseidon::poseidon2::Poseidon2::hash([nullifier, secret], 2);

    // check that nullifier matches the nullifier hash
    let computed_nullifier_hash: Field = poseidon::poseidon2::Poseidon2::hash([nullifier], 1);
    assert(computed_nullifier_hash == nullifier_hash);

    // check that the commitment is in the merkle root
    let computed_root: Field = merkle_tree::compute_merkle_root(commitment, merkle_proof, is_even);
    assert(computed_root == root);

    // to make sure it's ignored by a compiler (we should do it in circom before finish after reinstall target folder)
    // let recipient_binding: Field = recipient * recipient;
    // assert(recipient_binding == recipient * recipient);
}
