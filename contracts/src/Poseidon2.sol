// SPDX-License-Identifier: MIT

pragma solidity >=0.8.8;

import { Poseidon2Lib } from "poseidon2-evm/Poseidon2Lib.sol";
import { Field } from "poseidon2-evm/Field.sol";

contract Poseidon2 {
    using Field for *;

    function hash(Field.Type x, Field.Type y) public view returns (bytes32) {
        return Poseidon2Lib.hash_2(x, y).toBytes32();
    }
}