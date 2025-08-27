// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/Poseidon2.sol";

contract DeployPoseidon2 is Script {
    function run() external {
        Poseidon2 poseidon;
        vm.startBroadcast();

        // Deploy Poseidon2
        poseidon = new Poseidon2();

        console.log("Poseidon2 deployed at:", address(poseidon));

        vm.stopBroadcast();
    }
}
