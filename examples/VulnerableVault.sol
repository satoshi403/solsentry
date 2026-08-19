// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

// NOTE: This contract is intentionally vulnerable. It exists only to
// demonstrate solsentry's detection output. Do not deploy.
contract VulnerableVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = tx.origin; // SOL001: tx.origin for auth
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount);
        (bool success, ) = msg.sender.call{value: amount}(""); // SOL002: external call before state update
        require(success);
        balances[msg.sender] -= amount;
    }

    function emergencyDrain() external {
        // TODO: add access control before mainnet deploy
        selfdestruct(payable(owner)); // SOL003 + SOL011
    }

    function luckyWinner(address[] memory players) external view returns (address) {
        uint256 seed = uint256(blockhash(block.number - 1)); // SOL005: weak randomness source
        return players[seed % players.length];
    }
}
