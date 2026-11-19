// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

import {ERC20} from "openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice The demo's public token: a tokenised T-bill that the deployer mints.
contract DemoToken is ERC20 {
    address internal immutable minter;

    constructor() ERC20("Demo T-bill", "TBILL") {
        minter = msg.sender;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == minter, "minter");
        _mint(to, amount);
    }
}
