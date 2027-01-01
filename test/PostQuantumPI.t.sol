// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../contracts/PostQuantumPI.sol";

contract MockPI {
    string public name = "Bridged PI";
    string public symbol = "PI";
    uint8 public decimals = 7;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        require(allowance[from][msg.sender] >= amount, "allow");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract PostQuantumPITest is Test {
    MockPI private piToken;
    PostQuantumPI private pqpi;
    address private alice = address(0xA11CE);

    function setUp() public {
        piToken = new MockPI();
        pqpi = new PostQuantumPI(address(piToken), 7);
        piToken.mint(alice, 1_000_000_000_000);
    }

    function testDepositWithDualSigAndWithdraw() public {
        bytes32 commitment = keccak256("PI_DUAL_SIG_COMMITMENT");
        vm.startPrank(alice);
        piToken.approve(address(pqpi), 500_000_000);
        uint256 minted = pqpi.depositWithDualSig(500_000_000, commitment);
        assertEq(minted, 500_000_000);
        assertEq(pqpi.balanceOf(alice), 500_000_000);
        assertEq(pqpi.latestDualCommitment(alice), commitment);
        assertEq(piToken.balanceOf(address(pqpi)), 500_000_000);

        pqpi.withdraw(200_000_000);
        vm.stopPrank();
        assertEq(pqpi.balanceOf(alice), 300_000_000);
        assertEq(pqpi.totalSupply(), 300_000_000);
    }

    function testDepositWithEncryptedNote() public {
        bytes32 commitment = keccak256("PI_ENC_COMMITMENT");
        bytes memory note = hex"deadbeefcafe0123456789";
        vm.startPrank(alice);
        piToken.approve(address(pqpi), 100_000_000);
        uint256 minted = pqpi.depositWithEncryptedNote(100_000_000, commitment, note);
        vm.stopPrank();
        assertEq(minted, 100_000_000);
        assertEq(pqpi.totalSupply(), 100_000_000);
    }

    function testRevertOnZeroCommitment() public {
        vm.startPrank(alice);
        piToken.approve(address(pqpi), 100_000_000);
        vm.expectRevert("missing commitment");
        pqpi.depositWithDualSig(100_000_000, bytes32(0));
        vm.stopPrank();
    }

    function testFuzzDepositWithdraw(uint96 rawAmount) public {
        uint256 amount = bound(uint256(rawAmount), 1, 1_000_000_000_000);
        bytes32 commitment = keccak256(abi.encodePacked("PI_FUZZ", amount));
        vm.startPrank(alice);
        piToken.approve(address(pqpi), amount);
        pqpi.depositWithDualSig(amount, commitment);
        assertEq(pqpi.balanceOf(alice), amount);
        pqpi.withdraw(amount);
        vm.stopPrank();
        assertEq(pqpi.balanceOf(alice), 0);
        assertEq(pqpi.totalSupply(), 0);
    }
}
