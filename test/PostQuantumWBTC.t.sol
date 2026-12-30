// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../contracts/PostQuantumWBTC.sol";

contract MockWBTC {
    string public constant name = "Wrapped BTC";
    string public constant symbol = "WBTC";
    uint8 public constant decimals = 8;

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

contract PostQuantumWBTCTest is Test {
    MockWBTC internal wbtc;
    PostQuantumWBTC internal pqwbtc;

    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);

    function setUp() public {
        wbtc = new MockWBTC();
        pqwbtc = new PostQuantumWBTC(address(wbtc), 8);
        wbtc.mint(ALICE, 10e8); // 10 WBTC (8 decimals)
    }

    function test_WrapAndUnwrapOneToOne() public {
        vm.startPrank(ALICE);
        wbtc.approve(address(pqwbtc), 3e8);
        uint256 minted = pqwbtc.deposit(3e8);
        assertEq(minted, 3e8);
        assertEq(pqwbtc.balanceOf(ALICE), 3e8);
        assertEq(pqwbtc.totalSupply(), 3e8);
        assertEq(wbtc.balanceOf(address(pqwbtc)), 3e8);

        pqwbtc.withdraw(1.5e8);
        assertEq(pqwbtc.balanceOf(ALICE), 1.5e8);
        assertEq(pqwbtc.totalSupply(), 1.5e8);
        assertEq(wbtc.balanceOf(ALICE), 8.5e8);
        vm.stopPrank();
    }

    function test_DepositWithDualSigAndTransfer() public {
        bytes32 commit = keccak256("ML-DSA-87+SLH-DSA-BTC");
        vm.startPrank(ALICE);
        wbtc.approve(address(pqwbtc), 2e8);
        pqwbtc.depositWithDualSig(2e8, commit);
        assertEq(pqwbtc.latestDualCommitment(ALICE), commit);

        assertTrue(pqwbtc.transfer(BOB, 0.75e8));
        assertEq(pqwbtc.balanceOf(ALICE), 1.25e8);
        assertEq(pqwbtc.balanceOf(BOB), 0.75e8);
        vm.stopPrank();
    }

    function test_RevertOnZeroCommitmentOrZeroDeposit() public {
        vm.startPrank(ALICE);
        wbtc.approve(address(pqwbtc), 1e8);
        vm.expectRevert("missing commitment");
        pqwbtc.depositWithDualSig(1e8, bytes32(0));

        vm.expectRevert("zero deposit");
        pqwbtc.deposit(0);
        vm.stopPrank();
    }

    function testFuzz_WrapTransferUnwrap(uint64 amt, uint64 sendAmt) public {
        vm.assume(amt > 0);
        vm.assume(sendAmt > 0);
        vm.assume(sendAmt <= amt);

        wbtc.mint(ALICE, amt);
        vm.startPrank(ALICE);
        wbtc.approve(address(pqwbtc), amt);
        pqwbtc.deposit(amt);
        pqwbtc.transfer(BOB, sendAmt);
        vm.stopPrank();

        vm.prank(BOB);
        pqwbtc.withdraw(sendAmt);

        assertEq(wbtc.balanceOf(BOB), sendAmt);
        assertEq(pqwbtc.totalSupply(), uint256(amt) - uint256(sendAmt));
    }
}
