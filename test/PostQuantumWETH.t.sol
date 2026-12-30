// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../contracts/PostQuantumWETH.sol";

contract PostQuantumWETHTest is Test {
    PostQuantumWETH internal weth;
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);

    function setUp() public {
        weth = new PostQuantumWETH();
        vm.deal(ALICE, 10 ether);
    }

    function test_DepositAndWithdrawOneToOne() public {
        vm.startPrank(ALICE);
        weth.deposit{value: 2 ether}();
        assertEq(weth.balanceOf(ALICE), 2 ether);
        assertEq(weth.totalSupply(), 2 ether);
        assertEq(address(weth).balance, 2 ether);

        weth.withdraw(1.25 ether);
        assertEq(weth.balanceOf(ALICE), 0.75 ether);
        assertEq(weth.totalSupply(), 0.75 ether);
        assertEq(ALICE.balance, 9.25 ether);
        vm.stopPrank();
    }

    function test_DepositWithDualSigAndTransfer() public {
        bytes32 commit = keccak256("ML-DSA-87+SLH-DSA");
        vm.prank(ALICE);
        weth.depositWithDualSig{value: 1 ether}(commit);

        assertEq(weth.latestDualCommitment(ALICE), commit);
        assertEq(weth.balanceOf(ALICE), 1 ether);

        vm.prank(ALICE);
        assertTrue(weth.transfer(BOB, 0.4 ether));
        assertEq(weth.balanceOf(ALICE), 0.6 ether);
        assertEq(weth.balanceOf(BOB), 0.4 ether);
    }

    function test_RevertOnZeroCommitmentOrReentrancy() public {
        vm.prank(ALICE);
        vm.expectRevert("missing commitment");
        weth.depositWithDualSig{value: 1 ether}(bytes32(0));

        ReentrantAttacker attacker = new ReentrantAttacker(weth);
        vm.deal(address(attacker), 2 ether);
        vm.expectRevert("eth transfer failed");
        attacker.attack{value: 1 ether}();
    }

    function testFuzz_DepositTransferWithdraw(uint64 amt, uint64 sendAmt) public {
        vm.assume(amt > 0);
        vm.assume(sendAmt <= amt);

        vm.deal(ALICE, uint256(amt));
        vm.prank(ALICE);
        weth.deposit{value: amt}();

        vm.prank(ALICE);
        weth.transfer(BOB, sendAmt);

        vm.prank(BOB);
        weth.withdraw(sendAmt);

        assertEq(BOB.balance, sendAmt);
        assertEq(weth.totalSupply(), uint256(amt) - uint256(sendAmt));
    }
}

contract ReentrantAttacker {
    PostQuantumWETH public immutable weth;

    constructor(PostQuantumWETH weth_) {
        weth = weth_;
    }

    function attack() external payable {
        weth.deposit{value: msg.value}();
        weth.withdraw(msg.value);
    }

    receive() external payable {
        weth.withdraw(1);
    }
}
