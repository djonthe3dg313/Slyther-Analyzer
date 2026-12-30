// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../contracts/PostQuantumUSDT.sol";

/// @notice Mock Tether USDT (6 decimals, no bool return value on transfer/transferFrom).
contract NonStandardMockUSDT {
    string public constant name = "Tether USD";
    string public constant symbol = "USDT";
    uint8 public constant decimals = 6;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        require(balanceOf[from] >= amount, "bal");
        require(allowance[from][msg.sender] >= amount, "allow");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

contract PostQuantumUSDTTest is Test {
    NonStandardMockUSDT internal usdt;
    PostQuantumUSDT internal pqusdt;

    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);

    function setUp() public {
        usdt = new NonStandardMockUSDT();
        pqusdt = new PostQuantumUSDT(address(usdt), 6);
        usdt.mint(ALICE, 10_000e6); // 10,000 USDT (6 decimals)
    }

    function test_WrapAndUnwrapNonStandardUSDT() public {
        vm.startPrank(ALICE);
        usdt.approve(address(pqusdt), 2_500e6);
        uint256 minted = pqusdt.deposit(2_500e6);
        assertEq(minted, 2_500e6);
        assertEq(pqusdt.balanceOf(ALICE), 2_500e6);
        assertEq(pqusdt.totalSupply(), 2_500e6);
        assertEq(usdt.balanceOf(address(pqusdt)), 2_500e6);

        pqusdt.withdraw(1_000e6);
        assertEq(pqusdt.balanceOf(ALICE), 1_500e6);
        assertEq(pqusdt.totalSupply(), 1_500e6);
        assertEq(usdt.balanceOf(ALICE), 8_500e6);
        vm.stopPrank();
    }

    function test_DepositWithEncryptedNoteAndTransfer() public {
        bytes32 commit = keccak256("ML-DSA-87+SLH-DSA-USDT");
        bytes memory encNote = hex"deadbeefcafebabe01020304";
        vm.startPrank(ALICE);
        usdt.approve(address(pqusdt), 500e6);
        pqusdt.depositWithEncryptedNote(500e6, commit, encNote);
        assertEq(pqusdt.latestDualCommitment(ALICE), commit);

        assertTrue(pqusdt.transfer(BOB, 200e6));
        assertEq(pqusdt.balanceOf(ALICE), 300e6);
        assertEq(pqusdt.balanceOf(BOB), 200e6);
        vm.stopPrank();
    }

    function test_RevertOnMissingEncryptedNoteOrZeroDeposit() public {
        vm.startPrank(ALICE);
        usdt.approve(address(pqusdt), 100e6);
        vm.expectRevert("missing encrypted note");
        pqusdt.depositWithEncryptedNote(100e6, keccak256("c"), "");

        vm.expectRevert("zero deposit");
        pqusdt.deposit(0);
        vm.stopPrank();
    }

    function testFuzz_WrapTransferUnwrapUSDT(uint64 amt, uint64 sendAmt) public {
        vm.assume(amt > 0);
        vm.assume(sendAmt > 0);
        vm.assume(sendAmt <= amt);

        usdt.mint(ALICE, amt);
        vm.startPrank(ALICE);
        usdt.approve(address(pqusdt), amt);
        pqusdt.deposit(amt);
        pqusdt.transfer(BOB, sendAmt);
        vm.stopPrank();

        vm.prank(BOB);
        pqusdt.withdraw(sendAmt);

        assertEq(usdt.balanceOf(BOB), sendAmt);
        assertEq(pqusdt.totalSupply(), uint256(amt) - uint256(sendAmt));
    }
}
