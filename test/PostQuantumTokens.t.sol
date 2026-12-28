// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../contracts/PostQuantumERC721.sol";
import "../contracts/PostQuantumERC20.sol";

contract PostQuantumTokensTest is Test {
    PostQuantumERC721 internal nft;
    PostQuantumERC20 internal token;

    address internal constant RECIPIENT = 0x6e6cABAFDfDf4Ae6c1f594EC7f88b0A95050EA2c;
    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);

    function setUp() public {
        nft = new PostQuantumERC721(
            "PostQuantum",
            "PQNFT",
            "https://raw.githubusercontent.com/Clearanc3turbo/slyther-analyzer/main/metadata/post-quantum.json"
        );
        token = new PostQuantumERC20("PostQuantum Token", "PQT");
    }

    function test_ERC721_MintAndMetadata() public {
        bytes memory sig = hex"deadbeefcafebabe01020304";
        uint256 tokenId = nft.mint(RECIPIENT, sig);

        assertEq(tokenId, 1);
        assertEq(nft.totalSupply(), 1);
        assertEq(nft.ownerOf(1), RECIPIENT);
        assertEq(nft.balanceOf(RECIPIENT), 1);
        assertEq(nft.postQuantumSignature(1), sig);
        assertEq(
            nft.tokenURI(1),
            "https://raw.githubusercontent.com/Clearanc3turbo/slyther-analyzer/main/metadata/post-quantum.json"
        );
        assertTrue(nft.supportsInterface(0x80ac58cd));
    }

    function test_ERC721_TransferAndApproval() public {
        nft.mint(RECIPIENT, hex"11223344");

        vm.prank(RECIPIENT);
        nft.approve(ALICE, 1);
        assertEq(nft.getApproved(1), ALICE);

        vm.prank(ALICE);
        nft.transferFrom(RECIPIENT, BOB, 1);
        assertEq(nft.ownerOf(1), BOB);
        assertEq(nft.balanceOf(RECIPIENT), 0);
        assertEq(nft.balanceOf(BOB), 1);
    }

    function test_ERC721_RevertWhenNotOwner() public {
        vm.prank(ALICE);
        vm.expectRevert("not owner");
        nft.mint(RECIPIENT, hex"1122");
    }

    function test_ERC721_RevertWhenEmptySignature() public {
        vm.expectRevert("missing signature");
        nft.mint(RECIPIENT, "");
    }

    function test_ERC20_MintTransferAndAllowance() public {
        uint256 amount = 1000 ether;
        assertTrue(token.mint(RECIPIENT, amount));
        assertEq(token.totalSupply(), amount);
        assertEq(token.balanceOf(RECIPIENT), amount);

        vm.prank(RECIPIENT);
        assertTrue(token.transfer(ALICE, 250 ether));
        assertEq(token.balanceOf(RECIPIENT), 750 ether);
        assertEq(token.balanceOf(ALICE), 250 ether);

        vm.prank(ALICE);
        assertTrue(token.approve(BOB, 100 ether));

        vm.prank(BOB);
        assertTrue(token.transferFrom(ALICE, BOB, 100 ether));
        assertEq(token.balanceOf(ALICE), 150 ether);
        assertEq(token.balanceOf(BOB), 100 ether);
    }

    function test_ERC20_RevertWhenNotOwner() public {
        vm.prank(ALICE);
        vm.expectRevert("not owner");
        token.mint(RECIPIENT, 1 ether);
    }

    function testFuzz_ERC20_MintAndTransfer(uint96 amount, uint96 sendAmt) public {
        vm.assume(amount > 0);
        vm.assume(sendAmt <= amount);

        token.mint(RECIPIENT, amount);
        vm.prank(RECIPIENT);
        token.transfer(ALICE, sendAmt);

        assertEq(token.balanceOf(RECIPIENT), uint256(amount) - uint256(sendAmt));
        assertEq(token.balanceOf(ALICE), sendAmt);
    }

    function test_ERC721_SafeTransferToReceiverContract() public {
        MockERC721Receiver receiver = new MockERC721Receiver();
        nft.mint(RECIPIENT, hex"aabbcc");

        vm.prank(RECIPIENT);
        nft.safeTransferFrom(RECIPIENT, address(receiver), 1, hex"0102");
        assertEq(nft.ownerOf(1), address(receiver));
        assertEq(receiver.lastTokenId(), 1);
    }

    function test_ERC721_SafeTransferRevertsForNonReceiverContract() public {
        NonReceiverContract nonReceiver = new NonReceiverContract();
        nft.mint(RECIPIENT, hex"aabbcc");

        vm.prank(RECIPIENT);
        vm.expectRevert("non-ERC721Receiver");
        nft.safeTransferFrom(RECIPIENT, address(nonReceiver), 1);
    }

    function test_ERC721_OwnershipTransferredEvent() public {
        vm.expectEmit(true, true, false, false);
        emit PostQuantumERC721.OwnershipTransferred(address(this), ALICE);
        nft.transferOwnership(ALICE);
        assertEq(nft.owner(), ALICE);
    }
}

contract MockERC721Receiver is IERC721Receiver {
    uint256 public lastTokenId;

    function onERC721Received(address, address, uint256 tokenId, bytes calldata)
        external
        override
        returns (bytes4)
    {
        lastTokenId = tokenId;
        return IERC721Receiver.onERC721Received.selector;
    }
}

contract NonReceiverContract {}

