// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice 1:1 ETH-backed Wrapped Ether (WETH9-compatible) with optional dual-header PQC commitment logging.
contract PostQuantumWETH {
    string public constant name = "PostQuantum Wrapped Ether";
    string public constant symbol = "PQWETH";
    uint8 public constant decimals = 18;

    uint256 private _locked = 1;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bytes32) public latestDualCommitment;

    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Deposit(address indexed dst, uint256 wad);
    event Withdrawal(address indexed src, uint256 wad);
    event PostQuantumWrap(address indexed dst, uint256 wad, bytes32 dualCommitment);

    modifier nonReentrant() {
        require(_locked == 1, "reentrancy");
        _locked = 2;
        _;
        _locked = 1;
    }

    receive() external payable {
        deposit();
    }

    function deposit() public payable {
        require(msg.value > 0, "zero deposit");
        balanceOf[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
        emit Transfer(address(0), msg.sender, msg.value);
    }

    function depositWithDualSig(bytes32 dualCommitment) external payable {
        require(dualCommitment != bytes32(0), "missing commitment");
        deposit();
        latestDualCommitment[msg.sender] = dualCommitment;
        emit PostQuantumWrap(msg.sender, msg.value, dualCommitment);
    }

    function withdraw(uint256 wad) external nonReentrant {
        require(balanceOf[msg.sender] >= wad, "insufficient balance");
        balanceOf[msg.sender] -= wad;
        emit Withdrawal(msg.sender, wad);
        emit Transfer(msg.sender, address(0), wad);
        (bool ok, ) = msg.sender.call{value: wad}("");
        require(ok, "eth transfer failed");
    }

    function totalSupply() external view returns (uint256) {
        return address(this).balance;
    }

    function approve(address spender, uint256 wad) external returns (bool) {
        allowance[msg.sender][spender] = wad;
        emit Approval(msg.sender, spender, wad);
        return true;
    }

    function transfer(address dst, uint256 wad) external returns (bool) {
        return transferFrom(msg.sender, dst, wad);
    }

    function transferFrom(address src, address dst, uint256 wad) public returns (bool) {
        require(dst != address(0), "zero dst");
        require(balanceOf[src] >= wad, "insufficient balance");

        if (src != msg.sender) {
            uint256 allowed = allowance[src][msg.sender];
            if (allowed != type(uint256).max) {
                require(allowed >= wad, "insufficient allowance");
                allowance[src][msg.sender] = allowed - wad;
            }
        }

        balanceOf[src] -= wad;
        balanceOf[dst] += wad;
        emit Transfer(src, dst, wad);
        return true;
    }
}
