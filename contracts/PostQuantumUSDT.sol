// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20USDTBalance {
    function balanceOf(address account) external view returns (uint256);
}

/// @notice 1:1 Tether (USDT)-backed ERC-20 wrapper with dual-header PQC commitment and encrypted note logging.
contract PostQuantumUSDT {
    string public constant name = "PostQuantum Tether USD";
    string public constant symbol = "PQUSDT";
    uint8 public immutable decimals;
    address public immutable underlying;

    uint256 private _locked = 1;

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bytes32) public latestDualCommitment;

    event Approval(address indexed owner, address indexed spender, uint256 value);
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Deposit(address indexed dst, uint256 amount);
    event Withdrawal(address indexed src, uint256 amount);
    event PostQuantumWrap(address indexed dst, uint256 amount, bytes32 dualCommitment);
    event PostQuantumEncryptedWrap(
        address indexed dst,
        uint256 amount,
        bytes32 dualCommitment,
        bytes pqEncryptedNote
    );

    modifier nonReentrant() {
        require(_locked == 1, "reentrancy");
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(address underlying_, uint8 decimals_) {
        require(underlying_ != address(0), "zero underlying");
        underlying = underlying_;
        decimals = decimals_;
    }

    function deposit(uint256 amount) public nonReentrant returns (uint256 minted) {
        require(amount > 0, "zero deposit");
        uint256 balBefore = IERC20USDTBalance(underlying).balanceOf(address(this));
        _safeTransferFrom(underlying, msg.sender, address(this), amount);
        uint256 balAfter = IERC20USDTBalance(underlying).balanceOf(address(this));
        minted = balAfter - balBefore;
        require(minted > 0, "zero received");

        totalSupply += minted;
        balanceOf[msg.sender] += minted;
        emit Deposit(msg.sender, minted);
        emit Transfer(address(0), msg.sender, minted);
    }

    function depositWithDualSig(uint256 amount, bytes32 dualCommitment) external returns (uint256 minted) {
        require(dualCommitment != bytes32(0), "missing commitment");
        minted = deposit(amount);
        latestDualCommitment[msg.sender] = dualCommitment;
        emit PostQuantumWrap(msg.sender, minted, dualCommitment);
    }

    function depositWithEncryptedNote(
        uint256 amount,
        bytes32 dualCommitment,
        bytes calldata pqEncryptedNote
    ) external returns (uint256 minted) {
        require(dualCommitment != bytes32(0), "missing commitment");
        require(pqEncryptedNote.length > 0, "missing encrypted note");
        minted = deposit(amount);
        latestDualCommitment[msg.sender] = dualCommitment;
        emit PostQuantumWrap(msg.sender, minted, dualCommitment);
        emit PostQuantumEncryptedWrap(msg.sender, minted, dualCommitment, pqEncryptedNote);
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(amount > 0, "zero withdraw");
        require(balanceOf[msg.sender] >= amount, "insufficient balance");

        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
        emit Withdrawal(msg.sender, amount);
        emit Transfer(msg.sender, address(0), amount);

        _safeTransfer(underlying, msg.sender, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address dst, uint256 amount) external returns (bool) {
        return transferFrom(msg.sender, dst, amount);
    }

    function transferFrom(address src, address dst, uint256 amount) public returns (bool) {
        require(dst != address(0), "zero dst");
        require(balanceOf[src] >= amount, "insufficient balance");

        if (src != msg.sender) {
            uint256 allowed = allowance[src][msg.sender];
            if (allowed != type(uint256).max) {
                require(allowed >= amount, "insufficient allowance");
                allowance[src][msg.sender] = allowed - amount;
            }
        }

        balanceOf[src] -= amount;
        balanceOf[dst] += amount;
        emit Transfer(src, dst, amount);
        return true;
    }

    function _safeTransfer(address token, address to, uint256 value) private {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "safeTransfer failed");
    }

    function _safeTransferFrom(address token, address from, address to, uint256 value) private {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(0x23b872dd, from, to, value));
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "safeTransferFrom failed");
    }
}
