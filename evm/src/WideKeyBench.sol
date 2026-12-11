// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title WideKeyBench
/// @notice Evaluates Vitalik's Dec 11, 2026 ethresear.ch/t/26397 observation on >32B storage keys:
///         1. Standard ERC-20 transfer (1x 32-byte key per account: 85.3b BHT / 102.4b CNS collision).
///         2. Solidity-level split-key workaround (2x independent 32-byte keys per account,
///            mirroring `k1 = H(user, 0)` and `k2 = H(user, 1)` with consistency check):
///            - Doubles cold SLOAD/SSTORE gas on every transfer, AND
///            - Still fails on a single-key collision (attacker colliding only `k1` freezes victim
///              under mirror-check or corrupts balance under additive split).
contract WideKeyBench {
    error InsufficientBalance();
    error SplitKeyCorrupted();

    // Standard single-key ERC-20 mapping (1 storage slot per account)
    mapping(address => uint256) public balStd;

    // Split-key workaround: two independent 32-byte storage keys per account
    // (simulating an attempt to get >256-bit key collision security on 32B SLOAD/SSTORE)
    mapping(address => uint256) public balSplitA;
    mapping(address => uint256) public balSplitB;

    function mintStandard(address to, uint256 amount) external {
        balStd[to] += amount;
    }

    function mintSplit(address to, uint256 amount) external {
        balSplitA[to] += amount;
        balSplitB[to] += amount;
    }

    /// @notice Standard ERC-20 transfer (2 SLOADs + 2 SSTOREs).
    function transferStandard(address from, address to, uint256 amount) external {
        uint256 bFrom = balStd[from];
        if (bFrom < amount) revert InsufficientBalance();
        unchecked {
            balStd[from] = bFrom - amount;
        }
        balStd[to] += amount;
    }

    /// @notice Split-key mirrored ERC-20 transfer (4 SLOADs + 4 SSTOREs + mirror invariant check).
    function transferSplitMirror(address from, address to, uint256 amount) external {
        uint256 aFrom = balSplitA[from];
        uint256 bFrom = balSplitB[from];
        if (aFrom != bFrom) revert SplitKeyCorrupted();
        if (aFrom < amount) revert InsufficientBalance();

        unchecked {
            uint256 nextFrom = aFrom - amount;
            balSplitA[from] = nextFrom;
            balSplitB[from] = nextFrom;
        }

        uint256 aTo = balSplitA[to];
        uint256 bTo = balSplitB[to];
        if (aTo != bTo) revert SplitKeyCorrupted();
        uint256 nextTo = aTo + amount;
        balSplitA[to] = nextTo;
        balSplitB[to] = nextTo;
    }

    /// @notice Simulates a single-key collision on `balSplitA` (`H_A(attacker) == H_A(victim)`)
    ///         without colliding `balSplitB`, demonstrating why Solidity-level split-key storage
    ///         still suffers overwrite griefing / permanent DoS on a single 32B key collision.
    function simulateSingleKeyCollisionWrite(bytes32 collidedSlotA, uint256 attackerVal) external {
        assembly {
            sstore(collidedSlotA, attackerVal)
        }
    }

    /// @notice Pure slot-derivation helper matching Solidity `mapping(address => uint256)` at slot 0
    ///         (for comparing against native `SLOAD_BYTES` where the PBT tree hashes raw keys directly).
    function deriveMappingSlot(address user, uint256 baseSlot) external pure returns (bytes32 slot) {
        assembly {
            mstore(0x00, user)
            mstore(0x20, baseSlot)
            slot := keccak256(0x00, 0x40)
        }
    }
}
