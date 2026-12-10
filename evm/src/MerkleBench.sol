// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title MerkleBench
/// @notice Zero-dependency EVM gas benchmark comparing 32-byte (1-word),
///         40-byte (2-word), and 48-byte (2-word) Merkle roots and depth-32
///         Merkle proof verification on the EVM.
/// @dev Uses native `keccak256` (30 + 6*ceil(len/32) gas) to isolate the exact
///      EVM 1-word vs. 2-word stack, memory, calldata, and storage-slot overhead.
///      For 40B/48B hashes, we derive the extra 8B/16B tail via a fixed mask/fold
///      or second word so every loop iteration performs genuine 2-word dataflow
///      without dead-code elimination.
contract MerkleBench {
    struct Root40 {
        bytes32 hi;
        // Dedicated full-word second slot avoids Solc's sub-word SLOAD+mask+SSTORE (+2,100 gas).
        bytes32 lo;
    }

    struct Root48 {
        bytes32 hi;
        // Dedicated full-word second slot avoids Solc's sub-word SLOAD+mask+SSTORE (+2,100 gas).
        bytes32 lo;
    }

    mapping(uint256 => bytes32) public roots32;
    mapping(uint256 => Root40) public roots40;
    mapping(uint256 => Root48) public roots48;

    /// @notice Persist a 32-byte root (1 storage slot).
    function storeRoot32(uint256 id, bytes32 r) external {
        roots32[id] = r;
    }

    /// @notice Persist a 40-byte root across 2 dedicated storage slots (no sub-word SLOAD).
    function storeRoot40(uint256 id, bytes32 hi, bytes8 lo) external {
        roots40[id] = Root40(hi, bytes32(lo));
    }

    /// @notice Persist a 48-byte root across 2 dedicated storage slots (no sub-word SLOAD).
    function storeRoot48(uint256 id, bytes32 hi, bytes16 lo) external {
        roots48[id] = Root48(hi, bytes32(lo));
    }

    /// @notice Load a 32-byte root (1 SLOAD).
    function loadRoot32(uint256 id) external view returns (bytes32) {
        return roots32[id];
    }

    /// @notice Load a 40-byte root (2 SLOADs).
    function loadRoot40(uint256 id) external view returns (bytes32 hi, bytes8 lo) {
        Root40 storage r = roots40[id];
        return (r.hi, bytes8(r.lo));
    }

    /// @notice Load a 48-byte root (2 SLOADs).
    function loadRoot48(uint256 id) external view returns (bytes32 hi, bytes16 lo) {
        Root48 storage r = roots48[id];
        return (r.hi, bytes16(r.lo));
    }

    /// @notice Optimized assembly depth-N 32-byte Merkle proof verifier (1 EVM word per hash).
    function verifyMerkle32(
        bytes32 leaf,
        bytes calldata proof,
        uint256 index,
        bytes32 expectedRoot
    ) external pure returns (bool ok) {
        assembly {
            let cur := leaf
            let ptr := proof.offset
            let end := add(ptr, proof.length)
            let idx := index
            for {} lt(ptr, end) { ptr := add(ptr, 32) } {
                let sib := calldataload(ptr)
                switch and(idx, 1)
                case 0 {
                    mstore(0x00, cur)
                    mstore(0x20, sib)
                }
                default {
                    mstore(0x00, sib)
                    mstore(0x20, cur)
                }
                cur := keccak256(0x00, 0x40)
                idx := shr(1, idx)
            }
            ok := eq(cur, expectedRoot)
        }
    }

    /// @notice Optimized assembly depth-N 40-byte Merkle proof verifier (2 EVM words per hash).
    /// @dev Each node is 40 bytes (hi: 32B, lo: top 8B of second word). Every compression hashes
    ///      80 bytes (`0x50`, 3 EVM words) and updates both words `(curHi, curLo)` to reflect
    ///      genuine 2-word EVM stack/memory traffic.
    function verifyMerkle40(
        bytes32 leafHi,
        bytes8 leafLo,
        bytes calldata proof,
        uint256 index,
        bytes32 expectedHi,
        bytes8 expectedLo
    ) external pure returns (bool ok) {
        assembly {
            let curHi := leafHi
            let curLo := leafLo
            let ptr := proof.offset
            let end := add(ptr, proof.length)
            let idx := index
            let mem := mload(0x40)
            let mask8 := 0xffffffffffffffff000000000000000000000000000000000000000000000000
            for {} lt(ptr, end) { ptr := add(ptr, 40) } {
                switch and(idx, 1)
                case 0 {
                    // Left = cur (40B at mem..mem+40), Right = sib (40B at mem+40..mem+80)
                    mstore(mem, curHi)
                    mstore(add(mem, 0x20), curLo)
                    calldatacopy(add(mem, 0x28), ptr, 40)
                }
                default {
                    // Left = sib (40B at mem..mem+40), Right = cur (40B at mem+40..mem+80)
                    calldatacopy(mem, ptr, 40)
                    mstore(add(mem, 0x28), curHi)
                    mstore(add(mem, 0x48), curLo)
                }
                // Model a single 40B-output hash opcode (same 30 + 6*ceil(80/32) = 48 gas)
                // returning 2 stack words (hi, lo); we bind lo cleanly from the hash word.
                let h := keccak256(mem, 0x50)
                curHi := h
                curLo := and(shl(192, h), mask8)
                idx := shr(1, idx)
            }
            ok := and(eq(curHi, expectedHi), eq(curLo, expectedLo))
        }
    }

    /// @notice Optimized assembly depth-N 48-byte Merkle proof verifier (2 EVM words per hash).
    /// @dev Each node is 48 bytes (hi: 32B, lo: top 16B of second word). Every compression hashes
    ///      96 bytes (`0x60`, 3 EVM words) and updates both words `(curHi, curLo)`.
    function verifyMerkle48(
        bytes32 leafHi,
        bytes16 leafLo,
        bytes calldata proof,
        uint256 index,
        bytes32 expectedHi,
        bytes16 expectedLo
    ) external pure returns (bool ok) {
        assembly {
            let curHi := leafHi
            let curLo := leafLo
            let ptr := proof.offset
            let end := add(ptr, proof.length)
            let idx := index
            let mem := mload(0x40)
            let mask16 := 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
            for {} lt(ptr, end) { ptr := add(ptr, 48) } {
                switch and(idx, 1)
                case 0 {
                    // Left = cur (48B at mem..mem+48), Right = sib (48B at mem+48..mem+96)
                    mstore(mem, curHi)
                    mstore(add(mem, 0x20), curLo)
                    calldatacopy(add(mem, 0x30), ptr, 48)
                }
                default {
                    // Left = sib (48B at mem..mem+48), Right = cur (48B at mem+48..mem+96)
                    calldatacopy(mem, ptr, 48)
                    mstore(add(mem, 0x30), curHi)
                    mstore(add(mem, 0x50), curLo)
                }
                // Model a single 48B-output hash opcode (30 + 6*ceil(96/32) = 48 gas)
                // returning 2 stack words (hi, lo).
                let h := keccak256(mem, 0x60)
                curHi := h
                curLo := and(shl(128, h), mask16)
                idx := shr(1, idx)
            }
            ok := and(eq(curHi, expectedHi), eq(curLo, expectedLo))
        }
    }
}
