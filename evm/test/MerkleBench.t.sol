// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../src/MerkleBench.sol";

contract MerkleBenchTest {
    MerkleBench internal bench;

    function setUp() public {
        bench = new MerkleBench();
    }

    function test_storeRoot32_cold() public {
        bench.storeRoot32(1, keccak256("root32"));
    }

    function test_storeRoot40_cold() public {
        bench.storeRoot40(1, keccak256("root40_hi"), bytes8(0x0102030405060708));
    }

    function test_storeRoot48_cold() public {
        bench.storeRoot48(
            1,
            keccak256("root48_hi"),
            bytes16(0x0102030405060708090a0b0c0d0e0f10)
        );
    }

    function test_loadRoot32_warm() public {
        bytes32 r = keccak256("root32");
        bench.storeRoot32(7, r);
        require(bench.loadRoot32(7) == r, "root32 mismatch");
    }

    function test_loadRoot40_warm() public {
        bytes32 hi = keccak256("root40_hi");
        bytes8 lo = bytes8(0x0102030405060708);
        bench.storeRoot40(7, hi, lo);
        (bytes32 rHi, bytes8 rLo) = bench.loadRoot40(7);
        require(rHi == hi && rLo == lo, "root40 mismatch");
    }

    function test_loadRoot48_warm() public {
        bytes32 hi = keccak256("root48_hi");
        bytes16 lo = bytes16(0x0102030405060708090a0b0c0d0e0f10);
        bench.storeRoot48(7, hi, lo);
        (bytes32 rHi, bytes16 rLo) = bench.loadRoot48(7);
        require(rHi == hi && rLo == lo, "root48 mismatch");
    }

    function _buildProof32(uint256 depth, uint256 index)
        internal
        pure
        returns (bytes32 leaf, bytes memory proof, bytes32 root)
    {
        leaf = keccak256("leaf32");
        proof = new bytes(depth * 32);
        bytes32 cur = leaf;
        uint256 idx = index;
        for (uint256 i = 0; i < depth; i++) {
            bytes32 sib = keccak256(abi.encodePacked("sib32", i));
            assembly {
                mstore(add(add(proof, 32), mul(i, 32)), sib)
            }
            if ((idx & 1) == 0) {
                cur = keccak256(abi.encodePacked(cur, sib));
            } else {
                cur = keccak256(abi.encodePacked(sib, cur));
            }
            idx >>= 1;
        }
        root = cur;
    }

    function _buildProof40(uint256 depth, uint256 index)
        internal
        pure
        returns (bytes32 leafHi, bytes8 leafLo, bytes memory proof, bytes32 rootHi, bytes8 rootLo)
    {
        leafHi = keccak256("leaf40");
        leafLo = bytes8(0x1122334455667788);
        proof = new bytes(depth * 40);
        bytes32 curHi = leafHi;
        bytes8 curLo = leafLo;
        uint256 idx = index;
        for (uint256 i = 0; i < depth; i++) {
            bytes32 sibHi = keccak256(abi.encodePacked("sib40", i));
            bytes8 sibLo = bytes8(uint64(i + 0x100000001));
            uint256 off = i * 40;
            assembly {
                mstore(add(add(proof, 32), off), sibHi)
                mstore(add(add(proof, 64), off), sibLo)
            }
            bytes32 h;
            if ((idx & 1) == 0) {
                h = keccak256(abi.encodePacked(curHi, curLo, sibHi, sibLo));
            } else {
                h = keccak256(abi.encodePacked(sibHi, sibLo, curHi, curLo));
            }
            curHi = h;
            curLo = bytes8(uint64(uint256(h)));
            idx >>= 1;
        }
        rootHi = curHi;
        rootLo = curLo;
    }

    function _buildProof48(uint256 depth, uint256 index)
        internal
        pure
        returns (bytes32 leafHi, bytes16 leafLo, bytes memory proof, bytes32 rootHi, bytes16 rootLo)
    {
        leafHi = keccak256("leaf48");
        leafLo = bytes16(0x112233445566778899aabbccddeeff00);
        proof = new bytes(depth * 48);
        bytes32 curHi = leafHi;
        bytes16 curLo = leafLo;
        uint256 idx = index;
        for (uint256 i = 0; i < depth; i++) {
            bytes32 sibHi = keccak256(abi.encodePacked("sib48", i));
            bytes16 sibLo = bytes16(uint128(i + 0x100000001));
            uint256 off = i * 48;
            assembly {
                mstore(add(add(proof, 32), off), sibHi)
                mstore(add(add(proof, 64), off), sibLo)
            }
            bytes32 h;
            if ((idx & 1) == 0) {
                h = keccak256(abi.encodePacked(curHi, curLo, sibHi, sibLo));
            } else {
                h = keccak256(abi.encodePacked(sibHi, sibLo, curHi, curLo));
            }
            curHi = h;
            curLo = bytes16(uint128(uint256(h)));
            idx >>= 1;
        }
        rootHi = curHi;
        rootLo = curLo;
    }

    function test_verifyMerkle32_depth32() public view {
        (bytes32 leaf, bytes memory proof, bytes32 root) = _buildProof32(32, 0xA5A5A5A5);
        uint256 g0 = gasleft();
        bool ok = bench.verifyMerkle32(leaf, proof, 0xA5A5A5A5, root);
        uint256 used = g0 - gasleft();
        require(ok && used > 0, "verify32 failed");
    }

    function test_verifyMerkle40_depth32() public view {
        (bytes32 lHi, bytes8 lLo, bytes memory proof, bytes32 rHi, bytes8 rLo) =
            _buildProof40(32, 0xA5A5A5A5);
        uint256 g0 = gasleft();
        bool ok = bench.verifyMerkle40(lHi, lLo, proof, 0xA5A5A5A5, rHi, rLo);
        uint256 used = g0 - gasleft();
        require(ok && used > 0, "verify40 failed");
    }

    function test_verifyMerkle48_depth32() public view {
        (bytes32 lHi, bytes16 lLo, bytes memory proof, bytes32 rHi, bytes16 rLo) =
            _buildProof48(32, 0xA5A5A5A5);
        uint256 g0 = gasleft();
        bool ok = bench.verifyMerkle48(lHi, lLo, proof, 0xA5A5A5A5, rHi, rLo);
        uint256 used = g0 - gasleft();
        require(ok && used > 0, "verify48 failed");
    }
}
