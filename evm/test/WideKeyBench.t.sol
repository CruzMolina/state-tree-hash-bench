// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "../src/WideKeyBench.sol";

contract WideKeyBenchTest {
    WideKeyBench internal bench;

    address internal constant ALICE = address(0xA11CE);
    address internal constant BOB = address(0xB0B);
    address internal constant CAROL = address(0xCA201);

    function setUp() public {
        bench = new WideKeyBench();
        bench.mintStandard(ALICE, 1000 ether);
        bench.mintStandard(BOB, 100 ether);
        bench.mintSplit(ALICE, 1000 ether);
        bench.mintSplit(BOB, 100 ether);
    }

    /// @notice Warm-recipient transfer (both accounts already non-zero: 2,900 gas SSTORE updates).
    function test_transferStandard_existingRecipient() public {
        bench.transferStandard(ALICE, BOB, 10 ether);
        require(bench.balStd(ALICE) == 990 ether && bench.balStd(BOB) == 110 ether, "std warm");
    }

    function test_transferSplitMirror_existingRecipient() public {
        bench.transferSplitMirror(ALICE, BOB, 10 ether);
        require(
            bench.balSplitA(ALICE) == 990 ether && bench.balSplitB(ALICE) == 990 ether &&
                bench.balSplitA(BOB) == 110 ether && bench.balSplitB(BOB) == 110 ether,
            "split warm"
        );
    }

    /// @notice Cold-recipient transfer (new holder zero-to-nonzero 20,000 gas SSTORE per slot).
    function test_transferStandard_newRecipient() public {
        bench.transferStandard(ALICE, CAROL, 10 ether);
        require(bench.balStd(CAROL) == 10 ether, "std cold");
    }

    function test_transferSplitMirror_newRecipient() public {
        bench.transferSplitMirror(ALICE, CAROL, 10 ether);
        require(bench.balSplitA(CAROL) == 10 ether && bench.balSplitB(CAROL) == 10 ether, "split cold");
    }

    function test_transferSplitMirror_selfTransfer_noInflation() public {
        bench.transferSplitMirror(ALICE, ALICE, 10 ether);
        require(bench.balSplitA(ALICE) == 1000 ether && bench.balSplitB(ALICE) == 1000 ether, "self xfer");
    }

    /// @notice Demonstrates Vitalik's single-key collision hazard: colliding ONLY `balSplitA[ALICE]`
    ///         (at 2^85.3 BHT / 2^102.4 CNS) breaks ALICE's mirror invariant and permanently DoS's
    ///         her transfers even though `balSplitB[ALICE]` was never collided.
    function test_splitKey_singleKeyCollision_causesDoS() public {
        // `balSplitA` is at storage slot 1 (balStd = slot 0, balSplitA = slot 1, balSplitB = slot 2).
        bytes32 aliceSlotA = bench.deriveMappingSlot(ALICE, 1);
        bench.simulateSingleKeyCollisionWrite(aliceSlotA, 123);

        // Now ALICE's split-key transfer reverts with SplitKeyCorrupted()!
        (bool ok, bytes memory ret) = address(bench).call(
            abi.encodeWithSelector(WideKeyBench.transferSplitMirror.selector, ALICE, BOB, 1 ether)
        );
        require(!ok, "expected revert after single-key collision");
        require(bytes4(ret) == WideKeyBench.SplitKeyCorrupted.selector, "wrong error selector");
    }
}
