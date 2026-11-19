// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Spike: one EEZ post that settles two zones at once. Both zones run the real PolicyContract and
/// ProofAdapter over RISC Zero's mock verifier, with distinct program keys. Every seal is a mock seal
/// over the public inputs hash recomputed here the way EEZ computes it, so a landing post shows
/// the recomputation matches EEZ's.

import {Test} from "forge-std/Test.sol";
import {EEZ, ProofSystemBatchPerVerificationEntries, RollupIdWithProofSystems} from "eez/EEZ.sol";
import {
    ExecutionEntry,
    RollupUpdate,
    L2ToL1Call,
    ExpectedL1ToL2Call,
    StaticExecutionEntry,
    ExpectedRootPerRollup
} from "eez/interfaces/IEEZ.sol";
import {RiscZeroMockVerifier} from "risc0/test/RiscZeroMockVerifier.sol";
import {PolicyContract} from "../src/PolicyContract.sol";
import {ProofAdapter} from "../src/ProofAdapter.sol";

contract JointPostSpike is Test {
    bytes32 constant GENESIS_A = bytes32(uint256(0xa0));
    bytes32 constant GENESIS_B = bytes32(uint256(0xb0));
    bytes32 constant NEXT_A = bytes32(uint256(0xa1));
    bytes32 constant NEXT_B = bytes32(uint256(0xb1));
    bytes32 constant KEY_A = keccak256("zone A batch program");
    bytes32 constant KEY_B = keccak256("zone B batch program");
    address constant POSTER = address(0x5e9);
    address constant C1 = address(0xc1);
    address constant C2 = address(0xc2);
    address constant C3 = address(0xc3);

    EEZ eez;
    RiscZeroMockVerifier verifier;
    ProofAdapter adA;
    ProofAdapter adB;
    PolicyContract polA;
    PolicyContract polB;
    uint64 ridA;
    uint64 ridB;
    uint64 t;

    function setUp() public {
        vm.warp(1_000_000);
        t = uint64(block.timestamp);
        eez = new EEZ(makeAddr("recovery"));
        verifier = new RiscZeroMockVerifier(bytes4(0xffffffff));
        adA = new ProofAdapter(verifier, KEY_A, keccak256("zone A leg"), [C1, C2, C3]);
        adB = new ProofAdapter(verifier, KEY_B, keccak256("zone B leg"), [C1, C2, C3]);
        // Zone B has a tighter skew than zone A, so one `t` can fall inside A's window and outside B's.
        polA = new PolicyContract(eez, GENESIS_A, adA, _params(60));
        polB = new PolicyContract(eez, GENESIS_B, adB, _params(30));
        ridA = eez.registerRollup(address(polA), GENESIS_A);
        ridB = eez.registerRollup(address(polB), GENESIS_B);
        assertLt(ridA, ridB);
    }

    function _params(uint64 skew) internal pure returns (PolicyContract.Params memory) {
        return
            PolicyContract.Params({cadence: 60, skew: skew, forceDelay: 3600, slots: 4, adapterTimelock: 3600, fee: 0});
    }

    // ---------- post construction ----------

    function _records(address to) internal pure returns (bytes memory) {
        return abi.encodePacked(address(0x70c), uint128(5), to);
    }

    function _update(uint64 rid, bytes32 cur, bytes32 next) internal pure returns (RollupUpdate memory) {
        return RollupUpdate({rollupId: rid, etherDelta: 0, currentRoot: cur, newRoot: next});
    }

    /// The zone's withdraw call: source `(0^20, rid)`, so EEZ dispatches it through the zone proxy.
    function _withdraw(uint64 rid, address policy, address to) internal pure returns (L2ToL1Call memory) {
        return L2ToL1Call({
            revertNextNCalls: 0,
            isStatic: false,
            gas: 0,
            sourceAddress: address(0),
            sourceRollupId: rid,
            targetAddress: policy,
            value: 0,
            data: abi.encodeCall(PolicyContract.withdraw, (_records(to), uint64(0)))
        });
    }

    /// EEZBase `_rollingHashEntryBegin` / `_rollingHashCallBegin` / `_rollingHashCallEnd`, with every
    /// call expected to succeed with empty return data.
    function _rolling(RollupUpdate[] memory ups, L2ToL1Call[] memory calls) internal pure returns (bytes32 h) {
        bytes32 roots;
        for (uint256 i; i < ups.length; i++) {
            roots = keccak256(abi.encodePacked(roots, ups[i].rollupId, ups[i].currentRoot));
        }
        h = keccak256(abi.encodePacked(roots, bytes32(0)));
        for (uint256 i; i < calls.length; i++) {
            L2ToL1Call memory c = calls[i];
            bytes32 cc = keccak256(
                abi.encode(
                    false, c.sourceAddress, c.sourceRollupId, c.targetAddress, uint64(0), uint256(0), uint64(0), c.data
                )
            );
            h = keccak256(abi.encodePacked(h, uint8(1), cc));
            h = keccak256(abi.encodePacked(h, uint8(2), true, bytes("")));
        }
    }

    function _entry(RollupUpdate[] memory ups, L2ToL1Call[] memory calls, uint64 dest)
        internal
        pure
        returns (ExecutionEntry memory)
    {
        return ExecutionEntry({
            rollupUpdates: ups,
            proxyEntryHash: bytes32(0),
            l2ToL1Calls: calls,
            expectedL1ToL2Calls: new ExpectedL1ToL2Call[](0),
            rollingHash: _rolling(ups, calls),
            destinationRollupId: dest,
            success: true,
            returnData: ""
        });
    }

    /// Shape 1: one entry carrying both root updates and both withdraw calls.
    function _oneEntry(bytes32 curB, bytes32 nextB) internal view returns (ExecutionEntry[] memory es) {
        RollupUpdate[] memory ups = new RollupUpdate[](2);
        ups[0] = _update(ridA, GENESIS_A, NEXT_A);
        ups[1] = _update(ridB, curB, nextB);
        L2ToL1Call[] memory calls = new L2ToL1Call[](2);
        calls[0] = _withdraw(ridA, address(polA), address(0xa11ce));
        calls[1] = _withdraw(ridB, address(polB), address(0xb0b));
        es = new ExecutionEntry[](1);
        es[0] = _entry(ups, calls, ridA);
    }

    /// Shape 2: one entry per zone, each with its own destination.
    function _twoEntries(bytes32 curB) internal view returns (ExecutionEntry[] memory es) {
        es = new ExecutionEntry[](2);
        RollupUpdate[] memory ups = new RollupUpdate[](1);
        L2ToL1Call[] memory calls = new L2ToL1Call[](1);
        ups[0] = _update(ridA, GENESIS_A, NEXT_A);
        calls[0] = _withdraw(ridA, address(polA), address(0xa11ce));
        es[0] = _entry(ups, calls, ridA);
        ups = new RollupUpdate[](1);
        calls = new L2ToL1Call[](1);
        ups[0] = _update(ridB, curB, NEXT_B);
        calls[0] = _withdraw(ridB, address(polB), address(0xb0b));
        es[1] = _entry(ups, calls, ridB);
    }

    /// EEZ.sol `_verifyProofSystemBatch`: the shared input, then `H(shared, acc_k)` per adapter,
    /// for two rollups in ascending id. Each zone selects only its own adapter, so `acc_k` folds
    /// one `(rollupId, VKEY)` pair.
    function _pihFor(
        ExecutionEntry[] memory es,
        bytes memory callData,
        uint64[2] memory rids,
        bytes[2] memory cds,
        address sender,
        bytes32 vk
    ) internal pure returns (bytes32[2] memory pih) {
        bytes32[] memory entryHashes = new bytes32[](es.length);
        for (uint256 i; i < es.length; i++) {
            entryHashes[i] = keccak256(abi.encode(es[i]));
        }
        bytes32[] memory cd = new bytes32[](2);
        cd[0] = keccak256(abi.encode(rids[0], cds[0]));
        cd[1] = keccak256(abi.encode(rids[1], cds[1]));
        bytes32 shared = keccak256(
            abi.encodePacked(
                abi.encode(entryHashes),
                abi.encode(new bytes32[](0)),
                abi.encode(new bytes32[](0)),
                keccak256(callData),
                abi.encode(cd),
                sender
            )
        );
        for (uint256 k; k < 2; k++) {
            pih[k] = keccak256(abi.encodePacked(shared, keccak256(abi.encode(bytes32(0), rids[k], vk))));
        }
    }

    function _pih(ExecutionEntry[] memory es, bytes memory callData, bytes memory cdA, bytes memory cdB, address sender)
        internal
        view
        returns (bytes32 pihA, bytes32 pihB)
    {
        bytes32[2] memory p = _pihFor(es, callData, [ridA, ridB], [cdA, cdB], sender, polA.VKEY());
        (pihA, pihB) = (p[0], p[1]);
    }

    function _pih(ExecutionEntry[] memory es, bytes memory callData) internal view returns (bytes32, bytes32) {
        return _pih(es, callData, polA.getCustomData(t), polB.getCustomData(t), POSTER);
    }

    /// The adapter's journal is the 32-byte public inputs hash; the verifier gets its sha256.
    function _seal(bytes32 key, bytes32 pih) internal view returns (bytes memory) {
        return verifier.mockProve(key, sha256(abi.encodePacked(pih))).seal;
    }

    function _batch(ExecutionEntry[] memory es, bytes memory callData, bytes memory sealA, bytes memory sealB)
        internal
        view
        returns (ProofSystemBatchPerVerificationEntries memory b)
    {
        return _batchFor(es, callData, [ridA, ridB], [adA, adB], [sealA, sealB]);
    }

    /// A post of two rollups in ascending id, each with its own adapter and seal.
    function _batchFor(
        ExecutionEntry[] memory es,
        bytes memory callData,
        uint64[2] memory rids,
        ProofAdapter[2] memory ads,
        bytes[2] memory seals
    ) internal view returns (ProofSystemBatchPerVerificationEntries memory b) {
        // `proofSystems` must be address-ascending; proofs align to it.
        (uint64 iA, uint64 iB) = address(ads[0]) < address(ads[1]) ? (uint64(0), uint64(1)) : (uint64(1), uint64(0));
        address[] memory pss = new address[](2);
        bytes[] memory proofs = new bytes[](2);
        (pss[iA], pss[iB]) = (address(ads[0]), address(ads[1]));
        (proofs[iA], proofs[iB]) = (seals[0], seals[1]);
        RollupIdWithProofSystems[] memory r = new RollupIdWithProofSystems[](2);
        uint64[] memory selA = new uint64[](1);
        uint64[] memory selB = new uint64[](1);
        (selA[0], selB[0]) = (iA, iB);
        r[0] = RollupIdWithProofSystems({rollupId: rids[0], proofSystemIndexes: selA});
        r[1] = RollupIdWithProofSystems({rollupId: rids[1], proofSystemIndexes: selB});
        b = ProofSystemBatchPerVerificationEntries({
            expectedRootPerRollup: new ExpectedRootPerRollup[](0),
            entries: es,
            staticEntries: new StaticExecutionEntry[](0),
            immediateEntryCount: es.length,
            immediateStaticEntryCount: 0,
            proofSystems: pss,
            rollupIdsWithProofSystems: r,
            blobIndices: new uint256[](0),
            callData: callData,
            proofs: proofs,
            blockNumber: t,
            bindMsgSenderInPublicInput: true
        });
    }

    function _sealed(ExecutionEntry[] memory es, bytes memory callData)
        internal
        view
        returns (ProofSystemBatchPerVerificationEntries memory)
    {
        (bytes32 pihA, bytes32 pihB) = _pih(es, callData);
        return _batch(es, callData, _seal(KEY_A, pihA), _seal(KEY_B, pihB));
    }

    function _post(ProofSystemBatchPerVerificationEntries memory b) internal {
        vm.prank(POSTER);
        eez.postAndVerifyBatch(b);
    }

    function _root(uint64 rid) internal view returns (bytes32 r) {
        (, r,) = eez.rollups(rid);
    }

    function _assertBothSettled() internal view {
        assertEq(_root(ridA), NEXT_A, "A root");
        assertEq(_root(ridB), NEXT_B, "B root");
        (,, address toA,) = polA.records(0);
        (,, address toB,) = polB.records(0);
        assertEq(toA, address(0xa11ce), "A record");
        assertEq(toB, address(0xb0b), "B record");
    }

    function _assertNeitherSettled() internal view {
        assertEq(_root(ridA), GENESIS_A, "A root");
        assertEq(_root(ridB), GENESIS_B, "B root");
        assertEq(_recordCount(polA), 0, "A records");
        assertEq(_recordCount(polB), 0, "B records");
    }

    function _recordCount(PolicyContract p) internal view returns (uint256) {
        try p.records(0) returns (address, uint128, address, bool) {
            return 1;
        } catch {
            return 0;
        }
    }

    // ---------- shapes that land (questions 1, 2, 3, 5, 7) ----------

    /// One entry, two RollupUpdates (ascending rollupId), both withdraws. Each policy is asked for
    /// vkeys with only its own adapter, and both get `getCustomData(t)` with the same `t`.
    function test_oneEntry_settlesBothZones() public {
        address[] memory onlyA = new address[](1);
        address[] memory onlyB = new address[](1);
        (onlyA[0], onlyB[0]) = (address(adA), address(adB));
        ProofSystemBatchPerVerificationEntries memory b = _sealed(_oneEntry(GENESIS_B, NEXT_B), "");
        (bytes32 pihA, bytes32 pihB) = _pih(_oneEntry(GENESIS_B, NEXT_B), "");
        (bytes memory sealA, bytes memory sealB) = (_seal(KEY_A, pihA), _seal(KEY_B, pihB));
        vm.expectCall(address(polA), abi.encodeCall(PolicyContract.checkProofSystemsAndGetVkeys, (onlyA)), 1);
        vm.expectCall(address(polB), abi.encodeCall(PolicyContract.checkProofSystemsAndGetVkeys, (onlyB)), 1);
        vm.expectCall(address(polA), abi.encodeCall(PolicyContract.getCustomData, (t)), 1);
        vm.expectCall(address(polB), abi.encodeCall(PolicyContract.getCustomData, (t)), 1);
        vm.expectCall(address(adA), abi.encodeCall(ProofAdapter.verify, (sealA, pihA)), 1);
        vm.expectCall(address(adB), abi.encodeCall(ProofAdapter.verify, (sealB, pihB)), 1);
        _post(b);
        _assertBothSettled();
    }

    /// One entry per zone, `immediateEntryCount = 2`.
    function test_twoEntries_settlesBothZones() public {
        _post(_sealed(_twoEntries(GENESIS_B), ""));
        _assertBothSettled();
    }

    // ---------- execution-level atomicity per shape (question 2) ----------

    /// Two entries: zone B's entry fails at execution (stale currentRoot, proven as posted).
    /// EEZ skips it and lands zone A alone; zone B is still marked verified this block.
    function test_twoEntries_failedEntryB_isSkipped_zoneALands() public {
        bytes32 stale = bytes32(uint256(0xdead));
        vm.roll(block.number + 1);
        assertTrue(eez.lastVerifiedBlock(ridB) != block.number, "B not verified yet");
        vm.expectEmit(address(eez));
        emit EEZ.L2TxSkipped(1, abi.encodeWithSelector(EEZ.RootMismatch.selector, ridB));
        _post(_sealed(_twoEntries(stale), ""));
        assertEq(_root(ridA), NEXT_A, "A moved");
        assertEq(_root(ridB), GENESIS_B, "B did not move");
        assertEq(_recordCount(polA), 1, "A withdraw ran");
        assertEq(_recordCount(polB), 0, "B withdraw did not run");
        assertEq(eez.lastVerifiedBlock(ridB), block.number, "B marked verified");
    }

    /// One entry: the same failure reverts the whole post.
    function test_oneEntry_failedUpdateB_revertsWholePost() public {
        ProofSystemBatchPerVerificationEntries memory b = _sealed(_oneEntry(bytes32(uint256(0xdead)), NEXT_B), "");
        vm.prank(POSTER);
        vm.expectRevert(EEZ.AllImmediateL2TxsFailed.selector);
        eez.postAndVerifyBatch(b);
        _assertNeitherSettled();
    }

    // ---------- proof-level atomicity (question 8) ----------

    function test_oneEntry_badSealB_revertsWholePost() public {
        ExecutionEntry[] memory es = _oneEntry(GENESIS_B, NEXT_B);
        (bytes32 pihA,) = _pih(es, "");
        ProofSystemBatchPerVerificationEntries memory b = _batch(es, "", _seal(KEY_A, pihA), _seal(KEY_B, pihA));
        vm.prank(POSTER);
        vm.expectRevert(EEZ.InvalidProof.selector);
        eez.postAndVerifyBatch(b);
        _assertNeitherSettled();
    }

    function test_twoEntries_badSealB_revertsWholePost() public {
        ExecutionEntry[] memory es = _twoEntries(GENESIS_B);
        (bytes32 pihA,) = _pih(es, "");
        ProofSystemBatchPerVerificationEntries memory b = _batch(es, "", _seal(KEY_A, pihA), _seal(KEY_B, pihA));
        vm.prank(POSTER);
        vm.expectRevert(EEZ.InvalidProof.selector);
        eez.postAndVerifyBatch(b);
        _assertNeitherSettled();
    }

    // ---------- zone A's proof binds zone B's data (question 5) ----------

    /// B's seal is over the posted content; A's seal is over the same post with B's old newRoot.
    function test_sealA_bindsZoneBRootUpdate() public {
        (bytes32 pihA,) = _pih(_oneEntry(GENESIS_B, NEXT_B), "");
        ExecutionEntry[] memory posted = _oneEntry(GENESIS_B, bytes32(uint256(0xb2)));
        (, bytes32 pihB) = _pih(posted, "");
        ProofSystemBatchPerVerificationEntries memory b = _batch(posted, "", _seal(KEY_A, pihA), _seal(KEY_B, pihB));
        vm.prank(POSTER);
        vm.expectRevert(EEZ.InvalidProof.selector);
        eez.postAndVerifyBatch(b);
    }

    /// B's seal is over B's real customData; A's seal is over a different customData for B.
    function test_sealA_bindsZoneBCustomData() public {
        ExecutionEntry[] memory es = _oneEntry(GENESIS_B, NEXT_B);
        bytes memory cdA = polA.getCustomData(t);
        bytes memory wrongCdB = abi.encodePacked(t, uint64(1), bytes32(0), uint64(0), bytes32(0));
        (bytes32 pihA,) = _pih(es, "", cdA, wrongCdB, POSTER);
        (, bytes32 pihB) = _pih(es, "");
        ProofSystemBatchPerVerificationEntries memory b = _batch(es, "", _seal(KEY_A, pihA), _seal(KEY_B, pihB));
        vm.prank(POSTER);
        vm.expectRevert(EEZ.InvalidProof.selector);
        eez.postAndVerifyBatch(b);
    }

    // ---------- batch time and halt (question 3) ----------

    function test_haltedZoneB_revertsWholePost() public {
        vm.prank(C1);
        polB.approve(PolicyContract.Action.Halt, "", 0, address(adB));
        vm.prank(C2);
        polB.approve(PolicyContract.Action.Halt, "", 0, address(adB));
        ExecutionEntry[] memory es = _oneEntry(GENESIS_B, NEXT_B);
        // B's customData cannot be read; the seals do not matter, getCustomData reverts first.
        ProofSystemBatchPerVerificationEntries memory b = _batch(es, "", "", "");
        vm.prank(POSTER);
        vm.expectRevert(PolicyContract.NotRunning.selector);
        eez.postAndVerifyBatch(b);
        _assertNeitherSettled();
    }

    /// `t` 45 s old: inside zone A's 60 s skew, outside zone B's 30 s skew.
    function test_batchTimeOutsideZoneBWindow_revertsWholePost() public {
        vm.warp(block.timestamp + 45);
        polA.getCustomData(t);
        ProofSystemBatchPerVerificationEntries memory b = _batch(_oneEntry(GENESIS_B, NEXT_B), "", "", "");
        vm.prank(POSTER);
        vm.expectRevert(PolicyContract.BadTime.selector);
        eez.postAndVerifyBatch(b);
    }

    // ---------- bound sender (question 4) ----------

    function test_otherSender_cannotLandJointPost() public {
        ProofSystemBatchPerVerificationEntries memory b = _sealed(_oneEntry(GENESIS_B, NEXT_B), "");
        vm.prank(address(0xbad));
        vm.expectRevert(EEZ.InvalidProof.selector);
        eez.postAndVerifyBatch(b);
    }

    // ---------- batch call data (question 6) ----------

    /// A list both statements commit to, carried as `callData` and folded as `keccak256(callData)`.
    function test_callData_foldedAsKeccak_lands() public {
        bytes32[] memory list = new bytes32[](2);
        (list[0], list[1]) = (keccak256("zone A item"), keccak256("zone B item"));
        _post(_sealed(_oneEntry(GENESIS_B, NEXT_B), abi.encode(list)));
        _assertBothSettled();
    }

    function test_callData_notInSeals_reverts() public {
        ExecutionEntry[] memory es = _oneEntry(GENESIS_B, NEXT_B);
        (bytes32 pihA, bytes32 pihB) = _pih(es, "");
        bytes memory list = abi.encode(keccak256("zone A item"));
        ProofSystemBatchPerVerificationEntries memory b = _batch(es, list, _seal(KEY_A, pihA), _seal(KEY_B, pihB));
        vm.prank(POSTER);
        vm.expectRevert(EEZ.InvalidProof.selector);
        eez.postAndVerifyBatch(b);
    }

    // ---------- the partner's call (cross-zone extension) ----------

    bytes32 constant GENESIS_C = bytes32(uint256(0xc0));
    bytes32 constant NEXT_C = bytes32(uint256(0xc1));
    bytes32 constant KEY_C = keccak256("zone C batch program");

    /// Zone A with a third rollup C, whose call goes to `target`, sealed for both.
    function _postWithC(uint64 ridC, PolicyContract polC, ProofAdapter adC, address target)
        internal
        view
        returns (ProofSystemBatchPerVerificationEntries memory)
    {
        RollupUpdate[] memory ups = new RollupUpdate[](2);
        ups[0] = _update(ridA, GENESIS_A, NEXT_A);
        ups[1] = _update(ridC, GENESIS_C, NEXT_C);
        L2ToL1Call[] memory calls = new L2ToL1Call[](2);
        calls[0] = _withdraw(ridA, address(polA), address(0xa11ce));
        calls[1] = _withdraw(ridC, target, address(0xc0c));
        ExecutionEntry[] memory es = new ExecutionEntry[](1);
        es[0] = _entry(ups, calls, ridA);
        bytes32[2] memory pih =
            _pihFor(es, "", [ridA, ridC], [polA.getCustomData(t), polC.getCustomData(t)], POSTER, polA.VKEY());
        return _batchFor(es, "", [ridA, ridC], [adA, adC], [_seal(KEY_A, pih[0]), _seal(KEY_C, pih[1])]);
    }

    /// Rollup registration is open, so zone A's partner call is fixed by target, not by rollup:
    /// a rollup C whose call targets zone B's policy cannot land, since `polB.withdraw` accepts
    /// only zone B's proxy. The same post with C's call to C's own policy lands.
    function test_otherRollupCallingPartnerPolicy_reverts() public {
        ProofAdapter adC = new ProofAdapter(verifier, KEY_C, keccak256("zone C leg"), [C1, C2, C3]);
        PolicyContract polC = new PolicyContract(eez, GENESIS_C, adC, _params(60));
        uint64 ridC = eez.registerRollup(address(polC), GENESIS_C);
        assertLt(ridA, ridC);

        ProofSystemBatchPerVerificationEntries memory b = _postWithC(ridC, polC, adC, address(polB));
        vm.prank(POSTER);
        vm.expectRevert(EEZ.AllImmediateL2TxsFailed.selector);
        eez.postAndVerifyBatch(b);
        _assertNeitherSettled();

        _post(_postWithC(ridC, polC, adC, address(polC)));
        assertEq(_root(ridA), NEXT_A, "A root");
        assertEq(_root(ridC), NEXT_C, "C root");
    }

    function _custom(uint8 x) internal pure returns (bytes memory) {
        return abi.encodePacked(uint64(1_000_000), uint64(0), bytes32(uint256(x)), uint64(0), bytes32(uint256(x + 1)));
    }

    /// The joint post of zone-core's `joint_public_inputs_hash_matches_the_forge_spike`: zones
    /// at rollups 1 and 2, policies `0xaa` and `0xbb`, one listed deal. Both public inputs
    /// hashes, computed here as EEZ computes them, are the values that test pins.
    function test_jointPublicInputsHash_isPinned() public pure {
        (address polX, address polY) = (address(0xaa), address(0xbb));
        RollupUpdate[] memory ups = new RollupUpdate[](2);
        ups[0] = _update(1, bytes32(uint256(0xa0)), bytes32(uint256(0xa1)));
        ups[1] = _update(2, bytes32(uint256(0xb0)), bytes32(uint256(0xb1)));
        L2ToL1Call[] memory calls = new L2ToL1Call[](2);
        calls[0] = _withdraw(1, polX, address(0xa11c));
        calls[1] = _withdraw(2, polY, address(0xb0b));
        ExecutionEntry[] memory es = new ExecutionEntry[](1);
        es[0] = _entry(ups, calls, 1);
        bytes memory list = abi.encodePacked(bytes32(uint256(0xd1)), uint64(31337), polX, uint64(31337), polY);
        bytes32[2] memory pih =
            _pihFor(es, list, [uint64(1), uint64(2)], [_custom(3), _custom(5)], address(0x5e9), bytes32(uint256(1)));
        assertEq(pih[0], 0xfaf2ac8728b94048c9716858f162787f04340b8c7a3fff45092a4d0ac0a520c8, "zone A");
        assertEq(pih[1], 0xfa6d517bbe791c34349cee877e3bfa87f28fbd355019aba65eddeae9eb9cb6ee, "zone B");
    }
}
