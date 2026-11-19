// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

import {Test, console} from "forge-std/Test.sol";
import {EEZ, ProofSystemBatchPerVerificationEntries, RollupIdWithProofSystems} from "eez/EEZ.sol";
import {
    ExecutionEntry,
    RollupUpdate,
    L2ToL1Call,
    ExpectedL1ToL2Call,
    StaticExecutionEntry,
    ExpectedRootPerRollup
} from "eez/interfaces/IEEZ.sol";
import {IRollupContract} from "eez/interfaces/IRollup.sol";
import {MockProofSystem} from "eez-test/mocks/MockProofSystem.sol";

/// Stand-in for the policy contract: only the parts of SPEC 4.14 the post path touches.
contract StubPolicy is IRollupContract {
    EEZ public immutable eez;
    uint64 public rollupId;
    address public zoneProxy;
    bytes public lastRecords;
    uint64 public applied;
    bool public revertWithdraw;

    constructor(EEZ eez_) {
        eez = eez_;
    }

    function rollupContractRegistered(uint64 rid, address) external {
        require(msg.sender == address(eez), "not eez");
        rollupId = rid;
        zoneProxy = eez.computeCrossChainProxyAddress(address(0), rid);
    }

    function checkProofSystemsAndGetVkeys(address[] calldata ps) external pure returns (bytes32[] memory v) {
        v = new bytes32[](ps.length);
        for (uint256 i; i < ps.length; i++) {
            v[i] = bytes32(uint256(1));
        }
    }

    function getCustomData(uint64 t) external pure returns (bytes memory) {
        // u64(t) ‖ u64(h) ‖ acc_applied ‖ u64(last) ‖ acc_last: 88 bytes.
        return abi.encodePacked(t, uint64(0), bytes32(0), uint64(3), bytes32(0));
    }

    function setRevert(bool r) external {
        revertWithdraw = r;
    }

    function withdraw(bytes calldata records, uint64 last) external {
        require(msg.sender == zoneProxy, "not zone proxy");
        require(!revertWithdraw, "forced");
        lastRecords = records;
        applied = last;
    }
}

contract EezPostSpike is Test {
    EEZ eez;
    MockProofSystem ps;
    StubPolicy policy;
    uint64 rid;
    bytes32 constant GENESIS = bytes32(uint256(0xabc));
    bytes32 constant NEXT = bytes32(uint256(0xdef));
    address constant POSTER = address(0x5e9);

    function setUp() public {
        eez = new EEZ(makeAddr("recovery"));
        ps = new MockProofSystem();
        policy = new StubPolicy(eez);
        rid = uint64(eez.registerRollup(address(policy), GENESIS));
    }

    function _entry(bytes memory callData) internal view returns (ExecutionEntry memory e) {
        RollupUpdate[] memory ups = new RollupUpdate[](1);
        ups[0] = RollupUpdate({rollupId: rid, etherDelta: 0, currentRoot: GENESIS, newRoot: NEXT});
        L2ToL1Call[] memory calls = new L2ToL1Call[](1);
        calls[0] = L2ToL1Call({
            revertNextNCalls: 0,
            isStatic: false,
            gas: 0,
            sourceAddress: address(0),
            sourceRollupId: rid,
            targetAddress: address(policy),
            value: 0,
            data: callData
        });
        // Rolling hash, recomputed from SPEC E of EEZ: seed, CALL_BEGIN, CALL_END(true, "").
        bytes32 roots = keccak256(abi.encodePacked(bytes32(0), rid, GENESIS));
        bytes32 h = keccak256(abi.encodePacked(roots, bytes32(0)));
        bytes32 cc =
            keccak256(abi.encode(false, address(0), rid, address(policy), uint64(0), uint256(0), uint64(0), callData));
        h = keccak256(abi.encodePacked(h, uint8(1), cc));
        h = keccak256(abi.encodePacked(h, uint8(2), true, bytes("")));
        e = ExecutionEntry({
            rollupUpdates: ups,
            proxyEntryHash: bytes32(0),
            l2ToL1Calls: calls,
            expectedL1ToL2Calls: new ExpectedL1ToL2Call[](0),
            rollingHash: h,
            destinationRollupId: rid,
            success: true,
            returnData: ""
        });
    }

    function _batch(ExecutionEntry memory e, uint64 t, uint256 immediate)
        internal
        view
        returns (ProofSystemBatchPerVerificationEntries memory b)
    {
        ExecutionEntry[] memory es = new ExecutionEntry[](1);
        es[0] = e;
        address[] memory pss = new address[](1);
        pss[0] = address(ps);
        uint64[] memory idx = new uint64[](1);
        RollupIdWithProofSystems[] memory r = new RollupIdWithProofSystems[](1);
        r[0] = RollupIdWithProofSystems({rollupId: rid, proofSystemIndexes: idx});
        bytes[] memory proofs = new bytes[](1);
        b = ProofSystemBatchPerVerificationEntries({
            expectedRootPerRollup: new ExpectedRootPerRollup[](0),
            entries: es,
            staticEntries: new StaticExecutionEntry[](0),
            immediateEntryCount: immediate,
            immediateStaticEntryCount: 0,
            proofSystems: pss,
            rollupIdsWithProofSystems: r,
            blobIndices: new uint256[](0),
            callData: "",
            proofs: proofs,
            blockNumber: t,
            bindMsgSenderInPublicInput: true
        });
    }

    /// The public inputs hash, recomputed as the batch guest will: SPEC 4.14 post layout.
    function _publicInputsHash(ExecutionEntry memory e, uint64 t) internal view returns (bytes32) {
        bytes32[] memory entryHashes = new bytes32[](1);
        entryHashes[0] = keccak256(abi.encode(e));
        bytes32[] memory cd = new bytes32[](1);
        cd[0] = keccak256(abi.encode(rid, policy.getCustomData(t)));
        bytes32 shared = keccak256(
            abi.encodePacked(
                abi.encode(entryHashes),
                abi.encode(new bytes32[](0)),
                abi.encode(new bytes32[](0)),
                keccak256(""),
                abi.encode(cd),
                POSTER
            )
        );
        bytes32 acc = keccak256(abi.encode(bytes32(0), rid, bytes32(uint256(1))));
        return keccak256(abi.encodePacked(shared, acc));
    }

    function _records() internal pure returns (bytes memory) {
        // One 56-byte withdrawal record: token ‖ u128(amount) ‖ to.
        return abi.encodePacked(address(0x70c), uint128(5), address(0xbeef));
    }

    function test_post_moves_root_and_calls_policy_from_zone_proxy() public {
        uint64 t = uint64(block.timestamp);
        ExecutionEntry memory e = _entry(abi.encodeWithSignature("withdraw(bytes,uint64)", _records(), uint64(3)));
        bytes32 pih = _publicInputsHash(e, t);
        ps.setExpectedPublicInputsHash(pih);
        console.log("golden publicInputsHash:");
        console.logBytes32(pih);
        console.log("rid", rid, "t", t);
        console.log("policy", address(policy));

        vm.prank(POSTER);
        eez.postAndVerifyBatch(_batch(e, t, 1));

        (, bytes32 root,) = eez.rollups(rid);
        assertEq(root, NEXT, "root moved");
        assertEq(policy.lastRecords(), _records(), "records delivered");
        assertEq(policy.applied(), 3, "last delivered");
    }

    function test_other_sender_cannot_land_bound_batch() public {
        uint64 t = uint64(block.timestamp);
        ExecutionEntry memory e = _entry(abi.encodeWithSignature("withdraw(bytes,uint64)", _records(), uint64(3)));
        ps.setExpectedPublicInputsHash(_publicInputsHash(e, t));
        vm.prank(address(0xbad));
        vm.expectRevert();
        eez.postAndVerifyBatch(_batch(e, t, 1));
    }

    function test_reverting_policy_call_reverts_whole_post() public {
        uint64 t = uint64(block.timestamp);
        ExecutionEntry memory e = _entry(abi.encodeWithSignature("withdraw(bytes,uint64)", _records(), uint64(3)));
        ps.setExpectedPublicInputsHash(_publicInputsHash(e, t));
        policy.setRevert(true);
        vm.prank(POSTER);
        vm.expectRevert();
        eez.postAndVerifyBatch(_batch(e, t, 1));
        (, bytes32 root,) = eez.rollups(rid);
        assertEq(root, GENESIS, "root unchanged");
    }

    function test_zero_immediate_count_cannot_split_root_from_call() public {
        uint64 t = uint64(block.timestamp);
        ExecutionEntry memory e = _entry(abi.encodeWithSignature("withdraw(bytes,uint64)", _records(), uint64(3)));
        ps.setExpectedPublicInputsHash(_publicInputsHash(e, t));
        vm.prank(POSTER);
        vm.expectRevert();
        eez.postAndVerifyBatch(_batch(e, t, 0));
    }
}
