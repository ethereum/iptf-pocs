//! The post that the batch statement fixes, and its public inputs hash (SPEC 4.14, 5.3
//! step 6), as EEZ 143d87e computes it: a solo post, or a joint post with the partner zone
//! (README, "Cross-zone extension"). The forge spike in contracts/test pins the layout.
use crate::{
    crypto::sig,
    model::config::BatchConfig,
    primitives::{
        hash::Hash,
        invalid::{
            Invalid,
            ensure,
        },
        sizes::WITHDRAWAL,
    },
    statement::{
        batch::{
            self,
            BatchInput,
            BatchOutput,
            CustomData,
            Joint,
            hints::Store,
        },
        ports::LegVerifier,
    },
};
use alloc::vec::Vec;
use alloy_primitives::{
    Address,
    B256,
    Bytes,
    U256,
    keccak256,
};
use alloy_sol_types::{
    SolCall,
    SolValue,
    sol,
};

sol! {
    struct RollupUpdate { uint64 rollupId; int192 etherDelta; bytes32 currentRoot; bytes32 newRoot; }
    struct L2ToL1Call {
        uint16 revertNextNCalls; bool isStatic; uint64 gas; address sourceAddress;
        uint64 sourceRollupId; address targetAddress; uint256 value; bytes data;
    }
    struct ExpectedL1ToL2Call {
        bytes32 expectedL1toL2Hash; L2ToL1Call[] l2ToL1Calls; bytes32 revertedOrStaticRollingHash;
        bool success; bytes returnData;
    }
    struct ExecutionEntry {
        RollupUpdate[] rollupUpdates; bytes32 proxyEntryHash; L2ToL1Call[] l2ToL1Calls;
        ExpectedL1ToL2Call[] expectedL1ToL2Calls; bytes32 rollingHash; uint64 destinationRollupId;
        bool success; bytes returnData;
    }
    function withdraw(bytes records, uint64 last);
}

/// The values the public inputs hash folds in.
pub struct Post<'a> {
    pub rollup_id: u64,
    pub pre_root: Hash,
    pub post_root: Hash,
    pub sender: [u8; 20],
    pub policy: [u8; 20],
    /// The partner's policy, the target of the partner's call in a joint post.
    pub partner_policy: [u8; 20],
    pub custom: &'a CustomData,
    pub records: &'a [[u8; WITHDRAWAL]],
    pub vkey: Hash,
    /// The partner's part and the list of deals of a joint post; `None` for a solo post.
    pub joint: Option<&'a Joint>,
}

/// `withdraw(records, last)` call data, for a zone's own call and its partner's.
fn withdraw_data(records: Vec<u8>, last: u64) -> Vec<u8> {
    withdrawCall {
        records: Bytes::from(records),
        last,
    }
    .abi_encode()
}

/// A root update with `etherDelta = 0`.
fn update(rollup_id: u64, pre_root: Hash, post_root: Hash) -> RollupUpdate {
    RollupUpdate {
        rollupId: rollup_id,
        etherDelta: Default::default(),
        currentRoot: pre_root.into(),
        newRoot: post_root.into(),
    }
}

/// A call from the zone proxy of `source` (source address `0^20`) to `target`, with
/// `revertNextNCalls = 0`, `isStatic = false`, `value = 0` and `gas = 0`.
fn call(source: u64, target: [u8; 20], data: Vec<u8>) -> L2ToL1Call {
    L2ToL1Call {
        revertNextNCalls: 0,
        isStatic: false,
        gas: 0,
        sourceAddress: Address::ZERO,
        sourceRollupId: source,
        targetAddress: Address::from(target),
        value: U256::ZERO,
        data: Bytes::from(data),
    }
}

/// One execution entry with `proxyEntryHash = 0`, no expected Ethereum-to-zone calls, entry
/// success and empty return data, each call expected to succeed with empty return data.
fn entry(
    updates: Vec<RollupUpdate>,
    calls: Vec<L2ToL1Call>,
    dest: u64,
) -> ExecutionEntry {
    // Rolling hash: seed over the root updates, CALL_BEGIN(1) and CALL_END(2) of each call.
    let mut roots = B256::ZERO;
    for u in &updates {
        roots = keccak256((roots, u.rollupId, u.currentRoot).abi_encode_packed());
    }
    let mut h = keccak256((roots, B256::ZERO).abi_encode_packed());
    for c in &calls {
        // `computeCrossChainCallHash` with target rollup MAINNET (0) and gas 0.
        let cc = keccak256(
            (
                c.isStatic,
                c.sourceAddress,
                c.sourceRollupId,
                c.targetAddress,
                0u64,
                c.value,
                0u64,
                c.data.clone(),
            )
                .abi_encode_params(),
        );
        h = keccak256([&h[..], &[1], &cc[..]].concat());
        h = keccak256([&h[..], &[2, 1]].concat());
    }
    ExecutionEntry {
        rollupUpdates: updates,
        proxyEntryHash: B256::ZERO,
        l2ToL1Calls: calls,
        expectedL1ToL2Calls: Vec::new(),
        rollingHash: h,
        destinationRollupId: dest,
        success: true,
        returnData: Bytes::new(),
    }
}

impl Post<'_> {
    /// `withdraw(records, last)` call data.
    pub fn call_data(&self) -> Vec<u8> {
        withdraw_data(self.records.concat(), self.custom.last)
    }

    /// Each rollup of the post with its root update, its call and its `getCustomData` bytes,
    /// in ascending rollup ID: this zone alone, or this zone and the partner.
    fn rollups(&self) -> Vec<(RollupUpdate, L2ToL1Call, Vec<u8>)> {
        let rid = self.rollup_id;
        let own = (
            update(rid, self.pre_root, self.post_root),
            call(rid, self.policy, self.call_data()),
            self.custom.encode(),
        );
        let Some(j) = self.joint else {
            return alloc::vec![own];
        };
        let p = &j.partner;
        let partner = (
            update(p.rollup_id, p.pre_root, p.post_root),
            call(
                p.rollup_id,
                self.partner_policy,
                withdraw_data(p.records.clone(), p.last),
            ),
            p.custom.clone(),
        );
        if rid < p.rollup_id {
            alloc::vec![own, partner]
        } else {
            alloc::vec![partner, own]
        }
    }

    /// The one execution entry: the root updates, then the calls, in ascending rollup ID.
    /// `destinationRollupId` is the lowest rollup ID, as in the forge spike's joint post.
    pub fn entry(&self) -> ExecutionEntry {
        Self::entry_of(self.rollups()).0
    }

    /// The entry of `rollups`, and each rollup's `keccak256(abi.encode(rollupId, customData))`.
    fn entry_of(
        rollups: Vec<(RollupUpdate, L2ToL1Call, Vec<u8>)>,
    ) -> (ExecutionEntry, Vec<B256>) {
        let dest = rollups[0].0.rollupId;
        let mut updates = Vec::with_capacity(rollups.len());
        let mut calls = Vec::with_capacity(rollups.len());
        let mut cd = Vec::with_capacity(rollups.len());
        for (u, c, custom) in rollups {
            cd.push(keccak256(
                (u.rollupId, Bytes::from(custom)).abi_encode_params(),
            ));
            updates.push(u);
            calls.push(c);
        }
        (entry(updates, calls, dest), cd)
    }

    /// The post's call data: empty for a solo post, the list of deals for a joint post.
    pub fn list(&self) -> &[u8] {
        self.joint.map_or(&[], |j| &j.list)
    }

    pub fn public_inputs_hash(&self) -> Hash {
        let (entry, cd) = Self::entry_of(self.rollups());
        let entry_hashes = alloc::vec![keccak256(entry.abi_encode())];
        let none: Vec<B256> = Vec::new();
        let mut shared = Vec::new();
        shared.extend(entry_hashes.abi_encode());
        shared.extend(none.abi_encode());
        shared.extend(none.abi_encode());
        shared.extend(keccak256(self.list()).0);
        shared.extend(cd.abi_encode());
        shared.extend(self.sender);
        let shared = keccak256(shared);
        let acc = keccak256(
            (B256::ZERO, self.rollup_id, B256::from(self.vkey)).abi_encode_params(),
        );
        keccak256((shared, acc).abi_encode_packed()).0
    }
}

/// The batch statement (SPEC 5.3): the transition, then the public inputs hash of the post it
/// fixes. In a joint post it also checks the partner's call and this zone's sequencer
/// signature over that hash.
pub fn statement(
    cfg: &BatchConfig,
    st: &mut impl Store,
    rollup_id: u64,
    input: &BatchInput,
    legs: &mut impl LegVerifier,
) -> Result<(Hash, BatchOutput), Invalid> {
    let out = batch::apply(cfg, st, input, legs)?;
    let pih = Post {
        rollup_id,
        pre_root: out.pre_root,
        post_root: out.post_root,
        sender: input.sender,
        policy: cfg.policy,
        partner_policy: cfg.partner.policy,
        custom: &input.custom,
        records: &out.records,
        vkey: cfg.vkey_constant,
        joint: input.joint.as_ref(),
    }
    .public_inputs_hash();
    if let Some(j) = &input.joint {
        ensure(
            sig::verify(&cfg.sequencer_key, &pih, &j.signature),
            Invalid::BadSequencerSignature,
        )?;
    }
    Ok((pih, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        primitives::hash::zone_id,
        statement::batch::{
            PartnerPost,
            cross::deal,
        },
    };
    use alloy_primitives::hex;

    fn word(x: u8) -> Hash {
        let mut h = [0; 32];
        h[31] = x;
        h
    }

    fn addr(x: u16) -> [u8; 20] {
        let mut a = [0; 20];
        a[18..].copy_from_slice(&x.to_be_bytes());
        a
    }

    #[test]
    fn solo_public_inputs_hash_is_unchanged() {
        let custom = CustomData {
            batch_time: 1_000_000,
            halt_total: 7,
            acc_applied: [3; 32],
            last: 2,
            acc_last: [4; 32],
        };
        let records = [[0x11u8; WITHDRAWAL], [0x22; WITHDRAWAL]];
        let post = Post {
            rollup_id: 1,
            pre_root: [0xa0; 32],
            post_root: [0xa1; 32],
            sender: [0x5e; 20],
            policy: [0x9a; 20],
            partner_policy: [0; 20],
            custom: &custom,
            records: &records,
            vkey: [1; 32],
            joint: None,
        };
        // The value at e77d338, before the joint post.
        assert_eq!(
            post.public_inputs_hash(),
            hex!("bc82e54b4c580ed2a5a50be34098bf604d86794148718ec0c09a964596502f51")
        );
    }

    /// Records `0x70c ‖ u128(5) ‖ to`, as `JointPostSpike._records`.
    fn records(to: u16) -> [u8; WITHDRAWAL] {
        let mut r = [0; WITHDRAWAL];
        r[..20].copy_from_slice(&addr(0x70c));
        r[20..36].copy_from_slice(&5u128.to_be_bytes());
        r[36..].copy_from_slice(&addr(to));
        r
    }

    /// Both zones' views of one joint post give the hashes that
    /// `JointPostSpike.test_jointPublicInputsHash_isPinned` computes the way EEZ does.
    #[test]
    fn joint_public_inputs_hash_matches_the_forge_spike() {
        let (pol_a, pol_b) = (addr(0xaa), addr(0xbb));
        let list = deal(
            &word(0xd1),
            &[zone_id(31_337, pol_a), zone_id(31_337, pol_b)],
        )
        .to_vec();
        let custom = |x: u8| CustomData {
            batch_time: 1_000_000,
            halt_total: 0,
            acc_applied: word(x),
            last: 0,
            acc_last: word(x + 1),
        };
        // Zone A: rollup 1, roots 0xa0 to 0xa1; zone B: rollup 2, roots 0xb0 to 0xb1.
        let zones = [
            (1, 0xa0, pol_a, custom(3), [records(0xa11c)]),
            (2, 0xb0, pol_b, custom(5), [records(0xb0b)]),
        ];
        let post = |own: usize, joint| {
            let (rid, root, policy, ref custom, ref records) = zones[own];
            Post {
                rollup_id: rid,
                pre_root: word(root),
                post_root: word(root + 1),
                sender: addr(0x5e9),
                policy,
                partner_policy: zones[1 - own].2,
                custom,
                records,
                vkey: word(1),
                joint,
            }
        };
        let joint = |own: usize| {
            let other = post(1 - own, None);
            Joint {
                list: list.clone(),
                partner: PartnerPost {
                    rollup_id: other.rollup_id,
                    pre_root: other.pre_root,
                    post_root: other.post_root,
                    custom: other.custom.encode(),
                    records: other.records.concat(),
                    last: other.custom.last,
                },
                signature: [0; 64],
            }
        };
        let (ja, jb) = (joint(0), joint(1));
        let (a, b) = (post(0, Some(&ja)), post(1, Some(&jb)));
        assert_eq!(a.entry().abi_encode(), b.entry().abi_encode(), "one entry");
        // Zone A's statement builds zone B's call: `withdraw` from rollup 2 to zone B's policy.
        let partner_call = &a.entry().l2ToL1Calls[1];
        assert_eq!(partner_call.sourceRollupId, 2);
        assert_eq!(partner_call.targetAddress.0.0, pol_b);
        assert_eq!(partner_call.data[..4], withdrawCall::SELECTOR);
        assert_eq!(
            a.public_inputs_hash(),
            hex!("faf2ac8728b94048c9716858f162787f04340b8c7a3fff45092a4d0ac0a520c8")
        );
        assert_eq!(
            b.public_inputs_hash(),
            hex!("fa6d517bbe791c34349cee877e3bfa87f28fbd355019aba65eddeae9eb9cb6ee")
        );
    }
}
