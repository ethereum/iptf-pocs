//! The batch transition (SPEC 5.3 steps 1 to 5), written once over a [`Store`]. The host
//! runs it over the real trees and records a hint at each read; the guest runs it over roots
//! and frontiers and checks each hint. Both reach the same output from the same input.
pub mod cross;
pub mod hints;
pub mod inbox;

use crate::{
    crypto::sig::Sig,
    model::{
        config::{
            BatchConfig,
            SECONDS_PER_DAY,
        },
        state::{
            HistoryLeaf,
            data_hash,
            empty_data_hash,
            zone_root,
        },
    },
    primitives::{
        hash::{
            Hash,
            Tag,
        },
        invalid::{
            Invalid,
            ensure,
        },
        sizes::{
            CUSTOM_DATA,
            HASH,
            LEG_DATA,
            WITHDRAWAL,
        },
    },
    statement::{
        batch::{
            cross::check_list,
            hints::{
                Hint,
                Store,
            },
            inbox::{
                INBOX_DEPOSIT,
                INBOX_MATCH,
                INBOX_UPDATE,
                InboxEntry,
                deposit,
                settle,
                settle_legs,
                update,
                void_on_violation,
            },
        },
        ports::LegVerifier,
    },
    tree::{
        lean,
        sparse,
    },
};
use alloc::vec::Vec;

/// The values `getCustomData` returns (SPEC 4.14).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct CustomData {
    /// `t`.
    pub batch_time: u64,
    /// `h`, the total length of the halts that have ended.
    pub halt_total: u64,
    pub acc_applied: Hash,
    pub last: u64,
    pub acc_last: Hash,
}

impl CustomData {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(CUSTOM_DATA);
        b.extend_from_slice(&self.batch_time.to_be_bytes());
        b.extend_from_slice(&self.halt_total.to_be_bytes());
        b.extend_from_slice(&self.acc_applied);
        b.extend_from_slice(&self.last.to_be_bytes());
        b.extend_from_slice(&self.acc_last);
        b
    }
}

/// What a batch applies besides its inbox entries: sequencer batches only.
#[derive(
    Clone, Debug, Default, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize,
)]
pub struct Included {
    pub updates: Vec<Vec<u8>>,
    pub matches: Vec<[Vec<u8>; 2]>,
    /// Cross-zone halves, each its leg's journal (leg data ‖ partner zone ID), joint posts
    /// only. Never from the inbox.
    pub halves: Vec<Vec<u8>>,
}

/// The partner's part of a joint post, which this zone's statement hashes. The statement
/// builds the partner's call itself, `withdraw(records, last)` from the partner's rollup to the
/// partner's policy, so the call cannot be any other function; its roots, custom data, records
/// and `last` are opaque.
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct PartnerPost {
    pub rollup_id: u64,
    pub pre_root: Hash,
    pub post_root: Hash,
    /// The bytes the partner's `getCustomData` returns.
    pub custom: Vec<u8>,
    /// The partner's withdrawal records, joined.
    pub records: Vec<u8>,
    pub last: u64,
}

/// What a joint post adds to this zone's batch (README, "Cross-zone extension").
#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Joint {
    /// The post's call data: the list of deals ([`cross::deal`] items).
    pub list: Vec<u8>,
    pub partner: PartnerPost,
    /// BIP-340 signature by this zone's sequencer key over this zone's public inputs hash.
    pub signature: Sig,
}

#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct BatchInput {
    pub sender: [u8; 20],
    pub custom: CustomData,
    /// Entries `applied + 1` to `last`.
    pub inbox: Vec<InboxEntry>,
    pub included: Included,
    /// `Some` in a joint post with the partner zone, `None` in a solo post.
    pub joint: Option<Joint>,
}

/// Everything the batch guest reads: the opening of the zone root before the batch, the
/// batch input and the tape of hints.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct BatchWitness {
    pub rollup_id: u64,
    pub pre_root: Hash,
    pub nf_root: Hash,
    pub history: lean::Frontier,
    pub cm: lean::Frontier,
    pub registry_root: Hash,
    pub input: BatchInput,
    pub tape: Vec<Hint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchOutput {
    pub pre_root: Hash,
    pub post_root: Hash,
    pub records: Vec<[u8; WITHDRAWAL]>,
    pub leaf: HistoryLeaf,
    /// The positions in `input.inbox` of the match entries the batch settled; the others
    /// are void. The guest commits nothing of it; a party's rebuild records only these legs.
    pub settled_inbox: Vec<usize>,
    /// The positions in `included.updates` of the updates the batch applied; the others are
    /// void.
    pub applied_updates: Vec<usize>,
}

/// Runs steps 1 to 5. `legs` checks a leg proof of an included match or half against the leg
/// program key; in the guest it adds an assumption, so a bad proof leaves the batch
/// unprovable.
pub fn apply(
    cfg: &BatchConfig,
    st: &mut impl Store,
    input: &BatchInput,
    legs: &mut impl LegVerifier,
) -> Result<BatchOutput, Invalid> {
    let zh = &cfg.leg.zh;
    let p = &cfg.leg.params;
    let c = &input.custom;
    let t = c.batch_time;
    let z = t
        .checked_sub(c.halt_total)
        .ok_or(Invalid::HaltsExceedBatchTime)?;
    let pre_root = zone_root(zh, &st.nf_root(), &st.history_root(), st.history_count());

    // Step 1. The store opened the leaf at count − 1 and the trees under it.
    if st.history_count() > 0 {
        let prev = st.history_leaf(st.history_count() - 1)?;
        ensure(z > prev.zone_time, Invalid::ZoneTimeNotIncreasing)?;
        ensure(
            prev.cm_root == st.cm_root() && prev.cm_end == st.cm_size(),
            Invalid::CommitmentTreeMismatch,
        )?;
        ensure(
            prev.registry_root == st.registry_root(),
            Invalid::RegistryRootMismatch,
        )?;
    } else {
        ensure(st.cm_size() == 0, Invalid::CommitmentTreeMismatch)?;
        ensure(
            st.registry_root() == sparse::empty_hashes(zh)[sparse::DEPTH],
            Invalid::RegistryRootMismatch,
        )?;
    }
    let day0 = u64::from(p.d0) * SECONDS_PER_DAY;
    ensure(
        t >= day0 && t < day0 + u64::from(p.days) * SECONDS_PER_DAY,
        Invalid::OutsideDayKeyRange,
    )?;

    let cm_start = st.cm_size();
    let count = st.history_count();
    let mut records = Vec::new();

    // Step 2: the inbox.
    let n = input.inbox.len() as u64;
    ensure(
        c.last >= n && input.inbox.len() <= p.slots as usize,
        Invalid::InboxEntriesOutOfRange,
    )?;
    let mut acc = c.acc_applied;
    let mut settled_inbox = Vec::new();
    for (k, e) in input.inbox.iter().enumerate() {
        acc = zh.hash(
            Tag::Inbox,
            &[&acc, &e.tau.to_be_bytes(), &[e.kind], &e.bytes],
        );
        ensure(
            e.tau.checked_add(p.force_delay).is_some_and(|due| due <= t),
            Invalid::InboxEntryNotDue,
        )?;
        match e.kind {
            INBOX_DEPOSIT => deposit(zh, st, &e.bytes, &acc)?,
            INBOX_MATCH => {
                let ok = e.bytes.len() == HASH + 2 * LEG_DATA
                    && e.bytes[..HASH] == cfg.leg_key;
                if ok {
                    let legs =
                        [&e.bytes[HASH..HASH + LEG_DATA], &e.bytes[HASH + LEG_DATA..]];
                    let settled = settle(cfg, st, legs, e.tau, count, &mut records);
                    if settled.is_ok() {
                        settled_inbox.push(k);
                    }
                    void_on_violation(settled)?;
                }
            }
            INBOX_UPDATE => void_on_violation(update(cfg, st, &e.bytes))?,
            _ => return Err(Invalid::UnknownInboxEntryKind),
        }
    }
    ensure(acc == c.acc_last, Invalid::InboxAccumulatorMismatch)?;

    // Step 3: what the sequencer includes, or nothing for another poster. A joint post comes
    // from either zone's sequencer, and each zone applies it as its sequencer's batch.
    let inc = &input.included;
    let halves = match &input.joint {
        None => {
            ensure(inc.halves.is_empty(), Invalid::HalfInSoloPost)?;
            Vec::new()
        }
        Some(j) => {
            ensure(
                input.sender == cfg.sequencer || input.sender == cfg.partner.sequencer,
                Invalid::JointPostSenderNotSequencer,
            )?;
            check_list(cfg, &j.list, &inc.halves)?
        }
    };
    let mut applied_updates = Vec::new();
    if input.sender == cfg.sequencer || input.joint.is_some() {
        ensure(
            input.inbox.len() + inc.updates.len() + inc.matches.len() + halves.len()
                <= p.slots as usize,
            Invalid::SlotsExceeded,
        )?;
        for (k, u) in inc.updates.iter().enumerate() {
            // An included update that does not parse makes the batch invalid, so batch data
            // has one split into updates (SPEC 4.6); an inbox update is voided instead.
            ensure(
                crate::model::update::Update::parse(u).is_some(),
                Invalid::MalformedUpdate,
            )?;
            let applied = update(cfg, st, u);
            if applied.is_ok() {
                applied_updates.push(k);
            }
            void_on_violation(applied)?;
        }
        for [l0, l1] in &inc.matches {
            legs.verify(l0);
            legs.verify(l1);
            settle(cfg, st, [l0, l1], t, count, &mut records)?;
        }
        for (bytes, half) in inc.halves.iter().zip(&halves) {
            legs.verify(bytes);
            settle_legs(cfg, st, &[half], t, count, &mut records)?;
        }
    } else {
        ensure(
            inc.updates.is_empty() && inc.matches.is_empty(),
            Invalid::NonSequencerIncludes,
        )?;
        let first = input.inbox.first().ok_or(Invalid::NoEntryOverdue)?;
        let overdue_at = first.tau.checked_add(p.force_delay + p.cadence + p.skew);
        ensure(
            overdue_at.is_some_and(|at| at <= t),
            Invalid::NoEntryOverdue,
        )?;
    }

    // Step 4.
    let dh = if inc.updates.is_empty() && inc.matches.is_empty() && inc.halves.is_empty()
    {
        empty_data_hash(zh)
    } else {
        data_hash(
            zh,
            inc.updates.iter().map(|u| &u[..]),
            inc.matches.iter().map(|[a, b]| [&a[..], &b[..]]),
            inc.halves.iter().map(|h| &h[..]),
        )
    };
    let leaf = HistoryLeaf {
        batch_time: t,
        zone_time: z,
        cm_root: st.cm_root(),
        cm_start,
        cm_end: st.cm_size(),
        registry_root: st.registry_root(),
        data_hash: dh,
        prev_root: st.history_root(),
    };
    st.append_history_leaf(&leaf);
    let post_root = zone_root(zh, &st.nf_root(), &st.history_root(), st.history_count());
    Ok(BatchOutput {
        pre_root,
        post_root,
        records,
        leaf,
        settled_inbox,
        applied_updates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Unverified;

    impl LegVerifier for Unverified {
        fn verify(&mut self, _: &[u8]) {}
    }
    use crate::{
        model::{
            config::{
                LegConfig,
                Partner,
                ZoneParams,
            },
            update::Kind,
        },
        primitives::{
            hash::{
                ZoneHasher,
                zone_id,
            },
            sizes::UPDATE,
        },
        statement::batch::hints::Replay,
    };

    fn fixture() -> (BatchConfig, Replay<'static, core::iter::Empty<hints::Hint>>) {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let cfg = BatchConfig {
            leg: LegConfig {
                zh,
                params: ZoneParams::defaults(1),
            },
            leg_key: [0; 32],
            committee: [[0; 32]; 3],
            sequencer: [1; 20],
            policy: [0; 20],
            vkey_constant: [0; 32],
            sequencer_key: [0; 32],
            partner: Partner {
                zone_id: zone_id(1, [9; 20]),
                policy: [9; 20],
                sequencer: [3; 20],
            },
        };
        let empty = sparse::empty_hashes(&zh)[sparse::DEPTH];
        let genesis = zone_root(&zh, &empty, &lean::EMPTY_ROOT, 0);
        let zh: &'static ZoneHasher = alloc::boxed::Box::leak(alloc::boxed::Box::new(zh));
        let st = Replay::open(
            zh,
            &genesis,
            empty,
            lean::Frontier::default(),
            lean::Frontier::default(),
            empty,
            core::iter::empty(),
        )
        .expect("the genesis root opens");
        (cfg, st)
    }

    #[test]
    fn apply_rejects_an_included_update_that_does_not_parse() {
        let (cfg, mut st) = fixture();
        let input = BatchInput {
            sender: cfg.sequencer,
            custom: CustomData {
                batch_time: SECONDS_PER_DAY + 10_000,
                halt_total: 0,
                acc_applied: [0; 32],
                last: 0,
                acc_last: [0; 32],
            },
            inbox: alloc::vec![],
            included: Included {
                updates: alloc::vec![alloc::vec![0xee; 8]],
                ..Default::default()
            },
            joint: None,
        };
        assert_eq!(
            apply(&cfg, &mut st, &input, &mut Unverified),
            Err(Invalid::MalformedUpdate)
        );
    }

    #[test]
    fn apply_fails_when_a_voidable_inbox_update_lacks_its_hint() {
        let (cfg, mut st) = fixture();
        let zh = cfg.leg.zh;
        // A zero Set rule update parses, then reads the registry, whose hint is missing.
        let mut update = alloc::vec![0u8; UPDATE[Kind::SetRule as usize]];
        update[0] = Kind::SetRule as u8;
        let t = SECONDS_PER_DAY + 10_000;
        let entry = InboxEntry {
            tau: t - 1_000,
            kind: INBOX_UPDATE,
            bytes: update,
        };
        let acc_last = zh.hash(
            Tag::Inbox,
            &[
                &[0; 32],
                &entry.tau.to_be_bytes(),
                &[entry.kind],
                &entry.bytes,
            ],
        );
        let input = BatchInput {
            sender: [2; 20],
            custom: CustomData {
                batch_time: t,
                halt_total: 0,
                acc_applied: [0; 32],
                last: 1,
                acc_last,
            },
            inbox: alloc::vec![entry],
            included: Included::default(),
            joint: None,
        };
        assert_eq!(
            apply(&cfg, &mut st, &input, &mut Unverified),
            Err(Invalid::UnexpectedHint),
            "a hint fault is not voided with the update"
        );
    }
}
