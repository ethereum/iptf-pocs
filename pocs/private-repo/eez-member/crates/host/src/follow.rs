//! A party's rebuild of the zone state (SPEC 5.6) as a chainfold fold over receipt logs. The
//! follower reads nothing a poster encodes: each post is the policy contract's `Settled` and
//! EEZ's next `L2ExecutionPerformed` for this rollup, both emitted only by a post EEZ verified.
//! The fold rebuilds the batch from batch data a publisher sent for the root the post
//! committed, or from no data, and keeps the result only when it rebuilds to that root.
use crate::{
    adapters::Unverified,
    chain::{
        Chain,
        EEZ,
        PolicyContract,
    },
    error::{
        Error,
        Result,
    },
    zone::Zone,
};
use alloy::{
    primitives::{
        Address,
        B256,
        keccak256,
    },
    providers::Provider,
    rpc::types::Filter,
    sol_types::{
        SolEvent,
        SolValue,
    },
};
use chainfold::{
    BlockRef,
    Driver,
    DriverConfig,
    EngineConfig,
    EngineStatus,
    Fold,
    FoldError,
    Position,
    Source,
    Tick,
};
use std::{
    collections::{
        BTreeMap,
        BTreeSet,
    },
    sync::{
        Arc,
        Mutex,
    },
};
use zone_core::{
    Hash,
    Invalid,
    ZoneHasher,
    model::{
        config::BatchConfig,
        leg::LegData,
    },
    primitives::{
        hash::ZoneId,
        sizes::{
            HALF,
            LEG_DATA,
            UPDATE,
            WITHDRAWAL,
        },
    },
    statement::batch::{
        self,
        BatchInput,
        BatchOutput,
        CustomData,
        Included,
        Joint,
        PartnerPost,
        cross,
        inbox::InboxEntry,
    },
};
use zone_state::{
    Ledger,
    Record,
};

/// Who sent a batch data candidate (SPEC 5.6): the sequencer, or committee party 1, 2 or 3
/// that serves it. In this one process the role's own method sets it (`Sequencer::post`,
/// `Committee::serve`), so no party fills another's slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Publisher {
    Sequencer,
    Committee(u8),
}

/// A batch's batch data, with the batch time it was built at.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub batch_time: u64,
    pub data: Included,
}

/// Batch data candidates by the zone root the post commits, one per publisher. A candidate
/// counts only when it rebuilds to that root, so one bad publisher cannot hide good data.
pub type Board = Arc<Mutex<BTreeMap<Hash, BTreeMap<Publisher, Candidate>>>>;

/// Publishes `candidate` for the post that commits `root`; it replaces `by`'s earlier one.
/// A candidate with an item longer than any valid item is dropped.
pub(crate) fn publish(board: &Board, root: Hash, by: Publisher, candidate: Candidate) {
    let d = &candidate.data;
    let sized = d
        .updates
        .iter()
        .all(|u| u.len() <= UPDATE.into_iter().max().unwrap_or(0))
        && d.matches.iter().flatten().all(|l| l.len() == LEG_DATA)
        && d.halves.iter().all(|h| h.len() == HALF);
    if !sized {
        return;
    }
    board
        .lock()
        .expect("board mutex poisoned: a party panicked while publishing")
        .entry(root)
        .or_default()
        .insert(by, candidate);
}

#[derive(Clone, Debug)]
pub enum ZoneEvent {
    Appended {
        index: u64,
        tau: u64,
        kind: u8,
        entry: Vec<u8>,
    },
    /// A halt (0), resume (1) or adapter choice (2) with its parameters, at block time `at`.
    Acted {
        action: u8,
        params: Vec<u8>,
        at: u64,
    },
    Posted(Post),
}

/// A batch post as the receipt logs show it: `last` and the number of records from the
/// policy contract's `Settled`, the root from EEZ's `L2ExecutionPerformed`.
#[derive(Clone, Debug)]
pub struct Post {
    pub block_time: u64,
    pub last: u64,
    pub records: u64,
    pub new_root: Hash,
}

/// A leg of an applied batch, with the index of that batch's history leaf.
#[derive(Clone, Debug)]
pub struct AppliedLeg {
    pub history_index: u64,
    pub data: LegData,
    /// The partner zone a cross-zone leg's journal names; `None` for a leg of a match.
    pub partner: Option<ZoneId>,
}

/// The proof adapters as the policy contract keeps them (4.14): the chosen one, the one
/// before it, and the zone time of the choice.
#[derive(Clone, Copy, Debug)]
pub struct AdapterChoice {
    pub chosen: Address,
    pub previous: Address,
    pub chosen_at: u64,
}

#[derive(Clone)]
pub struct ZoneFold {
    pub cfg: BatchConfig,
    pub zh: ZoneHasher,
    pub ledger: Ledger,
    /// Inbox entry `i` at index `i − 1`, and `acc_i` at index `i`.
    pub inbox: Vec<InboxEntry>,
    pub acc: Vec<Hash>,
    pub applied: u64,
    /// `h`, the total of the halts (4.12).
    pub h: u64,
    pub halt_start: Option<u64>,
    /// The `params` of the live halt.
    pub halt_params: Option<Vec<u8>>,
    /// The block time of the last resume; no batch time is earlier.
    pub last_halt_end: u64,
    pub adapter: AdapterChoice,
    pub records: Vec<[u8; WITHDRAWAL]>,
    pub legs: Vec<AppliedLeg>,
    /// Position of each commitment and voucher leaf.
    pub cm_index: BTreeMap<Hash, u64>,
    pub roots: Vec<Hash>,
    board: Board,
    /// Batch data already tried at every allowed batch time of a post without a match, by
    /// [`tried_key`]. Shared, since a rollback restores the fold from an older clone.
    tried: Arc<Mutex<BTreeSet<Hash>>>,
    /// The post this fold stopped at: its root and block time.
    waiting: Option<(Hash, u64)>,
}

impl ZoneFold {
    pub fn new(zone: &Zone, board: Board) -> Self {
        let cfg = zone.cfg;
        let zh = cfg.leg.zh;
        Self {
            cfg,
            ledger: Ledger::new(zh),
            zh,
            inbox: Vec::new(),
            acc: vec![[0; 32]],
            applied: 0,
            h: 0,
            halt_start: None,
            halt_params: None,
            last_halt_end: 0,
            adapter: AdapterChoice {
                chosen: zone.deployment.adapter,
                previous: zone.deployment.adapter,
                chosen_at: 0,
            },
            records: Vec::new(),
            legs: Vec::new(),
            cm_index: BTreeMap::new(),
            roots: Vec::new(),
            board,
            tried: Arc::default(),
            waiting: None,
        }
    }

    /// `last` as `getCustomData` computes it at batch time `t`.
    pub fn last_at(&self, t: u64) -> u64 {
        let p = &self.cfg.leg.params;
        let cap = (self.applied + u64::from(p.slots)).min(self.inbox.len() as u64);
        let mut last = self.applied;
        while last < cap && self.inbox[last as usize].tau + p.force_delay <= t {
            last += 1;
        }
        last
    }

    /// The batch input of a batch at `t` from `sender` with `included`.
    pub fn batch_input(
        &self,
        t: u64,
        sender: [u8; 20],
        included: Included,
    ) -> BatchInput {
        let last = self.last_at(t);
        let custom = CustomData {
            batch_time: t,
            halt_total: self.h,
            acc_applied: self.acc[self.applied as usize],
            last,
            acc_last: self.acc[last as usize],
        };
        BatchInput {
            sender,
            custom,
            inbox: self.inbox[self.applied as usize..last as usize].to_vec(),
            included,
            joint: None,
        }
    }

    /// The batch transition (5.3) of a batch at `t` from `sender` with `included`, applied to
    /// a copy of the ledger: what posting that batch would do, without posting it.
    pub fn try_batch(
        &self,
        t: u64,
        sender: [u8; 20],
        included: Included,
    ) -> Result<BatchOutput, Invalid> {
        let input = self.batch_input(t, sender, included);
        let mut scratch = self.ledger.clone();
        batch::apply(
            &self.cfg,
            &mut Record::new(&mut scratch),
            &input,
            &mut Unverified,
        )
    }

    pub fn zone_root(&self) -> Hash {
        self.ledger.zone_root()
    }

    /// The zone time at block time `at`: halts so far, and a halt in progress, do not count.
    pub fn zone_time_at(&self, at: u64) -> u64 {
        let halted = self.halt_start.map_or(0, |start| at.saturating_sub(start));
        at.saturating_sub(self.h).saturating_sub(halted)
    }

    /// The proof adapter current in a block at time `at`, which a post in it must use.
    pub fn adapter_at(&self, at: u64) -> Address {
        let AdapterChoice {
            chosen,
            previous,
            chosen_at,
        } = self.adapter;
        let timelock = self.cfg.leg.params.adapter_timelock;
        if self.zone_time_at(at) >= chosen_at + timelock {
            chosen
        } else {
            previous
        }
    }

    /// The batch at `t` with `data`, rebuilt on a copy of the ledger as the sequencer's: a
    /// non-sequencer post includes nothing, and the sequencer's rules accept everything it
    /// may do. `None` unless it rebuilds to the post's `last`, records and root.
    fn rebuild(
        &self,
        t: u64,
        data: &Included,
        post: &Post,
    ) -> Option<(Ledger, BatchInput, BatchOutput)> {
        let p = &self.cfg.leg.params;
        let items = data.updates.len() + data.matches.len() + data.halves.len();
        if t < self.last_halt_end
            || t > post.block_time
            || t + p.skew < post.block_time
            || items > p.slots as usize
        {
            return None;
        }
        let mut input = self.batch_input(t, self.cfg.sequencer, data.clone());
        if input.custom.last != post.last {
            return None;
        }
        if !data.halves.is_empty() {
            input.joint =
                Some(transition_joint(cross::list_of(&self.cfg, &data.halves)?));
        }
        let mut ledger = self.ledger.clone();
        let out = batch::apply(
            &self.cfg,
            &mut Record::new(&mut ledger),
            &input,
            &mut Unverified,
        )
        .ok()?;
        (out.post_root == post.new_root && out.records.len() as u64 == post.records)
            .then_some((ledger, input, out))
    }

    /// Finds the batch data that rebuilds to the post's root: each published candidate at
    /// the batch time it claims; then each candidate, and no data, at each batch time EEZ
    /// allowed, since batch data carries no batch time (SPEC 5.6). A batch with no included
    /// item needs no data. The root fixes the history leaf and so the batch time.
    fn find(&self, post: &Post) -> Option<(Ledger, BatchInput, BatchOutput)> {
        let candidates: Vec<Candidate> = self
            .board
            .lock()
            .expect("board mutex poisoned: a party panicked while publishing")
            .get(&post.new_root)
            .map(|by| by.values().cloned().collect())
            .unwrap_or_default();
        if let Some(found) = candidates
            .iter()
            .find_map(|c| self.rebuild(c.batch_time, &c.data, post))
        {
            return Some(found);
        }
        let earliest = post
            .block_time
            .saturating_sub(self.cfg.leg.params.skew)
            .max(self.last_halt_end);
        let data = candidates.into_iter().map(|c| c.data);
        // ponytail: up to skew + 1 full rebuilds per untried candidate; rebuild only the
        // history leaf per batch time if forced posts get frequent.
        for data in data.chain([Included::default()]) {
            let key = tried_key(&self.zone_root(), post, &data);
            if self
                .tried
                .lock()
                .expect("tried mutex poisoned")
                .contains(&key)
            {
                continue;
            }
            let found = (earliest..=post.block_time)
                .rev()
                .find_map(|t| self.rebuild(t, &data, post));
            if found.is_some() {
                return found;
            }
            self.tried.lock().expect("tried mutex poisoned").insert(key);
        }
        None
    }

    /// Applies a post, or stops at it, unchanged, when no batch data rebuilds to its root.
    fn apply_post(&mut self, post: &Post) -> Result<()> {
        let Some((ledger, input, out)) = self.find(post) else {
            self.waiting = Some((post.new_root, post.block_time));
            return Err(Error::BatchDataMissing {
                root: post.new_root,
                block_time: post.block_time,
            });
        };
        self.waiting = None;
        let before = self.ledger.cm_size();
        self.ledger = ledger;
        self.applied = post.last;
        self.records.extend_from_slice(&out.records);
        for (k, leaf) in self.ledger.cm_leaves[before as usize..].iter().enumerate() {
            self.cm_index.insert(*leaf, before + k as u64);
        }
        let history_index = self.ledger.history.len() as u64 - 1;
        // Only the legs the batch settled: a void inbox match leaves no note.
        let inbox_legs = out.settled_inbox.iter().map(|&k| {
            let e = &input.inbox[k].bytes;
            [&e[32..32 + LEG_DATA], &e[32 + LEG_DATA..]]
        });
        let included_legs = input.included.matches.iter().map(|[a, b]| [&a[..], &b[..]]);
        for pair in inbox_legs.chain(included_legs) {
            for leg in pair {
                self.legs.push(AppliedLeg {
                    history_index,
                    data: LegData::decode(leg).expect("the batch settled this leg"),
                    partner: None,
                });
            }
        }
        for half in &input.included.halves {
            let (data, partner) =
                LegData::decode_half(half).expect("the transition decoded each half");
            self.legs.push(AppliedLeg {
                history_index,
                data,
                partner: Some(partner),
            });
        }
        self.roots.push(out.post_root);
        Ok(())
    }
}

/// The key of a try of batch data `data` for `post` from the state with root `pre`.
fn tried_key(pre: &Hash, post: &Post, data: &Included) -> Hash {
    let mut b = [&pre[..], &post.new_root, &post.block_time.to_be_bytes()].concat();
    for (kind, items) in [
        (0u8, data.updates.iter().collect::<Vec<_>>()),
        (1, data.matches.iter().flatten().collect()),
        (2, data.halves.iter().collect()),
    ] {
        for item in items {
            b.push(kind);
            b.extend((item.len() as u64).to_be_bytes());
            b.extend(item);
        }
    }
    keccak256(b).0
}

/// A joint post's part as the transition reads it: the list alone. The partner's part and the
/// sequencer's signature are not on chain; the post's proofs checked them.
pub(crate) fn transition_joint(list: Vec<u8>) -> Joint {
    Joint {
        list,
        partner: PartnerPost {
            rollup_id: 0,
            pre_root: [0; 32],
            post_root: [0; 32],
            custom: vec![],
            records: vec![],
            last: 0,
        },
        signature: [0; 64],
    }
}

impl Fold for ZoneFold {
    type Event = ZoneEvent;
    type Error = Error;

    fn apply(&mut self, _pos: Position, ev: &ZoneEvent) -> Result<(), FoldError<Error>> {
        match ev {
            ZoneEvent::Appended {
                index,
                tau,
                kind,
                entry,
            } => {
                if *index != self.inbox.len() as u64 + 1 {
                    return Err(FoldError::Halt(Error::InboxOutOfOrder(*index)));
                }
                let prev = self.acc[self.inbox.len()];
                self.acc.push(self.zh.hash(
                    zone_core::primitives::hash::Tag::Inbox,
                    &[&prev, &tau.to_be_bytes(), &[*kind], entry],
                ));
                self.inbox.push(InboxEntry {
                    tau: *tau,
                    kind: *kind,
                    bytes: entry.clone(),
                });
            }
            ZoneEvent::Acted { action, params, at } => match action {
                0 => {
                    self.halt_start = Some(*at);
                    self.halt_params = Some(params.to_vec());
                }
                1 => {
                    self.halt_params = None;
                    self.h += at - self.halt_start.take().unwrap_or(*at);
                    self.last_halt_end = *at;
                }
                2 => {
                    // The contract decoded `params` as an address to act on it.
                    let chosen = Address::abi_decode(params)
                        .map_err(|e| FoldError::Halt(e.into()))?;
                    self.adapter = AdapterChoice {
                        chosen,
                        previous: self.adapter_at(*at),
                        chosen_at: self.zone_time_at(*at),
                    };
                }
                _ => {}
            },
            ZoneEvent::Posted(post) => self.apply_post(post).map_err(FoldError::Halt)?,
        }
        Ok(())
    }
}

/// The policy contract's events, and EEZ's `L2ExecutionPerformed` for this rollup, on anvil.
pub struct ChainSource {
    chain: Chain,
    policy: Address,
    eez: Address,
    rollup_id: u64,
}

impl ChainSource {
    fn block_time(&self, number: u64) -> Result<u64> {
        let block = self
            .chain
            .block_on(self.chain.provider.get_block_by_number(number.into()))?
            .ok_or(Error::NotFound("block"))?;
        Ok(block.header.timestamp)
    }
}

impl Source for ChainSource {
    type Event = ZoneEvent;
    type Error = Error;

    fn head(&mut self) -> Result<u64> {
        Ok(self
            .chain
            .block_on(self.chain.provider.get_block_number())?)
    }

    fn header_at(&mut self, number: u64) -> Result<Option<BlockRef>> {
        let block = self
            .chain
            .block_on(self.chain.provider.get_block_by_number(number.into()))?;
        Ok(block.map(|b| BlockRef {
            number,
            hash: b.header.hash.0,
        }))
    }

    fn events_in(
        &mut self,
        from: u64,
        to: u64,
        out: &mut Vec<(BlockRef, u32, ZoneEvent)>,
    ) -> Result<()> {
        let filter = Filter::new()
            .address(vec![self.policy, self.eez])
            .from_block(from)
            .to_block(to);
        let logs = self.chain.block_on(self.chain.provider.get_logs(&filter))?;
        // A post's `Settled`, waiting for EEZ's `L2ExecutionPerformed` for this rollup, which
        // EEZ emits after the post's calls, in the same transaction (EEZ.sol `_executeEntry`).
        let mut settled: Option<(B256, u64, u64)> = None;
        for log in logs {
            let from_policy = log.address() == self.policy;
            let at = BlockRef {
                number: log
                    .block_number
                    .ok_or(Error::NotFound("log block number"))?,
                hash: log.block_hash.ok_or(Error::NotFound("log block hash"))?.0,
            };
            let log_index = log.log_index.ok_or(Error::NotFound("log index"))? as u32;
            let ev = match log.topic0() {
                Some(&PolicyContract::Appended::SIGNATURE_HASH) if from_policy => {
                    let e = log.log_decode::<PolicyContract::Appended>()?.inner.data;
                    ZoneEvent::Appended {
                        index: e.i.try_into()?,
                        tau: e.tau,
                        kind: e.kind,
                        entry: e.entry.to_vec(),
                    }
                }
                Some(&PolicyContract::Acted::SIGNATURE_HASH) if from_policy => {
                    let e = log.log_decode::<PolicyContract::Acted>()?.inner.data;
                    ZoneEvent::Acted {
                        action: e.action,
                        params: e.params.to_vec(),
                        at: self.block_time(at.number)?,
                    }
                }
                Some(&PolicyContract::Settled::SIGNATURE_HASH) if from_policy => {
                    let e = log.log_decode::<PolicyContract::Settled>()?.inner.data;
                    let tx = log
                        .transaction_hash
                        .ok_or(Error::NotFound("transaction hash"))?;
                    settled = Some((tx, e.last, e.records.saturating_to()));
                    continue;
                }
                Some(&EEZ::L2ExecutionPerformed::SIGNATURE_HASH) if !from_policy => {
                    let e = log.log_decode::<EEZ::L2ExecutionPerformed>()?.inner.data;
                    if e.rollupId != self.rollup_id {
                        continue;
                    }
                    let tx = log
                        .transaction_hash
                        .ok_or(Error::NotFound("transaction hash"))?;
                    let (settled_tx, last, records) = settled
                        .take()
                        .ok_or(Error::NotFound("the post's Settled"))?;
                    if settled_tx != tx {
                        return Err(Error::NotFound("the post's Settled"));
                    }
                    ZoneEvent::Posted(Post {
                        block_time: self.block_time(at.number)?,
                        last,
                        records,
                        new_root: e.newRoot.0,
                    })
                }
                _ => continue,
            };
            out.push((at, log_index, ev));
        }
        Ok(())
    }
}

/// A party's follower: chainfold's driver over the policy contract's events.
pub struct Follower {
    driver: Driver<ZoneFold, ChainSource>,
    genesis: ZoneFold,
    waiting: Option<(Hash, u64)>,
}

impl Follower {
    pub fn new(
        chain: &Chain,
        board: &Board,
        zone: &Zone,
        start_block: u64,
    ) -> Result<Self> {
        let source = ChainSource {
            chain: chain.clone(),
            policy: zone.deployment.policy,
            eez: zone.deployment.eez,
            rollup_id: zone.deployment.rollup_id,
        };
        let engine = EngineConfig {
            ring_capacity: 1024,
            checkpoint_slots: 4,
        };
        let genesis = ZoneFold::new(zone, board.clone());
        let driver = Driver::new(
            genesis.clone(),
            source,
            engine,
            DriverConfig {
                checkpoint_interval: Some(1),
                ..DriverConfig::from_block(start_block)
            },
        )?;
        Ok(Self {
            driver,
            genesis,
            waiting: None,
        })
    }

    /// The post this follower last stopped at for want of batch data: its root and block
    /// time. A committee party's halt duty (SPEC 5.6) reads it.
    pub fn waiting(&self) -> Option<(Hash, u64)> {
        self.waiting
    }

    /// Folds up to the head. At a post whose batch data has not arrived it stops, rolls back
    /// to before that post's block and returns `BatchDataMissing`; the next sync retries it.
    pub fn sync(&mut self) -> Result<()> {
        loop {
            match self.driver.tick() {
                Tick::Progressed(_)
                | Tick::RolledBack { .. }
                | Tick::Resynced
                | Tick::DurabilityLost => {}
                Tick::Idle if self.driver.is_caught_up() => {
                    self.waiting = None;
                    return Ok(());
                }
                Tick::Idle => {}
                Tick::SourceError => return Err(Error::SourceFailed),
                Tick::Terminal(EngineStatus::Halted { at }) => {
                    let Some((root, block_time)) = self.driver.engine().fold().waiting
                    else {
                        return Err(Error::FollowerStopped(EngineStatus::Halted { at }));
                    };
                    self.waiting = Some((root, block_time));
                    let engine = self.driver.engine_mut();
                    if engine
                        .rollback_at_or_below(at.block.saturating_sub(1))
                        .is_err()
                    {
                        engine.reset(self.genesis.clone());
                    }
                    return Err(Error::BatchDataMissing { root, block_time });
                }
                Tick::Terminal(status) => return Err(Error::FollowerStopped(status)),
            }
        }
    }

    pub fn state(&self) -> &ZoneFold {
        self.driver.engine().fold()
    }
}
