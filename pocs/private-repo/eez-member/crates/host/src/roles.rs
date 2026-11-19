//! The parties of SPEC 2.3, each with its own keys and its own rebuild of the zone state.
//! Messages of 5.6 pass between them as values; no party reads another's fields. This module
//! holds what the parties share: the environment, leg drafts, deposits and inbox appends.
mod agent;
mod committee;
mod member;
mod price_source;
mod sequencer;

pub use agent::{
    Agent,
    AssetKeys,
    LeafState,
};
pub use committee::{
    ApprovedGrant,
    Committee,
    CommitteeSig,
    DayKeys,
    Grant,
    GrantMessage,
    KeyShare,
    PointList,
    Release,
    Seeds,
};
pub use member::{
    Listing,
    Loan,
    Member,
    Output,
    Owned,
    RuleLeg,
};
pub use price_source::PriceSource;
pub use sequencer::{
    JointPart,
    JointPost,
    Sequencer,
    joint_post,
};

use crate::{
    adapters::Unverified,
    chain::{
        Chain,
        DemoToken,
        EEZ,
        PolicyContract,
    },
    error::Result,
    follow::{
        Board,
        Follower,
        ZoneFold,
    },
    legs,
    prove::{
        Match,
        Prover,
    },
    zone::Zone,
};
use alloy::{
    primitives::{
        Address,
        B256,
        Bytes,
        U256,
    },
    sol_types::SolValue,
};
use k256::schnorr::SigningKey;
use rand::{
    Rng,
    SeedableRng,
    rngs::StdRng,
};
use risc0_zkvm::Receipt;
use std::collections::BTreeMap;
use zone_core::{
    Hash,
    ZoneHasher,
    crypto::{
        daykey::{
            self,
            Point33,
        },
        sig,
    },
    model::{
        leg::{
            Terms,
            VKEY_AGENT,
        },
        note::{
            self,
            Note,
        },
    },
    primitives::{
        hash::ZoneId,
        sizes::WITHDRAWAL,
    },
    statement::{
        batch::{
            self,
            BatchInput,
            BatchOutput,
            BatchWitness,
            Included,
        },
        binding::{
            ExecutionEntry,
            Post,
        },
        leg::witness::{
            CreditWitness,
            LegWitness,
            Recipient,
            Spend,
            SpendKey,
        },
    },
};
use zone_state::{
    Ledger,
    Record,
    RegistryReads,
};

/// What every party of a zone shares: the chain, the zone and the batch data it receives.
#[derive(Clone)]
pub struct Env {
    pub chain: Chain,
    pub zone: Zone,
    pub board: Board,
    /// What a member's config says of the partner zone: its program and where its
    /// deployment's creation transactions are. Set once the partner is deployed.
    pub partner: Option<Zone>,
}

impl Env {
    pub fn zh(&self) -> ZoneHasher {
        self.zone.cfg.leg.zh
    }

    pub fn follower(&self) -> Result<Follower> {
        Follower::new(&self.chain, &self.board, &self.zone, 0)
    }

    /// A party's randomness in this zone: its seed with the zone ID, so a party of two zones
    /// draws different seeds, keys, salts and secrets in each (SPEC 4.5, 4.9).
    pub fn rng(&self, seed: u32) -> StdRng {
        let mut s = [0u8; 32];
        s[..28].copy_from_slice(self.zh().zone_id());
        s[28..].copy_from_slice(&seed.to_be_bytes());
        StdRng::from_seed(s)
    }

    /// `d_0`, the first day the day keys cover.
    fn first_day(&self) -> u32 {
        self.zone.cfg.leg.params.d0
    }
}

/// The day keys a member or asset agent received (5.6): one slot per `(ak, committee
/// party)`, a later list from the same party replacing its slot. A list is accepted once the
/// registry holds the `D` it roots to.
#[derive(Default)]
pub struct DayKeyBook {
    received: BTreeMap<(Hash, u8), Vec<Point33>>,
    pub accepted: BTreeMap<Hash, Vec<Point33>>,
}

/// At most this many unsettled lists from one sender.
const UNSETTLED_PER_SENDER: usize = 1024;

impl DayKeyBook {
    /// Keeps the sender's latest list of `ak` until `settle`.
    pub fn receive(&mut self, keys: DayKeys) {
        let key = (keys.ak, keys.from);
        let room = self.received.contains_key(&key)
            || self
                .received
                .keys()
                .filter(|(_, f)| *f == keys.from)
                .count()
                < UNSETTLED_PER_SENDER;
        if (1..=3).contains(&keys.from) && room {
            self.received.insert(key, keys.dpks);
        }
    }

    /// Accepts each received list that roots to the `D` the registry holds in `state`.
    pub fn settle(&mut self, env: &Env, state: &ZoneFold) {
        let days = env.zone.cfg.leg.params.days as usize;
        let members = &state.ledger.registry.members;
        for ((ak, _), dpks) in &self.received {
            let roots = dpks.len() == days
                && members.get(ak)
                    == Some(&daykey::root(&env.zh(), env.first_day(), dpks));
            if roots && !self.accepted.contains_key(ak) {
                self.accepted.insert(*ak, dpks.clone());
            }
        }
        let accepted = &self.accepted;
        self.received
            .retain(|(ak, _), _| !accepted.contains_key(ak));
    }
}

const POLICY_ARTIFACT: &str =
    include_str!("../../../contracts/out/PolicyContract.sol/PolicyContract.json");
const ADAPTER_ARTIFACT: &str =
    include_str!("../../../contracts/out/ProofAdapter.sol/ProofAdapter.json");

/// The creation code of forge artifact `artifact`.
fn creation_code(artifact: &str) -> Result<Vec<u8>> {
    let bad = || crate::Error::NotFound("an artifact's creation code");
    let json: serde_json::Value = serde_json::from_str(artifact).map_err(|_| bad())?;
    let object = json["bytecode"]["object"].as_str().ok_or_else(bad)?;
    alloy::primitives::hex::decode(object).map_err(|_| bad())
}

/// The check a member makes before it signs a cross-zone leg (README, "Trust"), from its own
/// config only. The transactions that created the partner's verifier, proof adapter and
/// policy contract are top-level creations of this repository's contracts with the expected
/// constructor arguments: this zone's verifier arguments; the partner's program keys and
/// approval addresses; this EEZ, the genesis root of the partner's zone ID, that adapter and
/// the partner's parameters. The policy contract is registered with this EEZ, has an adapter
/// timelock longer than a leg's life, and has never acted on an adapter choice. Under the mock
/// verifier this shows nothing about proofs.
pub fn check_partner(env: &Env) -> Result<()> {
    let mismatch = || crate::Error::PartnerDeploymentMismatch;
    let partner = env.partner.as_ref().ok_or_else(mismatch)?;
    let chain = &env.chain;
    let own = &env.zone.deployment;
    let dep = &partner.deployment;
    let at = Address::from(env.zone.cfg.partner.policy);
    let (p, q) = (&env.zone.cfg.leg.params, &partner.cfg.leg.params);
    let program = partner.program;
    let approvals = program.approvers.map(|k| chain.account(k));
    let adapter_input = [
        creation_code(ADAPTER_ARTIFACT)?,
        (
            dep.verifier,
            B256::from(program.batch_key()),
            B256::from(program.leg_key()),
            approvals,
        )
            .abi_encode_params(),
    ]
    .concat();
    let genesis = Ledger::new(ZoneHasher::new(env.zone.cfg.partner.zone_id)).zone_root();
    let params = [
        q.cadence,
        q.skew,
        q.force_delay,
        u64::from(q.slots),
        q.adapter_timelock,
    ]
    .map(U256::from);
    let policy_input = [
        creation_code(POLICY_ARTIFACT)?,
        (
            own.eez,
            B256::from(genesis),
            dep.adapter,
            (params, crate::chain::FEE),
        )
            .abi_encode_params(),
    ]
    .concat();
    let created =
        chain.created(dep.created[0], dep.verifier, &chain.input(own.created[0])?)?
            && chain.created(dep.created[1], dep.adapter, &adapter_input)?
            && chain.created(dep.created[2], at, &policy_input)?;
    if !created {
        return Err(mismatch());
    }
    let policy = PolicyContract::new(at, &chain.provider);
    let rollup_id = chain.block_on(policy.rollupId().call())?;
    let eez = EEZ::new(own.eez, &chain.provider);
    let registered = rollup_id != 0
        && chain
            .block_on(eez.rollups(rollup_id).call())?
            .rollupContract
            == at;
    let ok = registered
        && chain.block_on(policy.chosenAt().call())? == 0
        && chain.block_on(policy.currentAdapter().call())? == dep.adapter
        && chain.block_on(policy.chosenAdapter().call())? == dep.adapter
        && q.adapter_timelock > p.window + p.skew;
    if !ok {
        return Err(mismatch());
    }
    Ok(())
}

/// An LEI, 20 characters.
pub type Lei = [u8; 20];

/// The anchor a party picks at time `now` (4.12): the newest leaf at least `anchor_age` old,
/// or the newest leaf when none is.
pub fn anchor(state: &ZoneFold, now: u64) -> Result<u64> {
    let age = state.cfg.leg.params.anchor_age;
    let history = &state.ledger.history;
    history
        .iter()
        .rposition(|leaf| leaf.batch_time + age <= now)
        .or(history.len().checked_sub(1))
        .map(|n| n as u64)
        .ok_or(crate::Error::NotFound("a history leaf to anchor to"))
}

/// What a leg spends and creates. The registry view follows from it.
pub struct Draft {
    pub salt: Hash,
    pub terms: Terms,
    pub index: u8,
    pub anchor: u64,
    pub spends: Vec<Spend>,
    pub outputs: Vec<(Note, Recipient)>,
    pub withdrawal: [u8; WITHDRAWAL],
    pub credit: Option<CreditWitness>,
    /// Owner leaves the leg opens beyond its spends and outputs: a draw's own-side owners.
    pub extra_allow: Vec<(Hash, Hash)>,
    pub extra_members: Vec<Hash>,
    /// The partner zone of a cross-zone leg.
    pub partner: Option<ZoneId>,
}

impl Draft {
    pub fn new(salt: Hash, terms: Terms, index: u8, anchor: u64) -> Self {
        Self {
            salt,
            terms,
            index,
            anchor,
            spends: vec![],
            outputs: vec![],
            withdrawal: [0; WITHDRAWAL],
            credit: None,
            extra_allow: vec![],
            extra_members: vec![],
            partner: None,
        }
    }

    /// The registry entries and leaves the leg reads.
    fn reads(
        &self,
        dpk_lists: &BTreeMap<Hash, Vec<Point33>>,
        signer: Hash,
    ) -> RegistryReads {
        let vkey = self.terms.vkeys[self.index as usize];
        let mut assets = vec![];
        let mut members = vec![signer];
        let mut allow = self.extra_allow.clone();
        for spend in &self.spends {
            let n = Note::decode(&spend.record);
            assets.push(n.asset);
            if let SpendKey::Member { ak, .. } = spend.key {
                members.push(ak);
                allow.push((n.asset, n.owner));
            }
        }
        for (n, to) in &self.outputs {
            assets.push(n.asset);
            match to {
                Recipient::Member(to) => {
                    members.push(to.ak);
                    allow.push((n.asset, n.owner));
                }
                Recipient::Joint { borrower, lender } => {
                    members.extend([borrower.ak, lender.ak])
                }
            }
        }
        if self.withdrawal != [0; WITHDRAWAL] {
            let mut token = [0u8; 32];
            token[12..].copy_from_slice(&self.withdrawal[..20]);
            assets.push(token);
        }
        for (asset, _) in &self.extra_allow {
            assets.push(*asset);
        }
        members.extend(self.extra_members.iter().copied());
        // Agent keys sign agent legs; they are not member entries.
        members.retain(|m| dpk_lists.contains_key(m));
        let rules = if vkey == VKEY_AGENT {
            vec![]
        } else {
            assets.iter().map(|a| (*a, vkey)).collect()
        };
        RegistryReads {
            assets,
            members,
            allow,
            rules,
        }
    }

    /// Builds the witness against `state` and signs it with `sk`.
    pub fn build(
        self,
        env: &Env,
        state: &ZoneFold,
        dpk_lists: &BTreeMap<Hash, Vec<Point33>>,
        sk: &SigningKey,
        rng: &mut StdRng,
    ) -> Result<LegWitness> {
        if self.partner.is_some() {
            check_partner(env)?;
        }
        let reads = self.reads(dpk_lists, sig::public(sk));
        let anchor_leaf = *state
            .ledger
            .history
            .get(self.anchor as usize)
            .ok_or(crate::Error::NotFound("the anchor's history leaf"))?;
        let mut w = legs::blank(
            rng,
            self.salt,
            &self.terms,
            self.index,
            self.anchor,
            anchor_leaf,
        );
        w.registry = state
            .ledger
            .view(dpk_lists, self.anchor, &reads, env.first_day())
            .ok_or(crate::Error::NotFound(
                "a registry entry or day key at the anchor",
            ))?;
        if self.spends.len() > 4 || self.outputs.len() > 4 {
            return Err(crate::Error::TooManySlots);
        }
        for (j, spend) in self.spends.into_iter().enumerate() {
            w.consumed[j] = Some(spend);
        }
        for (j, (n, to)) in self.outputs.into_iter().enumerate() {
            w.created[j] = legs::note_slot(rng, n, to);
        }
        w.withdrawal = self.withdrawal;
        w.credit = self.credit;
        w.partner = self.partner;
        legs::finish(&env.zone.cfg.leg, w, Some(sk))
    }
}

/// The padding leg that pairs with a one-leg operation (4.10).
pub fn padding(
    env: &Env,
    state: &ZoneFold,
    salt: Hash,
    terms: &Terms,
    anchor: u64,
    rng: &mut StdRng,
) -> Result<LegWitness> {
    let leaf = *state
        .ledger
        .history
        .get(anchor as usize)
        .ok_or(crate::Error::NotFound("the anchor's history leaf"))?;
    let w = legs::blank(rng, salt, terms, 1, anchor, leaf);
    legs::finish(&env.zone.cfg.leg, w, None)
}

/// A deposit's secret, which the shield spends with, its lock, `H("zone/lock", secret)`, and
/// the inbox index `i` from the funder's own `Appended` receipt (the Deposit message).
#[derive(Clone, Copy, Debug)]
pub struct Deposit {
    pub secret: Hash,
    pub lock: Hash,
    pub index: u64,
    pub token: [u8; 20],
    pub amount: u128,
}

/// A deposit (6.4 step 1) from Ethereum account `from`: mints, approves and deposits.
pub fn deposit(
    env: &Env,
    t: u64,
    from: Address,
    amount: u128,
    rng: &mut StdRng,
) -> Result<Deposit> {
    let secret: Hash = rng.r#gen();
    let lock = note::lock(&env.zh(), &secret);
    let dep = &env.zone.deployment;
    let token = DemoToken::new(dep.token, &env.chain.provider);
    let policy = PolicyContract::new(dep.policy, &env.chain.provider);
    let txs = vec![
        token
            .mint(from, U256::from(amount))
            .from(dep.deployer)
            .into_transaction_request(),
        token
            .approve(dep.policy, U256::from(amount))
            .from(from)
            .into_transaction_request(),
        policy
            .deposit(dep.token, U256::from(amount), lock.into())
            .from(from)
            .value(dep.fee)
            .into_transaction_request(),
    ];
    let receipts = env.chain.mine(t, txs)?;
    // The deposit's own entry: kind 0 with this lock. The amount is what the policy contract
    // received, `token ‖ u128(amount) ‖ lock`, which a token with a fee makes smaller.
    let entry = receipts[2]
        .inner
        .logs()
        .iter()
        .filter(|l| l.address() == dep.policy)
        .filter_map(|l| l.log_decode::<PolicyContract::Appended>().ok())
        .map(|l| l.inner.data)
        .find(|e| e.kind == 0 && e.entry.len() == 68 && e.entry[36..] == lock[..])
        .ok_or(crate::Error::DepositNotFound)?;
    let mut amount = [0u8; 16];
    amount.copy_from_slice(&entry.entry[20..36]);
    let received = u128::from_be_bytes(amount);
    Ok(Deposit {
        secret,
        lock,
        index: entry.i.try_into()?,
        token: dep.token.0.0,
        amount: received,
    })
}

/// A batch to prove and post.
pub struct BatchPost<'a> {
    /// The account that posts: the sequencer, or anyone once an entry is overdue (4.10).
    pub poster: Address,
    pub batch_time: u64,
    /// The timestamp of the block that carries the post.
    pub block_time: u64,
    pub included: Included,
    /// Receipts of the included matches' legs.
    pub leg_receipts: &'a [Receipt],
}

/// The witness of a batch at `batch_time` from `sender` with `included` over the state
/// `state`, and what the transition outputs.
pub fn batch_witness(
    env: &Env,
    state: &ZoneFold,
    sender: [u8; 20],
    batch_time: u64,
    included: Included,
) -> Result<(BatchWitness, BatchOutput)> {
    witness_of(env, state, state.batch_input(batch_time, sender, included))
}

/// The witness of a batch with `input` over the state `state`, and what the transition
/// outputs.
fn witness_of(
    env: &Env,
    state: &ZoneFold,
    input: BatchInput,
) -> Result<(BatchWitness, BatchOutput)> {
    let mut scratch = state.ledger.clone();
    let mut record = Record::new(&mut scratch);
    let out = batch::apply(&env.zone.cfg, &mut record, &input, &mut Unverified)?;
    let tape = std::mem::take(&mut record.tape);
    let ledger = &state.ledger;
    let witness = BatchWitness {
        rollup_id: env.zone.deployment.rollup_id,
        pre_root: ledger.zone_root(),
        nf_root: ledger.nullifiers.root(),
        history: ledger.history_frontier.clone(),
        cm: ledger.cm_frontier.clone(),
        registry_root: ledger.registry.root(),
        input,
        tape,
    };
    Ok((witness, out))
}

/// Proves and posts a batch over the state `state`.
pub fn post_batch(
    env: &Env,
    prover: &Prover,
    state: &ZoneFold,
    batch: BatchPost<'_>,
) -> Result<()> {
    let (poster, block_time) = (batch.poster, batch.block_time);
    let post = build_post(env, prover, state, batch)?;
    send_post(env, poster, block_time, post)
}

/// The proved EEZ post of `batch`, not yet sent.
pub fn build_post(
    env: &Env,
    prover: &Prover,
    state: &ZoneFold,
    batch: BatchPost<'_>,
) -> Result<EEZ::ProofSystemBatchPerVerificationEntries> {
    let sender = batch.poster.0.0;
    let (witness, out) =
        batch_witness(env, state, sender, batch.batch_time, batch.included)?;
    let rollup_id = witness.rollup_id;
    let post = Post {
        rollup_id,
        pre_root: out.pre_root,
        post_root: out.post_root,
        sender,
        policy: env.zone.cfg.policy,
        partner_policy: env.zone.cfg.partner.policy,
        custom: &witness.input.custom,
        records: &out.records,
        vkey: env.zone.cfg.vkey_constant,
        joint: None,
    };
    let seal =
        prover.prove_batch(&witness, &post.public_inputs_hash(), batch.leg_receipts)?;
    let adapter = state.adapter_at(batch.block_time);
    eez_post(
        &post.entry(),
        vec![(rollup_id, adapter, seal)],
        vec![],
        batch.batch_time,
    )
}

/// The EEZ post of one execution entry `entry` at batch time `t` with call data `list`.
/// `rollups` holds each rollup's ID, proof adapter and seal; as EEZ requires, the adapters
/// are listed by ascending address with their seals, and the rollups by ascending ID.
fn eez_post(
    entry: &ExecutionEntry,
    mut rollups: Vec<(u64, Address, Vec<u8>)>,
    list: Vec<u8>,
    t: u64,
) -> Result<EEZ::ProofSystemBatchPerVerificationEntries> {
    let entry = <EEZ::ExecutionEntry as SolValue>::abi_decode(&entry.abi_encode())?;
    rollups.sort_by_key(|(_, adapter, _)| *adapter);
    let mut ids: Vec<EEZ::RollupIdWithProofSystems> = rollups
        .iter()
        .enumerate()
        .map(|(k, (rollup_id, ..))| EEZ::RollupIdWithProofSystems {
            rollupId: *rollup_id,
            proofSystemIndexes: vec![k as u64],
        })
        .collect();
    ids.sort_by_key(|r| r.rollupId);
    let (proof_systems, proofs) = rollups
        .into_iter()
        .map(|(_, adapter, seal)| (adapter, Bytes::from(seal)))
        .unzip();
    Ok(EEZ::ProofSystemBatchPerVerificationEntries {
        expectedRootPerRollup: vec![],
        entries: vec![entry],
        staticEntries: vec![],
        immediateEntryCount: U256::from(1),
        immediateStaticEntryCount: U256::ZERO,
        proofSystems: proof_systems,
        rollupIdsWithProofSystems: ids,
        blobIndices: vec![],
        callData: list.into(),
        proofs,
        blockNumber: t,
        bindMsgSenderInPublicInput: true,
    })
}

/// Sends `post` from `poster` in a block at `block_time`.
fn send_post(
    env: &Env,
    poster: Address,
    block_time: u64,
    post: EEZ::ProofSystemBatchPerVerificationEntries,
) -> Result<()> {
    let eez = EEZ::new(env.zone.deployment.eez, &env.chain.provider);
    let tx = eez
        .postAndVerifyBatch(post)
        .from(poster)
        .into_transaction_request();
    env.chain.mine(block_time, vec![tx])?;
    Ok(())
}

/// Appends a match to the inbox with both leg seals (6.9), from `from`.
pub fn append_match(
    env: &Env,
    prover: &Prover,
    t: u64,
    from: Address,
    m: &Match,
) -> Result<()> {
    let policy = PolicyContract::new(env.zone.deployment.policy, &env.chain.provider);
    let entry = m.leg_bytes().concat();
    let seal0 = prover.leg_seal(&m.legs[0])?;
    let seal1 = prover.leg_seal(&m.legs[1])?;
    let tx = policy
        .append(1, entry.into(), seal0.into(), seal1.into())
        .from(from)
        .value(env.zone.deployment.fee)
        .into_transaction_request();
    env.chain.mine(t, vec![tx])?;
    Ok(())
}

/// Appends a registry update to the inbox, from `from`.
pub fn append_update(env: &Env, t: u64, from: Address, update: Vec<u8>) -> Result<()> {
    let policy = PolicyContract::new(env.zone.deployment.policy, &env.chain.provider);
    let tx = policy
        .append(2, update.into(), Bytes::new(), Bytes::new())
        .from(from)
        .value(env.zone.deployment.fee)
        .into_transaction_request();
    env.chain.mine(t, vec![tx])?;
    Ok(())
}
