//! The sequencer (SPEC 2.3): it collects updates and matches and posts a batch each cadence.
//! With the partner zone's sequencer it also builds a joint post (README, "Cross-zone
//! extension").
use super::{
    BatchPost,
    Env,
    build_post,
    eez_post,
    send_post,
    witness_of,
};
use crate::{
    chain::EEZ,
    error::{
        Error,
        Result,
    },
    follow::{
        self,
        Candidate,
        Follower,
        Publisher,
        transition_joint,
    },
    prove::{
        LegProof,
        Match,
        Prover,
    },
};
use alloy::{
    primitives::Address,
    sol_types::SolValue,
};
use k256::schnorr::SigningKey;
use risc0_zkvm::Receipt;
use zone_core::{
    Hash,
    crypto::sig,
    model::update::Update,
    statement::{
        batch::{
            BatchOutput,
            BatchWitness,
            Included,
            PartnerPost,
        },
        binding::Post,
    },
};

/// A sent batch: the root it commits, its batch time, its updates and its matches.
type Sent = (Hash, u64, Vec<Vec<u8>>, Vec<Match>);

pub struct Sequencer {
    pub follower: Follower,
    updates: Vec<Vec<u8>>,
    matches: Vec<Match>,
    /// Batches sent whose transaction did not report back: the root each commits, its
    /// batch time, and what it holds. Each leaves once the root lands, or goes back to the
    /// queues once it no longer can.
    sent: Vec<Sent>,
    /// The sequencer key, which signs the zone's public inputs hash in a joint post.
    key: SigningKey,
}

/// What a batch leaves out, for the sequencer to return to each sender (6.2): matches that
/// fail case 1 or find no slot, and updates that find no slot.
#[derive(Default)]
pub struct LeftOut {
    pub updates: Vec<Vec<u8>>,
    pub matches: Vec<Match>,
}

fn included(updates: &[Vec<u8>], matches: &[Match]) -> Included {
    Included {
        halves: vec![],
        updates: updates.to_vec(),
        matches: matches.iter().map(Match::leg_bytes).collect(),
    }
}

impl Sequencer {
    pub fn new(env: &Env) -> Result<Self> {
        let key = SigningKey::from_bytes(&[env.zone.program.sequencer_seed; 32])?;
        if sig::public(&key) != env.zone.cfg.sequencer_key {
            return Err(Error::SequencerKeyMismatch);
        }
        Ok(Self {
            follower: env.follower()?,
            updates: vec![],
            matches: vec![],
            sent: vec![],
            key,
        })
    }

    /// An update for the next batch. One that does not parse would make the batch invalid; a
    /// repeat is dropped. Whether it applies is the batch's business: a void update writes
    /// nothing.
    pub fn receive_update(&mut self, update: Vec<u8>) -> Result<()> {
        if Update::parse(&update).is_none() {
            return Err(Error::Invalid(zone_core::Invalid::MalformedUpdate));
        }
        if !self.updates.contains(&update) {
            self.updates.push(update);
        }
        Ok(())
    }

    /// A match for the next batch, once each leg's receipt checks (`Prover::check_match`), so
    /// a match can make proving fail only by failing case 1 of 6.2.
    pub fn receive_match(&mut self, prover: &Prover, m: Match) -> Result<()> {
        prover.check_match(&m)?;
        self.matches.push(m);
        Ok(())
    }

    /// Builds the batch at `batch_time` (6.2), proves it and posts it in a block at
    /// `block_time`. The batch takes the queued updates, then the matches, up to the slots
    /// the due inbox entries leave; it leaves out a match that would make it invalid. What it
    /// leaves out is returned, for the senders. On an error before the post is sent, or a
    /// reverted post, the queues are as before.
    pub fn post(
        &mut self,
        env: &Env,
        prover: &Prover,
        batch_time: u64,
        block_time: u64,
    ) -> Result<LeftOut> {
        self.follower.sync()?;
        self.settle_sent(env)?;
        let updates = std::mem::take(&mut self.updates);
        let matches = std::mem::take(&mut self.matches);
        let sent = self.sent.len();
        let built = self.build(
            env,
            prover,
            batch_time,
            block_time,
            updates.clone(),
            matches.clone(),
        );
        if built.is_err() && self.sent.len() == sent {
            self.updates = updates;
            self.matches = matches;
        }
        built
    }

    fn build(
        &mut self,
        env: &Env,
        prover: &Prover,
        batch_time: u64,
        block_time: u64,
        mut updates: Vec<Vec<u8>>,
        mut matches: Vec<Match>,
    ) -> Result<LeftOut> {
        let state = self.follower.state();
        let sequencer = env.zone.cfg.sequencer;
        let due = state
            .batch_input(batch_time, sequencer, Included::default())
            .inbox
            .len();
        let free = (env.zone.cfg.leg.params.slots as usize).saturating_sub(due);
        // Case 2 of 6.2: what finds no slot goes back to its sender.
        let mut left = LeftOut {
            updates: updates.split_off(updates.len().min(free)),
            matches: vec![],
        };
        left.matches = matches.split_off(matches.len().min(free - updates.len()));
        let try_batch = |matches: &[Match]| {
            state.try_batch(batch_time, sequencer, included(&updates, matches))
        };
        // A batch that fails without matches is not the matches' fault.
        try_batch(&[]).map_err(Error::BatchFailsWithoutMatches)?;
        let out = loop {
            match try_batch(&matches) {
                Ok(out) => break out,
                Err(_) => {
                    // Case 1 of 6.2: find the first match that fails and leave it out.
                    let bad = (1..=matches.len())
                        .find(|k| try_batch(&matches[..*k]).is_err())
                        .expect("the batch holds without matches");
                    left.matches.push(matches.remove(bad - 1));
                }
            }
        };
        let included = included(&updates, &matches);
        follow::publish(
            &env.board,
            out.post_root,
            Publisher::Sequencer,
            Candidate {
                batch_time,
                data: included.clone(),
            },
        );
        let receipts: Vec<Receipt> = matches
            .iter()
            .flat_map(|m| m.legs.iter().filter_map(|l| l.receipt.clone()))
            .collect();
        let poster = Address::from(sequencer);
        let post = build_post(
            env,
            prover,
            state,
            BatchPost {
                poster,
                batch_time,
                block_time,
                included,
                leg_receipts: &receipts,
            },
        )?;
        match send_post(env, poster, block_time, post) {
            Err(e) if !matches!(e, Error::Reverted(_)) => {
                // The transaction may still land: its items wait for the follower to tell,
                // and what it left out waits for the next batch.
                self.sent
                    .push((out.post_root, batch_time, updates, matches));
                self.updates.extend(left.updates);
                self.matches.extend(left.matches);
                Err(e)
            }
            sent => sent.map(|()| left),
        }
    }

    /// Batches sent without a report: dropped once their root lands, back in the queues once
    /// the head is past `skew` of their batch time and they did not land.
    fn settle_sent(&mut self, env: &Env) -> Result<()> {
        if self.sent.is_empty() {
            return Ok(());
        }
        let head = env.chain.now()?;
        let skew = env.zone.cfg.leg.params.skew;
        let roots = &self.follower.state().roots;
        for (root, t, updates, matches) in std::mem::take(&mut self.sent) {
            if roots.contains(&root) {
                continue;
            }
            if head > t + skew {
                self.updates.extend(updates);
                self.matches.extend(matches);
            } else {
                self.sent.push((root, t, updates, matches));
            }
        }
        Ok(())
    }
}

/// One zone's part of a joint post: the zone, its prover and sequencer, and the cross-zone
/// halves its batch applies. The batch holds the halves alone; the sequencer's pending updates
/// and matches wait for its next solo batch.
pub struct JointPart<'a> {
    pub env: &'a Env,
    pub prover: &'a Prover,
    pub sequencer: &'a mut Sequencer,
    pub halves: Vec<LegProof>,
}

/// A joint post, proved and signed by both sequencers, not yet sent. Each zone's batch data
/// is already published, so whoever sends `post` cannot withhold it.
pub struct JointPost {
    pub courier: Address,
    pub batch_time: u64,
    pub post: EEZ::ProofSystemBatchPerVerificationEntries,
    env: Env,
}

impl JointPost {
    /// Sends the post from the courier in a block at the batch time.
    pub fn send(self) -> Result<()> {
        send_post(&self.env, self.courier, self.batch_time, self.post)
    }
}

/// The post of a zone's batch witness `w` with output `out`.
fn post_of<'a>(env: &Env, w: &'a BatchWitness, out: &'a BatchOutput) -> Post<'a> {
    Post {
        rollup_id: w.rollup_id,
        pre_root: out.pre_root,
        post_root: out.post_root,
        sender: w.input.sender,
        policy: env.zone.cfg.policy,
        partner_policy: env.zone.cfg.partner.policy,
        custom: &w.input.custom,
        records: &out.records,
        vkey: env.zone.cfg.vkey_constant,
        joint: w.input.joint.as_ref(),
    }
}

/// A zone's update and call as the other zone's statement hashes them.
fn partner_post(p: &Post) -> PartnerPost {
    PartnerPost {
        rollup_id: p.rollup_id,
        pre_root: p.pre_root,
        post_root: p.post_root,
        custom: p.custom.encode(),
        records: p.records.concat(),
        last: p.custom.last,
    }
}

/// Builds the joint post at batch time `t` that `courier`, either zone's sequencer, sends:
/// one entry with both zones' root updates and withdraw calls, call data `list`, and one
/// proof for each zone. Each zone's batch first runs with the partner's part unset, since the
/// transition reads only the list and the sender. Each part then gets the other zone's update
/// and call, its sequencer publishes the part's batch data, then signs its public inputs
/// hash, and its batch is proved.
pub fn joint_post(
    mut parts: [JointPart<'_>; 2],
    list: Vec<u8>,
    courier: Address,
    t: u64,
) -> Result<JointPost> {
    let mut built = Vec::with_capacity(2);
    for part in &mut parts {
        part.sequencer.follower.sync()?;
        let state = part.sequencer.follower.state();
        let included = Included {
            halves: part.halves.iter().map(|h| h.bytes.clone()).collect(),
            ..Default::default()
        };
        let mut input = state.batch_input(t, courier.0.0, included);
        input.joint = Some(transition_joint(list.clone()));
        built.push(witness_of(part.env, state, input)?);
    }
    let partners = [1, 0].map(|k| {
        let (w, out) = &built[k];
        partner_post(&post_of(parts[k].env, w, out))
    });
    let mut rollups = Vec::with_capacity(2);
    let mut entries = Vec::with_capacity(2);
    for ((part, (mut w, out)), partner) in parts.iter().zip(built).zip(partners) {
        let joint = w.input.joint.as_mut().expect("set above");
        joint.partner = partner;
        let post = post_of(part.env, &w, &out);
        let pih = post.public_inputs_hash();
        entries.push(post.entry());
        follow::publish(
            &part.env.board,
            out.post_root,
            Publisher::Sequencer,
            Candidate {
                batch_time: t,
                data: w.input.included.clone(),
            },
        );
        let signature = sig::sign(&part.sequencer.key, &pih, &[0; 32]);
        w.input.joint.as_mut().expect("set above").signature = signature;
        let receipts: Vec<Receipt> = part
            .halves
            .iter()
            .filter_map(|h| h.receipt.clone())
            .collect();
        let seal = part.prover.prove_batch(&w, &pih, &receipts)?;
        // The courier sends the post in a block at `t`, the time the contract checks.
        let adapter = part.sequencer.follower.state().adapter_at(t);
        rollups.push((w.rollup_id, adapter, seal));
    }
    if entries[0].abi_encode() != entries[1].abi_encode() {
        return Err(Error::JointEntryMismatch);
    }
    Ok(JointPost {
        courier,
        batch_time: t,
        post: eez_post(&entries[0], rollups, list, t)?,
        env: parts[0].env.clone(),
    })
}
