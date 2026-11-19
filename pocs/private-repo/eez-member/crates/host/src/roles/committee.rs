//! A committee party (SPEC 2.3): it holds two of each member's three seeds, signs enrolments
//! and updates, approves actions, and approves and serves the regulator's grants. Party 1
//! is the regulator.
use super::{
    Env,
    Lei,
};
use crate::{
    chain::PolicyContract,
    error::{
        Error,
        Result,
    },
    follow::{
        self,
        Candidate,
        Follower,
        Publisher,
    },
};
use alloy::{
    primitives::{
        Address,
        Bytes,
        U256,
        keccak256,
    },
    rpc::types::TransactionRequest,
    sol_types::SolValue,
};
use k256::{
    ProjectivePoint,
    Scalar,
    schnorr::SigningKey,
};
use std::collections::{
    BTreeMap,
    BTreeSet,
};
use zone_core::{
    Hash,
    ZoneHasher,
    crypto::{
        aead,
        daykey::{
            self,
            Point33,
        },
        sig::{
            self,
            Sig,
        },
    },
    model::{
        config::SECONDS_PER_DAY,
        update::{
            Kind,
            Update,
            member_key,
        },
    },
    primitives::hash::Tag,
};

/// A committee signature on an update: `u8(party) ‖ signature`.
pub type CommitteeSig = [u8; 65];

/// The day keys of one seed `y` of a member, signed by the party that computed them.
#[derive(Clone)]
pub struct PointList {
    pub ak: Hash,
    pub d_root: Hash,
    pub y: u8,
    pub entity: Lei,
    pub points: Vec<Point33>,
    pub signer_party: u8,
    pub sig: Sig,
}

fn points_digest(
    zh: &ZoneHasher,
    ak: &Hash,
    d_root: &Hash,
    y: u8,
    entity: &Lei,
    points: &[Point33],
) -> Hash {
    zh.hash(Tag::Points, &[ak, d_root, &[y], entity, &points.concat()])
}

/// Seeds from a member (4.5, 5.6): the two seeds other than `s_x`, with the member's
/// signature by `ak` over its Add member update.
#[derive(Clone)]
pub struct Seeds {
    pub ak: Hash,
    pub d_root: Hash,
    pub entity: Lei,
    pub seeds: [(u8, Hash); 2],
    pub add_sig: Sig,
}

/// The day keys of a member that a committee party sends to members and asset agents (5.6).
#[derive(Clone)]
pub struct DayKeys {
    pub ak: Hash,
    pub dpks: Vec<Point33>,
    /// The sending party, which only its own `Committee::day_keys` sets.
    pub(super) from: u8,
}

/// Two seeds with their labels.
type SeedPair = [(u8, Hash); 2];

/// What this party knows of one enrolment `(ak, D)`. The first seeds and the first list from
/// each signer win and are never overwritten: a committee party that replays the member's
/// signature with junk seeds first blocks the enrolment, as withholding would (SPEC 3.4), and
/// cannot make it apply with seeds that do not give `D`.
struct Record {
    entity: Lei,
    seeds: SeedPair,
    /// Verified point lists by `(seed label, signing party)`.
    lists: BTreeMap<(u8, u8), Vec<Point33>>,
}

/// The canonical Add member update of `(ak, D)`, without signatures (4.6).
fn add_member(zh: &ZoneHasher, ak: &Hash, d_root: &Hash) -> Update {
    Update {
        kind: Kind::AddMember,
        key: member_key(zh, ak),
        version: 0,
        payload: [*ak, *d_root].concat(),
        sigs: vec![],
    }
}

/// A grant (4.15): the member-days of `entity` from day `first` to day `last`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub n: u32,
    pub entity: Lei,
    pub first: u32,
    pub last: u32,
}

/// What a grant message says: a grant, or the end of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantMessage {
    Grant,
    End,
}

impl GrantMessage {
    fn tag_byte(self) -> u8 {
        match self {
            Self::Grant => 0,
            Self::End => 1,
        }
    }
}

impl Grant {
    pub fn digest(&self, zh: &ZoneHasher, message: GrantMessage) -> Hash {
        zh.hash(
            Tag::Grant,
            &[
                &[message.tag_byte()],
                &self.n.to_be_bytes(),
                &self.entity,
                &self.first.to_be_bytes(),
                &self.last.to_be_bytes(),
            ],
        )
    }
}

/// A grant this party approved, with the regulator's signature and its own: the grant log.
pub struct ApprovedGrant {
    pub grant: Grant,
    pub regulator_sig: Sig,
    pub approval_sig: Sig,
}

/// A key share this party released under grant `grant` for `ak` on `day`.
pub struct Release {
    pub grant: u32,
    pub ak: Hash,
    pub day: u32,
}

/// `r_1(d)` of one `ak` on `day` under grant `n`, which the approving party sends the
/// regulator.
#[derive(Clone, Copy)]
pub struct KeyShare {
    pub ak: Hash,
    pub day: u32,
    pub n: u32,
    pub r1: Scalar,
}

pub struct Committee {
    pub party: u8,
    sk: SigningKey,
    pub account: Address,
    /// The stub of the customer check of 4.5: the `(entity, ak)` pairs this party checked.
    pub customers: BTreeSet<(Lei, Hash)>,
    book: BTreeMap<(Hash, Hash), Record>,
    /// The `D` this party signed an Add member update for, by `ak`.
    signed: BTreeMap<Hash, Hash>,
    /// The `(ak, D)` whose lists this party sent again once the enrolment applied.
    resent: BTreeSet<(Hash, Hash)>,
    pub grants: Vec<ApprovedGrant>,
    /// Each grant ended, with the regulator's End signature: the rest of the grant log.
    pub ended: BTreeMap<u32, (Grant, Sig)>,
    /// The regulator's own grants by number, and whether each is live.
    requested: BTreeMap<u32, (Grant, bool)>,
    pub released: Vec<Release>,
    pub follower: Follower,
}

impl Committee {
    pub fn new(env: &Env, party: u8) -> Result<Self> {
        Ok(Self {
            party,
            sk: SigningKey::from_bytes(&[env.zone.program.committee_seed + party; 32])?,
            account: env.zone.deployment.approvals[party as usize - 1],
            customers: BTreeSet::new(),
            book: BTreeMap::new(),
            signed: BTreeMap::new(),
            resent: BTreeSet::new(),
            grants: vec![],
            ended: BTreeMap::new(),
            requested: BTreeMap::new(),
            released: vec![],
            follower: env.follower()?,
        })
    }

    pub fn key(&self) -> Hash {
        sig::public(&self.sk)
    }

    /// Serves batch data it holds for the post that commits `root` (SPEC 5.6).
    pub fn serve(&self, env: &Env, root: Hash, candidate: Candidate) {
        follow::publish(
            &env.board,
            root,
            Publisher::Committee(self.party),
            candidate,
        );
    }

    /// This party's signed point list of seed `y`.
    fn list(
        &self,
        zh: &ZoneHasher,
        key: &(Hash, Hash),
        entity: &Lei,
        y: u8,
        points: Vec<Point33>,
    ) -> PointList {
        let (ak, d_root) = *key;
        let sig = sig::sign(
            &self.sk,
            &points_digest(zh, &ak, &d_root, y, entity, &points),
            &[0; 32],
        );
        PointList {
            ak,
            d_root,
            y,
            entity: *entity,
            points,
            signer_party: self.party,
            sig,
        }
    }

    /// Seeds from a member (4.5): kept only for a customer `(entity, ak)` and under a
    /// signature by `ak` over the Add member update of `(ak, D)`. Returns this party's signed
    /// point lists of the two seeds, for the other two parties. The same seeds again get the
    /// same lists; other seeds for an `(ak, D)` this party holds get none.
    pub fn receive_seeds(&mut self, env: &Env, s: &Seeds) -> Result<Vec<PointList>> {
        let zh = env.zh();
        let p = &env.zone.cfg.leg.params;
        let [(y0, _), (y1, _)] = s.seeds;
        let labels_ok = y0 != y1
            && [y0, y1]
                .iter()
                .all(|y| (1..=3).contains(y) && *y != self.party);
        if !labels_ok {
            return Err(Error::SeedLabels);
        }
        if !self.customers.contains(&(s.entity, s.ak)) {
            return Err(Error::NotACustomer);
        }
        let digest = add_member(&zh, &s.ak, &s.d_root).digest(&zh);
        if !sig::verify(&s.ak, &digest, &s.add_sig) {
            return Err(Error::BadSeedsSignature);
        }
        let key = (s.ak, s.d_root);
        let mut seeds = s.seeds;
        seeds.sort_by_key(|(y, _)| *y);
        let record = self.book.entry(key).or_insert_with(|| Record {
            entity: s.entity,
            seeds,
            lists: BTreeMap::new(),
        });
        if record.entity != s.entity {
            return Err(Error::NotACustomer);
        }
        if record.seeds != seeds {
            return Err(Error::OtherSeedsHeld);
        }
        let entity = record.entity;
        let lists: Vec<PointList> = seeds
            .iter()
            .map(|(y, seed)| {
                let points = daykey::seed_points(&zh, seed, p.d0, p.days);
                self.list(&zh, &key, &entity, *y, points)
            })
            .collect();
        for l in &lists {
            self.insert_list(&key, l.y, l.signer_party, l.points.clone());
        }
        Ok(lists)
    }

    fn insert_list(
        &mut self,
        key: &(Hash, Hash),
        y: u8,
        signer: u8,
        points: Vec<Point33>,
    ) {
        if let Some(record) = self.book.get_mut(key) {
            record.lists.entry((y, signer)).or_insert(points);
        }
    }

    /// Another party's point list: kept only when its signer holds the seed, it has one point
    /// per day, its signature verifies under the signer's committee key, and this party has
    /// seeds of the same `(ak, D, entity)`. Anything else is dropped with an error.
    pub fn receive_list(&mut self, env: &Env, list: &PointList) -> Result<()> {
        let zh = env.zh();
        let p = &env.zone.cfg.leg.params;
        let signer = list.signer_party;
        let key = (list.ak, list.d_root);
        let shape_ok = (1..=3).contains(&signer)
            && (1..=3).contains(&list.y)
            && signer != list.y
            && list.points.len() == p.days as usize;
        let digest = points_digest(
            &zh,
            &list.ak,
            &list.d_root,
            list.y,
            &list.entity,
            &list.points,
        );
        let signed = shape_ok
            && sig::verify(
                &env.zone.cfg.committee[signer as usize - 1],
                &digest,
                &list.sig,
            );
        let known = self.book.get(&key).is_some_and(|r| r.entity == list.entity);
        if !signed || !known {
            return Err(Error::PointListsRejected(list.y));
        }
        self.insert_list(&key, list.y, signer, list.points.clone());
        Ok(())
    }

    /// The seeds and day keys of `(ak, D)` that give `D`. Strict, the check of 4.5: both
    /// holders of each seed sent equal lists. Otherwise, for an enrolment the registry holds:
    /// this party's own two lists and a received list of the third seed. A sum that is the
    /// identity point gives no day key.
    fn solve(
        &self,
        env: &Env,
        key: &(Hash, Hash),
        strict: bool,
    ) -> Option<(SeedPair, Vec<Point33>)> {
        let zh = env.zh();
        let p = &env.zone.cfg.leg.params;
        let record = self.book.get(key)?;
        let slot = |y: u8, signer: u8| record.lists.get(&(y, signer));
        let x = self.party;
        let others: Vec<u8> = (1..=3).filter(|q| *q != x).collect();
        let (a, b) = (others[0], others[1]);
        let own: Vec<(u8, Vec<Point33>)> = record
            .seeds
            .iter()
            .map(|(y, seed)| (*y, daykey::seed_points(&zh, seed, p.d0, p.days)))
            .collect();
        // The other holder of a seed this party holds is the party that is neither.
        if strict && !own.iter().all(|(y, pts)| slot(*y, 6 - x - y) == Some(pts)) {
            return None;
        }
        let third: Vec<&Vec<Point33>> = if strict {
            slot(x, a)
                .filter(|l| slot(x, b) == Some(l))
                .into_iter()
                .collect()
        } else {
            slot(x, a).into_iter().chain(slot(x, b)).collect()
        };
        for l in third {
            let mut sum = vec![ProjectivePoint::IDENTITY; p.days as usize];
            let mut ok = true;
            for pts in own.iter().map(|(_, pts)| pts).chain([l]) {
                for (s, pt) in sum.iter_mut().zip(pts) {
                    match aead::decompress(pt) {
                        Some(q) => *s += q,
                        None => ok = false,
                    }
                }
            }
            if !ok || sum.contains(&ProjectivePoint::IDENTITY) {
                continue;
            }
            let dpks: Vec<Point33> = sum.iter().map(daykey::compress).collect();
            if daykey::root(&zh, env.first_day(), &dpks) == key.1 {
                return Some((record.seeds, dpks));
            }
        }
        None
    }

    /// Signs an update other than Add member (4.6).
    pub fn sign(&self, env: &Env, u: &Update) -> Result<CommitteeSig> {
        if u.kind == Kind::AddMember {
            return Err(Error::NotAnEnrolment);
        }
        Ok(self.sign_digest(&u.digest(&env.zh())))
    }

    fn sign_digest(&self, digest: &Hash) -> CommitteeSig {
        let mut s = [0u8; 65];
        s[0] = self.party;
        s[1..].copy_from_slice(&sig::sign(&self.sk, digest, &[0; 32]));
        s
    }

    /// Signs the Add member update of `(ak, D)` after the check of 4.5, once per `ak`.
    pub fn sign_enrolment(
        &mut self,
        env: &Env,
        ak: &Hash,
        d_root: &Hash,
    ) -> Result<CommitteeSig> {
        if self.signed.get(ak).is_some_and(|d| d != d_root) {
            return Err(Error::EnrolmentSignedForOtherRoot);
        }
        self.solve(env, &(*ak, *d_root), true)
            .ok_or(Error::EnrolmentNotChecked)?;
        self.signed.insert(*ak, *d_root);
        Ok(self.sign_digest(&add_member(&env.zh(), ak, d_root).digest(&env.zh())))
    }

    /// The `D` the registry holds for `ak`, by this party's follower.
    fn applied(&self, ak: &Hash) -> Option<Hash> {
        self.follower
            .state()
            .ledger
            .registry
            .members
            .get(ak)
            .copied()
    }

    /// Once an enrolment applies, this party's lists of it again, for the other two parties:
    /// a party whose seeds came after the lists still gets the third list (5.6).
    pub fn resend_lists(&mut self, env: &Env) -> Result<Vec<PointList>> {
        self.follower.sync()?;
        let zh = env.zh();
        let p = &env.zone.cfg.leg.params;
        let mut out = vec![];
        let keys: Vec<(Hash, Hash)> = self.book.keys().copied().collect();
        for key in keys {
            if self.applied(&key.0) != Some(key.1) || !self.resent.insert(key) {
                continue;
            }
            let record = &self.book[&key];
            for (y, seed) in &record.seeds {
                let points = daykey::seed_points(&zh, seed, p.d0, p.days);
                out.push(self.list(&zh, &key, &record.entity, *y, points));
            }
        }
        Ok(out)
    }

    /// The seeds and day keys of the enrolment of `ak` the registry holds.
    fn enrolled(&self, env: &Env, ak: &Hash) -> Result<(SeedPair, Vec<Point33>)> {
        let d_root = self.applied(ak).ok_or(Error::NotEnrolled)?;
        self.solve(env, &(*ak, d_root), false)
            .ok_or(Error::DayKeyRootMismatch)
    }

    /// The day keys of every enrolment the registry holds, for members and asset agents.
    pub fn day_keys(&mut self, env: &Env) -> Result<Vec<DayKeys>> {
        self.follower.sync()?;
        let aks: BTreeSet<Hash> = self.book.keys().map(|(ak, _)| *ak).collect();
        Ok(aks
            .iter()
            .filter_map(|ak| {
                self.enrolled(env, ak).ok().map(|(_, dpks)| DayKeys {
                    ak: *ak,
                    dpks,
                    from: self.party,
                })
            })
            .collect())
    }

    /// Approval call of an action (4.14).
    pub fn approve(
        &self,
        env: &Env,
        action: u8,
        params: Vec<u8>,
    ) -> Result<TransactionRequest> {
        let policy = PolicyContract::new(env.zone.deployment.policy, &env.chain.provider);
        let counter = env.chain.block_on(policy.actionCounter().call())?;
        let adapter = env.chain.block_on(policy.currentAdapter().call())?;
        Ok(policy
            .approve(action, params.into(), counter, adapter)
            .from(self.account)
            .into_transaction_request())
    }

    /// The halt duty of 5.6, decided from the chain and this party's follower alone. When the
    /// batch data of a post has not reached this party (no candidate rebuilds to its root) by
    /// `skew` after the post's block, it approves a halt that names the post's root
    /// ([`data_halt`]). While a halt that names a root is live and no post waits for this
    /// party, it approves the resume, whether or not it approved the halt. It sends again
    /// whenever its approval of that action at the current counter and adapter is not stored,
    /// and leaves a halt with any other `params` alone. `now` is this party's clock. Returns
    /// the approval to send.
    ///
    /// A party runs it only once the batch data it keeps is loaded, or it approves halts for
    /// posts it holds; the demo's board is shared, so this cannot happen here.
    pub fn halt_duty(
        &mut self,
        env: &Env,
        now: u64,
    ) -> Result<Option<TransactionRequest>> {
        let waiting = match self.follower.sync() {
            Ok(()) => None,
            Err(Error::BatchDataMissing { root, block_time }) => Some((root, block_time)),
            Err(e) => return Err(e),
        };
        let chain = &env.chain;
        let policy = PolicyContract::new(env.zone.deployment.policy, &chain.provider);
        let halted = chain.block_on(policy.halted().call())?;
        let skew = env.zone.cfg.leg.params.skew;
        // With nothing waiting the follower is at the head, so its live halt is the chain's.
        let live = self.follower.state().halt_params.as_deref();
        let (action, params) = match waiting {
            Some((root, t)) if !halted && now >= t + skew => (0u8, data_halt(&root)),
            None if halted && live.is_some_and(is_data_halt) => {
                (1, live.unwrap_or_default().to_vec())
            }
            _ => return Ok(None),
        };
        let counter = chain.block_on(policy.actionCounter().call())?;
        let adapter = chain.block_on(policy.currentAdapter().call())?;
        // `abi.encode(action, params, counter, adapter)`; a `uint8` encodes as a padded word.
        let key = (
            U256::from(action),
            Bytes::from(params.clone()),
            counter,
            adapter,
        );
        let key = keccak256(key.abi_encode_params());
        if chain.block_on(policy.firstApproval(key).call())? == self.account {
            return Ok(None);
        }
        Ok(Some(
            policy
                .approve(action, params.into(), counter, adapter)
                .from(self.account)
                .into_transaction_request(),
        ))
    }

    /// The regulator's grant request (4.15).
    pub fn request_grant(&mut self, env: &Env, grant: Grant) -> Result<Sig> {
        if self.requested.contains_key(&grant.n) {
            return Err(Error::GrantNumberUsed(grant.n));
        }
        self.requested.insert(grant.n, (grant, true));
        Ok(sig::sign(
            &self.sk,
            &grant.digest(&env.zh(), GrantMessage::Grant),
            &[0; 32],
        ))
    }

    /// The regulator ends its grant `n` (4.15): no share of it counts after this.
    pub fn end_grant(&mut self, env: &Env, n: u32) -> Result<(Grant, Sig)> {
        let (grant, live) = self.requested.get_mut(&n).ok_or(Error::NoSuchGrant(n))?;
        *live = false;
        let digest = grant.digest(&env.zh(), GrantMessage::End);
        Ok((*grant, sig::sign(&self.sk, &digest, &[0; 32])))
    }

    /// The regulator's End of grant `grant.n`: kept in the grant log with the grant it ends,
    /// and nothing of `n` is released after it. It must name the grant this party approved
    /// as `n`, if any; it also uses `n` up when this party never approved it.
    pub fn receive_end(
        &mut self,
        env: &Env,
        grant: Grant,
        regulator_sig: &Sig,
    ) -> Result<()> {
        let digest = grant.digest(&env.zh(), GrantMessage::End);
        if !sig::verify(&env.zone.cfg.committee[0], &digest, regulator_sig) {
            return Err(Error::BadGrantSignature);
        }
        if self
            .grants
            .iter()
            .any(|g| g.grant.n == grant.n && g.grant != grant)
        {
            return Err(Error::EndOfOtherGrant(grant.n));
        }
        self.ended.insert(grant.n, (grant, *regulator_sig));
        Ok(())
    }

    /// A second party approves a grant the regulator signed.
    pub fn approve_grant(
        &mut self,
        env: &Env,
        grant: Grant,
        regulator_sig: &Sig,
    ) -> Result<Sig> {
        // A second committee party approves it (4.15).
        if self.party == 1 {
            return Err(Error::RegulatorApproval);
        }
        let digest = grant.digest(&env.zh(), GrantMessage::Grant);
        if !sig::verify(&env.zone.cfg.committee[0], &digest, regulator_sig) {
            return Err(Error::BadGrantSignature);
        }
        if self.ended.contains_key(&grant.n) {
            return Err(Error::GrantNumberUsed(grant.n));
        }
        if let Some(g) = self.grants.iter().find(|g| g.grant.n == grant.n) {
            // The same grant again gets the same approval.
            if g.grant == grant && g.regulator_sig == *regulator_sig {
                return Ok(g.approval_sig);
            }
            return Err(Error::GrantNumberUsed(grant.n));
        }
        // An approver sees only its own log, so a new number must be above all of it (4.15).
        let last = self
            .grants
            .iter()
            .map(|g| g.grant.n)
            .chain(self.ended.keys().copied())
            .max();
        if last.is_some_and(|last| grant.n <= last) {
            return Err(Error::GrantNumberUsed(grant.n));
        }
        let approval_sig = sig::sign(&self.sk, &digest, &[0; 32]);
        self.grants.push(ApprovedGrant {
            grant,
            regulator_sig: *regulator_sig,
            approval_sig,
        });
        Ok(approval_sig)
    }

    /// The `ak`s of `entity` whose enrolment the registry held at the end of day `day`.
    fn enrolled_by_day_end(&self, entity: &Lei, day: u32) -> BTreeSet<Hash> {
        let ledger = &self.follower.state().ledger;
        let day_end = (u64::from(day) + 1) * SECONDS_PER_DAY;
        let Some(n) = ledger.history.iter().rposition(|l| l.batch_time < day_end) else {
            return BTreeSet::new();
        };
        let registry = ledger.registry_at(n as u64);
        self.book
            .iter()
            .filter(|((ak, d), r)| {
                r.entity == *entity && registry.members.get(ak) == Some(d)
            })
            .map(|((ak, _), _)| *ak)
            .collect()
    }

    /// After day `day` ends: `r_1(day)` for each `ak` of the grant's entity. Waits until the
    /// chain shows every batch of the day: head time at least the day's end plus `skew`, so no
    /// post can still carry a batch time in the day (4.15). The head time is read before the
    /// sync, so the follower holds every post up to it. Shares are logged only when all build.
    pub fn release(&mut self, env: &Env, n: u32, day: u32) -> Result<Vec<KeyShare>> {
        let grant = self
            .grants
            .iter()
            .find(|g| g.grant.n == n)
            .ok_or(Error::NoSuchGrant(n))?
            .grant;
        if self.ended.contains_key(&n) {
            return Err(Error::GrantEnded(n));
        }
        if !(grant.first..=grant.last).contains(&day) || !day_over(env, day)? {
            return Err(Error::DayNotReleasable(day));
        }
        self.follower.sync()?;
        let zh = env.zh();
        let mut shares = vec![];
        for ak in self.enrolled_by_day_end(&grant.entity, day) {
            let (seeds, _) = self.enrolled(env, &ak)?;
            let s1 = seeds
                .iter()
                .find(|(y, _)| *y == 1)
                .ok_or(Error::MissingSeed)?
                .1;
            shares.push(KeyShare {
                ak,
                day,
                n,
                r1: daykey::share(&zh, &s1, day),
            });
        }
        for s in &shares {
            let logged = self
                .released
                .iter()
                .any(|r| r.grant == n && r.ak == s.ak && r.day == day);
            if !logged {
                self.released.push(Release {
                    grant: n,
                    ak: s.ak,
                    day,
                });
            }
        }
        Ok(shares)
    }

    /// The regulator's day secrets on `day` under its live grant `n`, from the released shares
    /// and its own two seeds, each checked against `dpk(d)`. Every `ak` of the grant's entity
    /// enrolled by the day's end needs a share.
    pub fn day_keys_of(
        &mut self,
        env: &Env,
        n: u32,
        day: u32,
        shares: &[KeyShare],
    ) -> Result<BTreeMap<Hash, Scalar>> {
        let &(grant, live) = self.requested.get(&n).ok_or(Error::NoSuchGrant(n))?;
        if !live {
            return Err(Error::GrantEnded(n));
        }
        if !(grant.first..=grant.last).contains(&day) || !day_over(env, day)? {
            return Err(Error::DayNotReleasable(day));
        }
        let entity = &grant.entity;
        self.follower.sync()?;
        let mut out = BTreeMap::new();
        for ak in self.enrolled_by_day_end(entity, day) {
            let share = shares
                .iter()
                .find(|s| s.ak == ak && s.day == day && s.n == n)
                .ok_or(Error::MissingShare)?;
            out.insert(ak, self.day_key(env, share)?);
        }
        Ok(out)
    }

    /// The regulator's day secret from a released share and its own two seeds; checked
    /// against `dpk(d)` before use.
    pub fn day_key(&self, env: &Env, share: &KeyShare) -> Result<Scalar> {
        let zh = env.zh();
        let (seeds, dpks) = self.enrolled(env, &share.ak)?;
        let dpk = share
            .day
            .checked_sub(env.first_day())
            .and_then(|i| dpks.get(i as usize))
            .ok_or(Error::DayNotReleasable(share.day))?;
        let mut dsk = share.r1;
        for (_, seed) in &seeds {
            dsk += daykey::share(&zh, seed, share.day);
        }
        let point = ProjectivePoint::GENERATOR * dsk;
        if point == ProjectivePoint::IDENTITY || daykey::compress(&point) != *dpk {
            return Err(Error::DayKeyMismatch);
        }
        Ok(dsk)
    }

    /// The day key `dpk(day)` of an enrolled `ak`.
    pub fn dpk(&self, env: &Env, ak: &Hash, day: u32) -> Result<Point33> {
        let (_, dpks) = self.enrolled(env, ak)?;
        day.checked_sub(env.first_day())
            .and_then(|i| dpks.get(i as usize).copied())
            .ok_or(Error::DayNotReleasable(day))
    }
}

/// The `params` of a halt for the missing batch data of the post that commits `root`:
/// `u8(0) ‖ root`. No manual halt uses this form, so the halt duty resumes only these.
pub fn data_halt(root: &Hash) -> Vec<u8> {
    [&[0u8][..], root].concat()
}

fn is_data_halt(params: &[u8]) -> bool {
    params.len() == 33 && params[0] == 0
}

/// Whether the chain head is at least `skew` past the end of `day`, so no post can still carry
/// a batch time in it (4.15).
fn day_over(env: &Env, day: u32) -> Result<bool> {
    let skew = env.zone.cfg.leg.params.skew;
    Ok(env.chain.now()? >= (u64::from(day) + 1) * SECONDS_PER_DAY + skew)
}
