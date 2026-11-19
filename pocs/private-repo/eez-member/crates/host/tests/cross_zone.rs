//! A cross-zone deal on chain (README, "Cross-zone extension"): Alice pays Bob GBP in zone A
//! and Bob pays Alice EUR in zone B, both legs in one joint post. The post settles both zones
//! or neither, and a withheld post leaves each zone free to post on its own. Needs `forge` and
//! `anvil`.
use alloy::{
    providers::ext::DebugApi,
    rpc::types::trace::geth::{
        CallConfig,
        GethDebugTracingOptions,
    },
};
use host::{
    Error,
    chain::{
        EEZ,
        Verifier,
    },
    prove::Mode,
    scenario::{
        self,
        Scenario,
        Swapped,
    },
    zone,
};
use std::sync::{
    Mutex,
    PoisonError,
};
use zone_core::Hash;

/// Runs `test` on a thread with a 64 MiB stack; a scenario overflows the 2 MiB of a test
/// thread, and two scenarios (630 kB each) and their deployment can overflow 8 MiB.
fn on_large_stack(test: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(test)
        .expect("test thread");
    if let Err(panic) = thread.join() {
        std::panic::resume_unwind(panic);
    }
}

/// `forge script --broadcast` writes `contracts/broadcast` and `contracts/cache`, so the
/// tests of this binary deploy one at a time.
static FORGE: Mutex<()> = Mutex::new(());

/// Zone A, then zone B registered with zone A's EEZ, both issued: in each zone Alice holds
/// 1,000,000 GBP and Bob 1,000,000 EUR.
fn both_issued() -> (Scenario, Scenario) {
    let (mut a, mut b) = {
        let _forge = FORGE.lock().unwrap_or_else(PoisonError::into_inner);
        let mut a =
            Scenario::deploy(Mode::Native, Verifier::Mock).expect("zone A deployment");
        let b = a.join(&zone::B, Verifier::Mock).expect("zone B deployment");
        (a, b)
    };
    scenario::issue_in_both(&mut a, &mut b).expect("issue in both zones");
    (a, b)
}

/// The zone's root as EEZ holds it.
fn eez_root(s: &Scenario) -> Hash {
    let chain = &s.env.chain;
    let eez = EEZ::new(s.env.zone.deployment.eez, &chain.provider);
    chain
        .block_on(eez.rollups(s.rollup_id()).call())
        .expect("rollups")
        .root
        .0
}

/// Each party's rebuild of the zone root: the sequencer's, Alice's, Bob's and the
/// regulator's. Each must equal EEZ's.
fn assert_followers_agree(s: &mut Scenario) {
    let on_chain = eez_root(s);
    for follower in [
        &mut s.sequencer.follower,
        &mut s.alice.follower,
        &mut s.bob.follower,
        &mut s.committee[0].follower,
    ] {
        follower.sync().expect("sync");
        assert_eq!(follower.state().zone_root(), on_chain);
    }
}

fn balances(s: &Swapped) -> (u128, u128, u128, u128) {
    (s.alice_gbp, s.alice_eur, s.bob_gbp, s.bob_eur)
}

#[test]
fn cross_zone_deal_settles_in_both_zones_in_one_post() {
    on_large_stack(|| {
        let (mut a, mut b) = both_issued();
        let before = (eez_root(&a), eez_root(&b));
        let [in_a, in_b] = scenario::cross_zone_swap(&mut a, &mut b).expect("joint post");
        assert_eq!(in_a.batch_time, in_b.batch_time, "one t for both zones");
        // Zone A holds the GBP leg, zone B the EUR leg.
        assert_eq!(balances(&in_a), (900_000, 0, 100_000, 1_000_000));
        assert_eq!(balances(&in_b), (1_000_000, 115_000, 0, 885_000));
        assert_ne!(eez_root(&a), before.0);
        assert_ne!(eez_root(&b), before.1);
        for s in [&mut a, &mut b] {
            assert_followers_agree(s);
            let last = s.sequencer.follower.state().ledger.history.last().copied();
            assert_eq!(last.map(|l| l.batch_time), Some(in_a.batch_time));
        }
        // Each zone posts on its own after the joint post, and every party follows.
        for s in [&mut a, &mut b] {
            s.post_next().expect("a solo batch after the joint post");
            assert_followers_agree(s);
        }
    });
}

#[test]
fn a_courier_that_sends_the_post_itself_cannot_withhold_batch_data() {
    on_large_stack(|| {
        let (mut a, mut b) = both_issued();
        let post = scenario::cross_zone_post(&mut a, &mut b).expect("joint post");
        // The courier sends `post` on its own, without `JointPost::send`.
        let chain = &a.env.chain;
        let tx = EEZ::new(a.env.zone.deployment.eez, &chain.provider)
            .postAndVerifyBatch(post.post)
            .from(post.courier)
            .into_transaction_request();
        chain
            .mine(post.batch_time, vec![tx])
            .expect("the post lands");
        assert_followers_agree(&mut a);
        assert_followers_agree(&mut b);
    });
}

#[test]
fn joint_post_with_a_bad_zone_b_proof_lands_in_neither_zone() {
    on_large_stack(|| {
        let (mut a, mut b) = both_issued();
        let before = (eez_root(&a), eez_root(&b));
        let mut post = scenario::cross_zone_post(&mut a, &mut b).expect("joint post");
        let adapter_b = b.env.zone.deployment.adapter;
        let k = post
            .post
            .proofSystems
            .iter()
            .position(|p| *p == adapter_b)
            .expect("zone B's adapter in the post");
        let mut seal = post.post.proofs[k].to_vec();
        *seal.last_mut().expect("a nonempty seal") ^= 1;
        post.post.proofs[k] = seal.into();
        let Err(Error::Reverted(tx)) = post.send() else {
            panic!("the joint post reverts");
        };
        // EEZ reverts with `InvalidProof()`, which the call tracer returns.
        let chain = &a.env.chain;
        let options = GethDebugTracingOptions::call_tracer(CallConfig::default());
        let frame = chain
            .block_on(chain.provider.debug_trace_transaction(tx, options))
            .expect("trace")
            .try_into_call_frame()
            .expect("a call frame");
        let selector = frame.output.as_ref().and_then(|o| o.get(..4));
        assert_eq!(selector, Some(&[0x09, 0xbd, 0xe3, 0x39][..]));
        assert_eq!(eez_root(&a), before.0, "zone A's root did not move");
        assert_eq!(eez_root(&b), before.1, "zone B's root did not move");
        let gbp = a.assets.gbp;
        assert_eq!(a.alice.balance(&a.env, &gbp).expect("balance"), 1_000_000);
        assert_followers_agree(&mut a);
        assert_followers_agree(&mut b);
    });
}

#[test]
fn withheld_joint_post_leaves_both_zones_posting_from_the_same_root() {
    on_large_stack(|| {
        let (mut a, mut b) = both_issued();
        let post = scenario::cross_zone_post(&mut a, &mut b).expect("joint post");
        drop(post);
        for s in [&mut a, &mut b] {
            let before = eez_root(s);
            s.post_next().expect("the next solo batch");
            assert_ne!(eez_root(s), before);
            assert_followers_agree(s);
            let roots = &s.sequencer.follower.state().roots;
            assert_eq!(roots[roots.len() - 2], before, "posted from the same root");
        }
        let (gbp, eur) = (a.assets.gbp, b.assets.eur);
        assert_eq!(a.alice.balance(&a.env, &gbp).expect("balance"), 1_000_000);
        assert_eq!(b.bob.balance(&b.env, &eur).expect("balance"), 1_000_000);
    });
}

#[test]
fn each_zone_regulator_reads_its_cross_zone_leg() {
    on_large_stack(|| {
        let (mut a, mut b) = both_issued();
        scenario::cross_zone_swap(&mut a, &mut b).expect("joint post");
        let (zone_a, zone_b) = (*a.env.zh().zone_id(), *b.env.zh().zone_id());
        for (s, partner) in [(&mut a, zone_b), (&mut b, zone_a)] {
            let regulator = &mut s.committee[0].follower;
            regulator.sync().expect("sync");
            let halves = regulator
                .state()
                .legs
                .iter()
                .filter(|l| l.partner == Some(partner))
                .count();
            assert_eq!(halves, 1, "the follower keeps the half's partner");
        }
        // Each subject's legs today: the issue to it, and its cross-zone leg, which opens
        // only with the partner its journal names.
        let day = (a.clock.now() / 86_400) as u32;
        let read_a = a.disclose().expect("zone A disclosure");
        assert_eq!(read_a.legs_read, 2, "Alice's legs in zone A");
        let (entity, ak) = (b.bob.entity, b.bob.ak);
        let read_b = b.disclose_of(entity, ak, day).expect("zone B disclosure");
        assert_eq!(read_b.legs_read, 2, "Bob's legs in zone B");
    });
}
