//! Two zones on one chain: zone A deploys a new EEZ, and zone B registers with it. Each zone
//! settles on its own, and neither accepts the other's legs or batch witnesses (SPEC 3, a
//! replay in another zone). Needs `forge` and `anvil`.
use alloy::sol_types::SolValue;
use host::{
    Error,
    adapters::NoRule,
    chain::Verifier,
    prove::{
        self,
        Mode,
    },
    roles,
    scenario::{
        Scenario,
        Swapped,
    },
    zone,
};
use std::sync::{
    Mutex,
    PoisonError,
};
use zone_core::{
    Invalid,
    statement::{
        batch::Included,
        leg,
    },
};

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

/// Zone A, then zone B registered with zone A's EEZ, on one anvil.
fn two_zones() -> (Scenario, Scenario) {
    let _forge = FORGE.lock().unwrap_or_else(PoisonError::into_inner);
    let mut a =
        Scenario::deploy(Mode::Native, Verifier::Mock).expect("zone A deployment");
    let b = a.join(&zone::B, Verifier::Mock).expect("zone B deployment");
    (a, b)
}

/// Registration and the issues: Alice holds 1,000,000 GBP and Bob 1,000,000 EUR.
fn issued(s: &mut Scenario) {
    s.register_assets_and_members().expect("assets and members");
    s.list_owners_and_rules().expect("owners and rules");
    s.issue().expect("issue");
}

/// Both zones issued, one after the other, on the clock they share. An empty batch in each
/// then gives both zones a recent leaf to anchor to, at the same history index.
fn both_issued() -> (Scenario, Scenario) {
    let (mut a, mut b) = two_zones();
    issued(&mut a);
    issued(&mut b);
    a.post_next().expect("an empty zone A batch");
    b.post_next().expect("an empty zone B batch");
    (a, b)
}

fn balances(s: &Swapped) -> (u128, u128, u128, u128) {
    (s.alice_gbp, s.alice_eur, s.bob_gbp, s.bob_eur)
}

#[test]
fn two_zones_register_with_one_eez_and_settle_on_their_own() {
    on_large_stack(|| {
        let (mut a, mut b) = two_zones();
        // One member seed byte gives other day-key seeds, and so other keys and salts, in
        // each zone: two zone A parties hold no zone B seed of Alice.
        assert_ne!(a.alice.seeds_for(1), b.alice.seeds_for(1));
        assert_ne!(
            a.alice.dpks.accepted[&a.alice.ak],
            b.alice.dpks.accepted[&b.alice.ak]
        );
        let (dep_a, dep_b) = (a.env.zone.deployment, b.env.zone.deployment);
        assert_eq!((a.rollup_id(), b.rollup_id()), (1, 2));
        assert_eq!(dep_a.eez, dep_b.eez);
        assert_eq!(dep_a.policy.0.0, deploy::A.policy);
        assert_eq!(dep_b.policy.0.0, deploy::B.policy);
        assert_ne!(dep_a.approvals, dep_b.approvals);
        assert_ne!(a.env.zone.cfg.leg_key, b.env.zone.cfg.leg_key);
        // A member's check of its partner's deployment before a cross-zone leg.
        roles::check_partner(&a.env).expect("zone B is zone A's partner");
        roles::check_partner(&b.env).expect("zone A is zone B's partner");
        let mut wrong = a.env.clone();
        wrong.zone.cfg.partner.policy = dep_a.token.0.0;
        assert!(matches!(
            roles::check_partner(&wrong),
            Err(Error::PartnerDeploymentMismatch)
        ));
        // A creation transaction other than the one that made the partner's policy contract.
        let mut wrong = a.env.clone();
        let partner = wrong.partner.as_mut().expect("zone B is zone A's partner");
        partner.deployment.created[2] = partner.deployment.created[1];
        assert!(matches!(
            roles::check_partner(&wrong),
            Err(Error::PartnerDeploymentMismatch)
        ));

        issued(&mut a);
        let swap_a = a.swap().expect("zone A swap");
        issued(&mut b);
        let swap_b = b.swap().expect("zone B swap");

        let expected = (900_000, 115_000, 100_000, 885_000);
        assert_eq!(balances(&swap_a), expected);
        assert_eq!(balances(&swap_b), expected);
        // Zone B's batches leave zone A's state as it was.
        let gbp = a.assets.gbp;
        assert_eq!(a.alice.balance(&a.env, &gbp).expect("balance"), 900_000);

        // Once zone B's committee acts on an adapter choice, even of the same adapter, zone A's
        // members refuse zone B: a past choice could have moved its root without a proof.
        let adapter = b.env.zone.deployment.adapter.abi_encode();
        let choice: Vec<_> = b.committee[..2]
            .iter()
            .map(|p| p.approve(&b.env, 2, adapter.clone()).expect("approval"))
            .collect();
        b.env
            .chain
            .mine(b.clock.next_batch(), choice)
            .expect("adapter choice");
        assert!(matches!(
            roles::check_partner(&a.env),
            Err(Error::PartnerDeploymentMismatch)
        ));
    });
}

#[test]
fn zone_a_leg_is_rejected_by_zone_b_leg_and_batch_statements() {
    on_large_stack(|| {
        let (mut a, mut b) = both_issued();
        let now = a.clock.wait(a.params().anchor_age);
        let gbp = a.assets.gbp;
        let to = a.bob.owner_address(&a.env, &gbp);
        let legs = a
            .alice
            .transfer(&a.env, now, &gbp, 10, to)
            .expect("valid transfer");
        // Zone B's hasher puts the registry entries Alice's leg opens under other paths.
        assert!(leg::leg(&a.env.zone.cfg.leg, &legs[0], &mut NoRule).is_ok());
        assert_eq!(
            leg::leg(&b.env.zone.cfg.leg, &legs[0], &mut NoRule),
            Err(Invalid::AssetEntryPathMismatch)
        );

        let proved = a.prover.prove_match(legs).expect("valid legs");
        let included = Included {
            updates: vec![],
            matches: vec![proved.leg_bytes()],
            halves: vec![],
        };
        let t = a.clock.next_batch();
        a.sequencer.follower.sync().expect("sync");
        let state = a.sequencer.follower.state();
        assert!(
            state
                .try_batch(t, deploy::A.sequencer, included.clone())
                .is_ok()
        );
        // Zone B has a history leaf at the leg's anchor number, but not the leg's anchor.
        let t = b.clock.next_batch();
        b.sequencer.follower.sync().expect("sync");
        let state = b.sequencer.follower.state();
        assert!(state.ledger.history.len() as u64 > proved.legs[0].data.anchor.number);
        assert_eq!(
            state
                .try_batch(t, deploy::B.sequencer, included)
                .map(|_| ()),
            Err(Invalid::AnchorHashMismatch)
        );
    });
}

#[test]
fn zone_a_batch_witness_is_rejected_by_zone_b_batch_statement() {
    on_large_stack(|| {
        let (mut a, b) = both_issued();
        let t = a.clock.next_batch();
        a.sequencer.follower.sync().expect("sync");
        let state = a.sequencer.follower.state();
        let (witness, _) = roles::batch_witness(
            &a.env,
            state,
            deploy::A.sequencer,
            t,
            Included::default(),
        )
        .expect("valid batch");

        // Zone B's batch statement rebuilds the zone root from the witness with its own
        // hasher, so zone A's root does not open.
        assert!(prove::replay(&a.env.zone.cfg, &witness).is_ok());
        assert!(matches!(
            prove::replay(&b.env.zone.cfg, &witness),
            Err(Error::PreRootMismatch)
        ));
    });
}
