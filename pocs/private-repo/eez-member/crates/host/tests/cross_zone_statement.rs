//! The leg and batch statements of a cross-zone deal (README, "Cross-zone extension"): Alice's
//! swap leg in zone A and Bob's in zone B, each a half of one deal that a joint post lists.
//! These run the statements natively over each zone's sequencer state; the joint post on chain
//! is not built here. Needs `forge` and `anvil`.
use host::{
    adapters::{
        NativeRule,
        Unverified,
    },
    chain::Verifier,
    prove::Mode,
    roles::{
        self,
        Output,
        RuleLeg,
    },
    scenario::{
        self,
        SWAP,
        Scenario,
    },
    zone,
};
use k256::schnorr::SigningKey;
use std::sync::LazyLock;
use zone_core::{
    Hash,
    Invalid,
    crypto::sig,
    model::{
        leg::{
            LegData,
            Terms,
        },
        note,
    },
    primitives::hash::{
        ZoneId,
        zone_id,
    },
    statement::{
        batch::{
            self,
            BatchOutput,
            Included,
            Joint,
            PartnerPost,
            cross::deal,
        },
        binding::{
            self,
            Post,
        },
        leg,
    },
};
use zone_state::Record;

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

/// One zone's side of the deal: its sequencer state at the batch, and its half.
struct Side {
    state: host::follow::ZoneFold,
    rollup_id: u64,
    leg: LegData,
    half: Vec<u8>,
    /// The leg as a zone-tagged leg of this zone would hash it.
    tagged_match_id: Hash,
}

struct Fixture {
    t: u64,
    /// Zone B's leg statement over Alice's zone A witness.
    a_leg_in_b: Result<(), Invalid>,
    a: Side,
    b: Side,
}

fn zone_a() -> ZoneId {
    *deploy::A.leg.zh.zone_id()
}

fn zone_b() -> ZoneId {
    *deploy::B.leg.zh.zone_id()
}

/// Both zones deployed on one chain and issued. Alice pays Bob 100,000 GBP in zone A (leg 0),
/// Bob pays Alice 115,000 EUR in zone B (leg 1), under the swap rule.
static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let mut a =
        Scenario::deploy(Mode::Native, Verifier::Mock).expect("zone A deployment");
    let mut b = a.join(&zone::B, Verifier::Mock).expect("zone B deployment");
    scenario::issue_in_both(&mut a, &mut b).expect("issue in both zones");
    // Both zones share one clock.
    let now = a.clock.wait(a.params().anchor_age);

    let (gbp, eur) = (a.assets.gbp, b.assets.eur);
    let terms = Terms {
        vkeys: [SWAP.vkey().0; 2],
        body: rule_swap::body([
            rule_swap::Payment {
                asset: gbp,
                amount: 100_000,
                to: a.bob.owner(&a.env, &gbp),
            },
            rule_swap::Payment {
                asset: eur,
                amount: 115_000,
                to: b.alice.owner(&b.env, &eur),
            },
        ]),
    };
    let salt = a.alice.salt();
    a.alice.follower.sync().expect("sync");
    b.bob.follower.sync().expect("sync");
    let to_bob = a.bob.owner_address(&a.env, &gbp);
    let to_alice = b.alice.owner_address(&b.env, &eur);
    let w0 = a
        .alice
        .rule_leg(
            &a.env,
            RuleLeg {
                salt,
                terms: terms.clone(),
                index: 0,
                anchor: roles::anchor(a.alice.follower.state(), now).expect("anchor"),
                outputs: vec![Output {
                    asset: gbp,
                    amount: 100_000,
                    to: to_bob,
                }],
                partner: Some(zone_b()),
            },
        )
        .expect("Alice's leg");
    let w1 = b
        .bob
        .rule_leg(
            &b.env,
            RuleLeg {
                salt,
                terms,
                index: 1,
                anchor: roles::anchor(b.bob.follower.state(), now).expect("anchor"),
                outputs: vec![Output {
                    asset: eur,
                    amount: 115_000,
                    to: to_alice,
                }],
                partner: Some(zone_a()),
            },
        )
        .expect("Bob's leg");

    // The swap rule's proof is checked as the leg prover does: the rule holds on its input.
    let rule = || NativeRule {
        vkey: SWAP.vkey(),
        holds: rule_swap::holds,
        private: &[],
    };
    let a_leg_in_b = leg::leg(&b.env.zone.cfg.leg, &w0, &mut rule()).map(|_| ());
    let side = |s: &mut Scenario, w: &leg::witness::LegWitness| {
        let cfg = &s.env.zone.cfg;
        let leg = leg::leg(&cfg.leg, w, &mut rule())
            .expect("the swap rule accepts a cross-zone leg");
        s.sequencer.follower.sync().expect("sync");
        Side {
            state: s.sequencer.follower.state().clone(),
            rollup_id: s.rollup_id(),
            half: leg.journal(w.partner.as_ref()),
            tagged_match_id: note::match_id(&cfg.leg.zh, &w.salt, &w.terms),
            leg,
        }
    };
    let (sa, sb) = (side(&mut a, &w0), side(&mut b, &w1));
    let t = a.clock.next_batch();
    Fixture {
        t,
        a_leg_in_b,
        a: sa,
        b: sb,
    }
});

/// Runs `check` on the fixture, built once on a large stack.
fn with_fixture(check: impl FnOnce(&'static Fixture) + Send + 'static) {
    on_large_stack(move || check(&FIXTURE));
}

/// The deal of both halves: `match_id ‖ zone A ‖ zone B`.
fn the_deal(f: &Fixture) -> Vec<u8> {
    deal(&f.a.leg.match_id, &[zone_a(), zone_b()]).to_vec()
}

fn sequencer_key(secret: u8) -> SigningKey {
    SigningKey::from_bytes(&[secret; 32]).expect("a nonzero scalar")
}

/// A joint post's part for zone `own`: the list, and the other zone's opaque update.
fn joint(own: &Side, list: Vec<u8>) -> Joint {
    let rollup_id = if own.rollup_id == 1 { 2 } else { 1 };
    Joint {
        list,
        partner: PartnerPost {
            rollup_id,
            pre_root: [0x11; 32],
            post_root: [0x12; 32],
            custom: vec![0x13; 88],
            records: vec![0x14; 56],
            last: 0,
        },
        signature: [0; 64],
    }
}

fn input(
    f: &Fixture,
    side: &Side,
    sender: [u8; 20],
    included: Included,
    joint: Option<Joint>,
) -> batch::BatchInput {
    let mut input = side.state.batch_input(f.t, sender, included);
    input.joint = joint;
    input
}

/// Signs `input`'s joint part with `sk` over the public inputs hash of the post it makes.
fn sign(side: &Side, mut input: batch::BatchInput, sk: &SigningKey) -> batch::BatchInput {
    let mut scratch = side.state.ledger.clone();
    let out = batch::apply(
        &side.state.cfg,
        &mut Record::new(&mut scratch),
        &input,
        &mut Unverified,
    )
    .expect("a valid batch");
    let cfg = &side.state.cfg;
    let pih = Post {
        rollup_id: side.rollup_id,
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
    let j = input.joint.as_mut().expect("a joint post");
    j.signature = sig::sign(sk, &pih, &[0; 32]);
    input
}

/// The batch statement over a copy of the zone's state.
fn statement(
    side: &Side,
    input: &batch::BatchInput,
) -> Result<(Hash, BatchOutput), Invalid> {
    let mut scratch = side.state.ledger.clone();
    binding::statement(
        &side.state.cfg,
        &mut Record::new(&mut scratch),
        side.rollup_id,
        input,
        &mut Unverified,
    )
}

fn halves(hs: &[&Vec<u8>]) -> Included {
    Included {
        halves: hs.iter().map(|h| (*h).clone()).collect(),
        ..Default::default()
    }
}

fn rejection(side: &Side, input: batch::BatchInput) -> Invalid {
    statement(side, &input).map(|_| ()).expect_err("rejected")
}

#[test]
fn both_legs_of_a_cross_zone_deal_compute_one_match_id_and_pass_the_swap_rule() {
    with_fixture(|f| {
        assert_eq!(f.a.leg.match_id, f.b.leg.match_id);
        assert_ne!(f.a.leg.match_id, f.a.tagged_match_id);
        assert_ne!(f.b.leg.match_id, f.b.tagged_match_id);
        assert_eq!((f.a.leg.index, f.b.leg.index), (0, 1));
        assert_eq!(f.a.half, [f.a.leg.encode(), zone_b().to_vec()].concat());
        assert_eq!(f.b.half, [f.b.leg.encode(), zone_a().to_vec()].concat());
    });
}

#[test]
fn each_zone_applies_its_half_of_the_listed_deal() {
    with_fixture(|f| {
        // Zone A's sequencer posts; zone B applies the same post as its sequencer's batch.
        for (side, secret) in [(&f.a, 0x5a), (&f.b, 0x5b)] {
            let sender = deploy::A.sequencer;
            let i = input(
                f,
                side,
                sender,
                halves(&[&side.half]),
                Some(joint(side, the_deal(f))),
            );
            let i = sign(side, i, &sequencer_key(secret));
            let (pih, out) = statement(side, &i).expect("the half applies");
            assert_eq!(out.leaf.cm_end - out.leaf.cm_start, 4, "four commitments");
            assert_ne!(pih, [0; 32]);
        }
    });
}

#[test]
fn half_in_a_solo_post_is_rejected() {
    with_fixture(|f| {
        let i = input(f, &f.a, deploy::A.sequencer, halves(&[&f.a.half]), None);
        assert_eq!(rejection(&f.a, i), Invalid::HalfInSoloPost);
    });
}

#[test]
fn half_not_in_the_list_is_rejected() {
    with_fixture(|f| {
        let i = input(
            f,
            &f.a,
            deploy::A.sequencer,
            halves(&[&f.a.half]),
            Some(joint(&f.a, vec![])),
        );
        assert_eq!(rejection(&f.a, i), Invalid::HalfNotListed);
    });
}

#[test]
fn listed_deal_without_its_half_is_rejected() {
    with_fixture(|f| {
        let i = input(
            f,
            &f.a,
            deploy::A.sequencer,
            halves(&[]),
            Some(joint(&f.a, the_deal(f))),
        );
        assert_eq!(rejection(&f.a, i), Invalid::ListedDealNotApplied);
    });
}

#[test]
fn listed_deal_applied_twice_is_rejected() {
    with_fixture(|f| {
        let two = halves(&[&f.a.half, &f.a.half]);
        let i = input(
            f,
            &f.a,
            deploy::A.sequencer,
            two,
            Some(joint(&f.a, the_deal(f))),
        );
        assert_eq!(rejection(&f.a, i), Invalid::ListedDealAppliedTwice);
    });
}

#[test]
fn list_naming_a_third_zone_is_rejected() {
    with_fixture(|f| {
        let third = zone_id(deploy::CHAIN_ID, [0xc; 20]);
        let list = [the_deal(f), deal(&[1; 32], &[zone_a(), third]).to_vec()].concat();
        let i = input(
            f,
            &f.a,
            deploy::A.sequencer,
            halves(&[&f.a.half]),
            Some(joint(&f.a, list)),
        );
        assert_eq!(rejection(&f.a, i), Invalid::ListNamesOtherZone);
    });
}

#[test]
fn repeated_list_item_is_rejected() {
    with_fixture(|f| {
        let list = [the_deal(f), the_deal(f)].concat();
        let i = input(
            f,
            &f.a,
            deploy::A.sequencer,
            halves(&[&f.a.half]),
            Some(joint(&f.a, list)),
        );
        assert_eq!(rejection(&f.a, i), Invalid::ListItemRepeated);
    });
}

#[test]
fn list_with_trailing_bytes_is_rejected() {
    with_fixture(|f| {
        let list = [the_deal(f), vec![0]].concat();
        let i = input(
            f,
            &f.a,
            deploy::A.sequencer,
            halves(&[&f.a.half]),
            Some(joint(&f.a, list)),
        );
        assert_eq!(rejection(&f.a, i), Invalid::ListTrailingBytes);
    });
}

#[test]
fn joint_post_from_neither_sequencer_is_rejected() {
    with_fixture(|f| {
        let i = input(
            f,
            &f.a,
            [0xee; 20],
            halves(&[&f.a.half]),
            Some(joint(&f.a, the_deal(f))),
        );
        assert_eq!(rejection(&f.a, i), Invalid::JointPostSenderNotSequencer);
    });
}

#[test]
fn missing_or_bad_sequencer_signature_is_rejected() {
    with_fixture(|f| {
        let unsigned = || {
            let j = Some(joint(&f.a, the_deal(f)));
            input(f, &f.a, deploy::A.sequencer, halves(&[&f.a.half]), j)
        };
        assert_eq!(
            rejection(&f.a, unsigned()),
            Invalid::BadSequencerSignature,
            "zero bytes"
        );
        let by_b = sign(&f.a, unsigned(), &sequencer_key(0x5b));
        assert_eq!(
            rejection(&f.a, by_b),
            Invalid::BadSequencerSignature,
            "zone B's key"
        );
        let mut moved = sign(&f.a, unsigned(), &sequencer_key(0x5a));
        assert!(statement(&f.a, &moved).is_ok());
        moved.joint.as_mut().expect("joint").partner.post_root = [0x99; 32];
        assert_eq!(
            rejection(&f.a, moved),
            Invalid::BadSequencerSignature,
            "another post"
        );
    });
}

#[test]
fn zone_a_half_fails_in_zone_b() {
    with_fixture(|f| {
        // Zone B's hasher puts the registry entries Alice's leg opens under other paths.
        assert_eq!(f.a_leg_in_b, Err(Invalid::AssetEntryPathMismatch));
        // Zone B reads the half as its own leg 0 with partner zone B: not the listed deal.
        let i = input(
            f,
            &f.b,
            deploy::B.sequencer,
            halves(&[&f.a.half]),
            Some(joint(&f.b, the_deal(f))),
        );
        assert_eq!(rejection(&f.b, i), Invalid::HalfNotListed);
        let i = input(f, &f.b, deploy::B.sequencer, halves(&[&f.a.half]), None);
        assert_eq!(rejection(&f.b, i), Invalid::HalfInSoloPost);
    });
}

#[test]
fn cross_zone_leg_is_not_a_match_leg() {
    with_fixture(|f| {
        let included = Included {
            matches: vec![[f.a.half.clone(), f.b.half.clone()]],
            ..Default::default()
        };
        let i = input(f, &f.a, deploy::A.sequencer, included, None);
        assert_eq!(rejection(&f.a, i), Invalid::MalformedLegData);
    });
}
