//! Each requirement's violation, built by changing one thing in a valid leg or batch of the
//! demo, and the exact rejection the leg or batch statement gives. Needs `forge` and `anvil`.
//!
//! With the mock verifier the chain accepts any journal, so these assert at the statements:
//! `zone_core::statement::leg` for a leg, `ZoneFold::try_batch`
//! (`zone_core::statement::batch::apply` over a copy of the ledger) for a batch.
use host::{
    Error,
    adapters::NoRule,
    chain::Verifier,
    prove::{
        Match,
        Mode,
    },
    roles::LeafState,
    scenario::Scenario,
};
use k256::schnorr::SigningKey;
use std::sync::{
    Mutex,
    PoisonError,
};
use zone_core::{
    Invalid,
    crypto::sig,
    model::leg::{
        LegData,
        VKEY_TRANSFER,
    },
    statement::{
        batch::Included,
        leg::{
            self,
            witness::{
                CreatedSlot,
                LegWitness,
                SpendKey,
            },
        },
    },
};

/// Runs `test` on a thread with a 64 MiB stack; a scenario overflows the 2 MiB of a test
/// thread.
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

fn deployed() -> Scenario {
    let _forge = FORGE.lock().unwrap_or_else(PoisonError::into_inner);
    Scenario::deploy(Mode::Native, Verifier::Mock).expect("deployment")
}

/// Alice holds 1,000,000 GBP and Bob 1,000,000 EUR.
fn issued() -> Scenario {
    let mut s = deployed();
    s.register_assets_and_members().expect("assets and members");
    s.list_owners_and_rules().expect("owners and rules");
    s.issue().expect("issue");
    s
}

/// Alice also holds 500,000 T-bills and Bob 100,000 GBP.
fn shielded() -> Scenario {
    let mut s = issued();
    s.swap().expect("swap");
    s.deposit_and_shield().expect("deposit and shield");
    s
}

/// Alice's transfer of 10 GBP to Bob, with its padding leg, anchored after the anchor age.
fn alice_transfer(s: &mut Scenario) -> [LegWitness; 2] {
    let now = s.clock.wait(s.params().anchor_age);
    let gbp = s.assets.gbp;
    let to = s.bob.owner_address(&s.env, &gbp);
    s.alice
        .transfer(&s.env, now, &gbp, 10, to)
        .expect("valid transfer")
}

fn one_match(legs: [Vec<u8>; 2]) -> Included {
    Included {
        updates: vec![],
        matches: vec![legs],
        halves: vec![],
    }
}

/// The batch transition of a batch at `t` from `sender` over the sequencer's state.
fn try_batch(
    s: &mut Scenario,
    t: u64,
    sender: [u8; 20],
    included: Included,
) -> Result<(), Invalid> {
    s.sequencer.follower.sync().expect("sync");
    s.sequencer
        .follower
        .state()
        .try_batch(t, sender, included)
        .map(|_| ())
}

fn check_leg(s: &Scenario, w: &LegWitness) -> Result<LegData, Invalid> {
    leg::leg(&s.env.zone.cfg.leg, w, &mut NoRule)
}

fn proved_transfer(s: &mut Scenario) -> Match {
    let legs = alice_transfer(s);
    s.prover.prove_match(legs).expect("valid legs")
}

#[test]
fn transfer_spending_a_spent_note_is_rejected_by_the_batch_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let transfer = proved_transfer(&mut s);
        s.sequencer
            .receive_match(&s.prover, transfer.clone())
            .expect("queued");
        s.post_next().expect("first spend settles");

        let t = s.clock.next_batch();
        let replay = try_batch(
            &mut s,
            t,
            deploy::A.sequencer,
            one_match(transfer.leg_bytes()),
        );

        assert_eq!(replay, Err(Invalid::NullifierAlreadySpent));
    });
}

#[test]
fn match_whose_legs_share_a_nullifier_is_rejected_by_the_batch_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let transfer = proved_transfer(&mut s);
        let [leg0, leg1] = transfer.legs.map(|l| l.data);
        let mut padding = leg1;
        padding.nullifiers[0] = leg0.nullifiers[0];

        let t = s.clock.next_batch();
        let batch = try_batch(
            &mut s,
            t,
            deploy::A.sequencer,
            one_match([leg0.encode(), padding.encode()]),
        );

        assert_eq!(batch, Err(Invalid::NullifierRepeated));
    });
}

#[test]
fn match_whose_anchor_left_the_window_is_rejected_by_the_batch_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let transfer = proved_transfer(&mut s);

        let t = s.clock.wait(s.params().window);
        let batch = try_batch(
            &mut s,
            t,
            deploy::A.sequencer,
            one_match(transfer.leg_bytes()),
        );

        assert_eq!(batch, Err(Invalid::AnchorOutsideWindow));
    });
}

#[test]
fn batch_from_another_poster_that_includes_a_match_is_rejected_by_the_batch_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let transfer = proved_transfer(&mut s);
        let bob = s.bob.account.0.0;

        let t = s.clock.next_batch();
        let batch = try_batch(&mut s, t, bob, one_match(transfer.leg_bytes()));

        assert_eq!(batch, Err(Invalid::NonSequencerIncludes));
    });
}

#[test]
fn leg_signed_by_another_key_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let [mut leg, _] = alice_transfer(&mut s);
        let digest = leg::signing_digest(&s.env.zone.cfg.leg, &leg).expect("valid leg");
        let other = SigningKey::from_bytes(&[0x99; 32]).expect("nonzero scalar");
        leg.signer.as_mut().expect("a signed leg").signature =
            sig::sign(&other, &digest, &[0; 32]);

        assert_eq!(check_leg(&s, &leg).err(), Some(Invalid::BadSignature));
    });
}

#[test]
fn leg_creating_more_than_it_consumes_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let [mut leg, _] = alice_transfer(&mut s);
        let CreatedSlot::Note(payment) = &mut leg.created[0] else {
            panic!("a transfer creates the payment in slot 0");
        };
        payment.note.amount += 1;

        assert_eq!(check_leg(&s, &leg).err(), Some(Invalid::ValueNotConserved));
    });
}

#[test]
fn transfer_under_a_rule_turned_off_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let off = s.gbp_agent.set_rule(&s.env, &VKEY_TRANSFER, LeafState::Off);
        let lost = s.gbp_agent.set_rule(&s.env, &VKEY_TRANSFER, LeafState::Off);
        s.sequencer.receive_update(off).expect("queued");
        s.post_next().expect("rule turned off");
        // The agent keeps what it signed until its follower shows it applied.
        assert_eq!(s.gbp_agent.outstanding().expect("sync"), vec![lost]);

        let now = s.clock.wait(s.params().anchor_age);
        let gbp = s.assets.gbp;
        let to = s.bob.owner_address(&s.env, &gbp);
        let transfer = s.alice.transfer(&s.env, now, &gbp, 10, to);

        assert!(
            matches!(transfer, Err(Error::Invalid(Invalid::RuleNotOn))),
            "{:?}",
            transfer.err()
        );
    });
}

#[test]
fn draw_above_the_haircut_collateral_value_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = shielded();
        let now = s.clock.wait(s.params().anchor_age);
        // 100,000 T-bills at 0.99 GBP with a 10% haircut cover 89,100 GBP.
        let offer = s.loan_offer(now, 90_000).expect("loan terms");
        let salt = s.bob.salt();

        let lender_leg =
            s.bob
                .draw_leg(&s.env, salt, &offer.body, offer.owners, offer.anchor);

        assert!(
            matches!(
                lender_leg,
                Err(Error::Invalid(Invalid::Undercollateralized))
            ),
            "{:?}",
            lender_leg.err()
        );
    });
}

#[test]
fn repay_anchored_past_the_deadline_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = shielded();
        s.draw().expect("draw");
        let tenor = s.alice.loans[0].body.tenor;
        // An empty batch whose zone time is past `z_s + tenor`, old enough to anchor on.
        let t = s.clock.wait(tenor + s.params().cadence);
        s.post_at(t).expect("empty batch");
        let now = s.clock.wait(s.params().anchor_age);

        let repay = s.alice.close(&s.env, now, 0);

        assert!(
            matches!(repay, Err(Error::Invalid(Invalid::RepayPastDeadline))),
            "{:?}",
            repay.err()
        );
    });
}

#[test]
fn claim_one_second_before_the_claim_time_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = shielded();
        let drawn = s.draw().expect("draw");
        let h = s.sequencer.follower.state().h;
        let tenor = s.bob.loans[0].body.tenor;
        let claim_time = drawn.batch_time - h + tenor + s.params().grace;
        // An empty batch at zone time `claim_time − 1`, old enough to anchor on.
        let t = claim_time - 1 + h;
        s.clock.wait(t - s.clock.now());
        s.post_at(t).expect("empty batch");
        let now = s.clock.wait(s.params().anchor_age);

        let claim = s.bob.close(&s.env, now, 0);

        assert!(
            matches!(claim, Err(Error::Invalid(Invalid::ClaimBeforeClaimTime))),
            "{:?}",
            claim.err()
        );
    });
}

/// Alice draws from Bob and the zone then halts for an hour while the loan is open. Returns
/// the draw's zone time `z_s` and the halt total `h` after the resume.
fn drawn_then_halted(s: &mut Scenario) -> (u64, u64) {
    let drawn = s.draw().expect("draw");
    let z_s = drawn.batch_time - s.sequencer.follower.state().h;
    let h = s.halt_and_resume().expect("halt and resume").halt_total;
    assert!(h >= 3600, "the halt adds an hour to h");
    (z_s, h)
}

/// SPEC 3.1: halted time does not count toward the deadline. The repay anchors to a batch
/// at zone time `z_s + tenor`, an hour past the deadline in block time.
#[test]
fn repay_past_the_deadline_in_block_time_but_inside_it_in_zone_time_settles() {
    on_large_stack(|| {
        let mut s = shielded();
        let (z_s, h) = drawn_then_halted(&mut s);
        let deadline = z_s + s.alice.loans[0].body.tenor;
        let t = deadline + h;
        s.clock.wait(t - s.clock.now());
        s.post_at(t).expect("empty batch");

        let repaid = s.repay().expect("repay");

        assert_eq!(repaid.alice_tbill, 500_000, "the collateral is back");
    });
}

/// SPEC 3.1: halted time does not count toward the claim time. The claim anchors to a batch
/// at zone time `z_s + tenor + grace − 1`, past the claim time in block time.
#[test]
fn claim_past_the_claim_time_in_block_time_but_before_it_in_zone_time_is_rejected() {
    on_large_stack(|| {
        let mut s = shielded();
        let (z_s, h) = drawn_then_halted(&mut s);
        let claim_time = z_s + s.bob.loans[0].body.tenor + s.params().grace;
        let t = claim_time - 1 + h;
        s.clock.wait(t - s.clock.now());
        s.post_at(t).expect("empty batch");
        let now = s.clock.wait(s.params().anchor_age);

        let claim = s.bob.close(&s.env, now, 0);

        assert!(
            matches!(claim, Err(Error::Invalid(Invalid::ClaimBeforeClaimTime))),
            "{:?}",
            claim.err()
        );
    });
}

#[test]
fn match_the_inbox_would_void_fails_the_batch_when_the_sequencer_includes_it() {
    on_large_stack(|| {
        let mut s = issued();
        let now = s.clock.wait(s.params().anchor_age);
        let eur = s.assets.eur;
        let to = s.alice.owner_address(&s.env, &eur);
        let settled = s
            .bob
            .transfer(&s.env, now, &eur, 1_000, to)
            .expect("transfer");
        let conflicting = s
            .bob
            .transfer(&s.env, now, &eur, 2_000, to)
            .expect("transfer");
        let conflicting = s.prover.prove_match(conflicting).expect("valid legs");
        let settled = s.prover.prove_match(settled).expect("valid legs");
        s.sequencer
            .receive_match(&s.prover, settled)
            .expect("queued");
        s.post_next().expect("the first transfer settles");

        let t = s.clock.next_batch();
        let batch = try_batch(
            &mut s,
            t,
            deploy::A.sequencer,
            one_match(conflicting.leg_bytes()),
        );

        assert_eq!(batch, Err(Invalid::NullifierAlreadySpent));
    });
}

#[test]
fn member_leg_spending_a_joint_note_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = issued();
        let [mut leg, _] = alice_transfer(&mut s);
        leg.consumed[0]
            .as_mut()
            .expect("a transfer spends a note in slot 0")
            .key = SpendKey::Joint;

        assert_eq!(
            check_leg(&s, &leg).err(),
            Some(Invalid::JointNoteSpentOutsideClose)
        );
    });
}

#[test]
fn draw_leg_spending_a_joint_note_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = shielded();
        let now = s.clock.wait(s.params().anchor_age);
        let offer = s.loan_offer(now, 80_000).expect("loan terms");
        let salt = s.bob.salt();
        let mut borrower_leg = s
            .alice
            .draw_leg(&s.env, salt, &offer.body, offer.owners, offer.anchor)
            .expect("valid borrower leg");
        borrower_leg.consumed[0]
            .as_mut()
            .expect("the borrower leg spends collateral in slot 0")
            .key = SpendKey::Joint;

        assert_eq!(
            check_leg(&s, &borrower_leg).err(),
            Some(Invalid::JointNoteSpentOutsideClose)
        );
    });
}

#[test]
fn draw_leg_naming_a_partner_zone_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = shielded();
        let now = s.clock.wait(s.params().anchor_age);
        let offer = s.loan_offer(now, 80_000).expect("loan terms");
        let salt = s.bob.salt();
        let mut borrower_leg = s
            .alice
            .draw_leg(&s.env, salt, &offer.body, offer.owners, offer.anchor)
            .expect("valid borrower leg");
        borrower_leg.partner = Some([7; 28]);

        assert_eq!(
            check_leg(&s, &borrower_leg).err(),
            Some(Invalid::CrossZoneCreditLeg)
        );
    });
}

#[test]
fn draw_leg_with_a_withdrawal_record_is_rejected_by_the_leg_statement() {
    on_large_stack(|| {
        let mut s = shielded();
        let now = s.clock.wait(s.params().anchor_age);
        let offer = s.loan_offer(now, 80_000).expect("loan terms");
        let salt = s.bob.salt();
        let mut lender_leg = s
            .bob
            .draw_leg(&s.env, salt, &offer.body, offer.owners, offer.anchor)
            .expect("valid lender leg");
        // 1 T-bill token to Bob's account: a well-formed record with an amount above zero.
        lender_leg.withdrawal[..20]
            .copy_from_slice(s.env.zone.deployment.token.as_slice());
        lender_leg.withdrawal[20..36].copy_from_slice(&1u128.to_be_bytes());
        lender_leg.withdrawal[36..].copy_from_slice(s.bob.account.as_slice());

        assert_eq!(
            check_leg(&s, &lender_leg).err(),
            Some(Invalid::WithdrawalNotAllowed)
        );
    });
}

#[test]
fn scenario_batch_that_leaves_a_match_out_fails_the_phase() {
    on_large_stack(|| {
        let mut s = issued();
        let transfer = proved_transfer(&mut s);
        s.sequencer
            .receive_match(&s.prover, transfer.clone())
            .expect("queued");
        s.post_next().expect("first spend settles");
        s.sequencer
            .receive_match(&s.prover, transfer)
            .expect("queued");

        let replay = s.post_next();

        assert!(
            matches!(replay, Err(Error::MatchesLeftOut(1))),
            "{:?}",
            replay.err()
        );
    });
}
