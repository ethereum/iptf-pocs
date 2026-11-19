//! The whole demo in native mode, each phase's outcome asserted. Needs `forge` and `anvil`.
use alloy::{
    primitives::Address,
    providers::Provider,
};
use host::{
    chain::{
        PolicyContract,
        Verifier,
    },
    prove::Mode,
    scenario::Scenario,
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

/// `currentAdapter()` of the policy contract after the block at time `t`.
fn current_adapter_at(s: &Scenario, t: u64) -> Address {
    let chain = &s.env.chain;
    let latest = chain
        .block_on(chain.provider.get_block_number())
        .expect("block number");
    let block = (0..=latest)
        .rev()
        .find(|&n| {
            let block = chain
                .block_on(chain.provider.get_block_by_number(n.into()))
                .expect("block")
                .expect("a block at each number up to the latest");
            block.header.timestamp == t
        })
        .expect("a block at t");
    let policy = PolicyContract::new(s.env.zone.deployment.policy, &chain.provider);
    chain
        .block_on(policy.currentAdapter().block(block.into()).call())
        .expect("currentAdapter")
}

#[test]
fn every_phase_of_the_demo_settles_with_the_expected_balances() {
    on_large_stack(|| {
        let mut s = Scenario::deploy(Mode::Native, Verifier::Mock).expect("deployment");
        assert_eq!(s.rollup_id(), 1);
        s.register_assets_and_members().expect("assets and members");
        s.list_owners_and_rules().expect("owners and rules");
        s.issue().expect("issue");

        let swap = s.swap().expect("swap");
        assert_eq!(
            (swap.alice_gbp, swap.alice_eur, swap.bob_gbp, swap.bob_eur),
            (900_000, 115_000, 100_000, 885_000)
        );

        let shield = s.deposit_and_shield().expect("deposit and shield");
        assert_eq!(shield.alice_tbill, 500_000);

        let draw = s.draw().expect("draw");
        assert_eq!(draw.repayment, 80_001);
        assert_eq!((draw.alice_gbp, draw.alice_tbill), (980_000, 400_000));

        let repay = s.repay().expect("repay");
        assert_eq!(
            (repay.alice_gbp, repay.alice_tbill, repay.bob_gbp),
            (899_999, 500_000, 100_001)
        );

        let payout = s.unshield_and_pay_out().expect("unshield and payout");
        assert_eq!(payout.record_id, 0);
        assert_eq!(payout.alice_tokens, alloy::primitives::U256::from(100_000));

        let forced = s.forced_inclusion().expect("forced inclusion");
        assert_eq!(forced.alice_eur, 120_000);

        let resumed = s.halt_and_resume().expect("halt and resume");
        assert_eq!(resumed.halt_total, 3600);

        // Every leg Alice signed or received today; fewer means a leg plaintext does not hash
        // to its match ID.
        let disclosed = s.disclose().expect("disclosure");
        assert_eq!(disclosed.day, deploy::D0);
        assert_eq!(disclosed.legs_read, 6);

        let claimed = s
            .claim_after_missed_repayment()
            .expect("claim after a missed repayment");
        assert_eq!(claimed.collateral, 100_000);
        assert_eq!(
            claimed.bob_tbill_after,
            claimed.bob_tbill_before + claimed.collateral
        );
        assert!(claimed.loan_note_spent);

        let voided = s.void_inbox_match().expect("void inbox match");
        assert!(voided.entry_applied);
        assert_eq!(voided.commitments_added, 0);
        assert_eq!(voided.commitments_in_tree, 0);
        assert_eq!(voided.nullifiers_in_tree, 0);
        assert_eq!(voided.alice_eur_after, voided.alice_eur_before);

        let switched = s.switch_adapter().expect("adapter switch");
        assert_ne!(switched.new_adapter, s.env.zone.deployment.adapter);
        assert_eq!(
            current_adapter_at(&s, switched.before_timelock.batch_time),
            s.env.zone.deployment.adapter
        );
        assert_eq!(
            current_adapter_at(&s, switched.after_timelock.batch_time),
            switched.new_adapter
        );
        assert!(
            switched.after_timelock.batch_time - switched.before_timelock.batch_time
                >= s.params().adapter_timelock
        );
    });
}
