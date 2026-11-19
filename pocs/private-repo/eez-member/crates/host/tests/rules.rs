//! A rule written outside the zone's crates (`rules/window`), turned on after the zone is
//! running: no contract, adapter, leg guest or batch guest changes. Needs `forge` and `anvil`.
use host::{
    Error,
    chain::Verifier,
    prove::Mode,
    roles::{
        self,
        LeafState,
        Output,
        RuleLeg,
    },
    scenario::{
        Scenario,
        WINDOW,
    },
};
use zone_core::{
    Invalid,
    model::leg::{
        Terms,
        VKEY_PAD,
    },
    statement::leg::witness::LegWitness,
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

/// Alice's transfer of 10 GBP to Bob at `now` under the window rule, with its padding leg.
fn transfer_in_window(
    s: &mut Scenario,
    now: u64,
    not_before: u64,
    not_after: u64,
) -> [LegWitness; 2] {
    let gbp = s.assets.gbp;
    let to = s.bob.owner_address(&s.env, &gbp);
    s.alice.follower.sync().expect("sync");
    let anchor = roles::anchor(s.alice.follower.state(), now).expect("anchor");
    let salt = s.alice.salt();
    s.alice
        .rule_op(
            &s.env,
            RuleLeg {
                salt,
                terms: Terms {
                    vkeys: [WINDOW.vkey().0, VKEY_PAD],
                    body: rule_window::body(not_before, not_after),
                },
                index: 0,
                anchor,
                outputs: vec![Output {
                    asset: gbp,
                    amount: 10,
                    to,
                }],
                partner: None,
            },
        )
        .expect("valid leg")
}

#[test]
fn a_rule_turned_on_ad_hoc_settles_a_leg_and_rejects_one_outside_its_window() {
    on_large_stack(|| {
        let mut s = Scenario::deploy(Mode::Native, Verifier::Mock).expect("deployment");
        s.register_assets_and_members().expect("assets and members");
        s.list_owners_and_rules().expect("owners and rules");
        s.issue().expect("issue");
        let on = s
            .gbp_agent
            .set_rule(&s.env, &WINDOW.vkey().0, LeafState::On);
        s.sequencer.receive_update(on).expect("queued");
        s.post_next().expect("window rule on");

        let now = s.clock.wait(s.params().anchor_age);
        let late = transfer_in_window(&mut s, now, 0, 1);
        let fails = s.prover.prove_rule(&WINDOW, &late[0], &[]);
        assert!(
            matches!(fails, Err(Error::RuleFails(_))),
            "{:?}",
            fails.err()
        );

        let legs = transfer_in_window(&mut s, now, 0, u64::MAX);
        let unproven = s.prover.prove_leg(&legs[0], None);
        assert!(
            matches!(unproven, Err(Error::Invalid(Invalid::ExternalRuleUnproven))),
            "{:?}",
            unproven.err()
        );
        let rule = s
            .prover
            .prove_rule(&WINDOW, &legs[0], &[])
            .expect("inside the window");
        let m = s
            .prover
            .prove_match_under(legs, [Some(&rule), None])
            .expect("valid legs");
        s.sequencer
            .receive_match(&s.prover, m)
            .expect("checked match");
        s.post_next().expect("settled");
        let gbp = s.assets.gbp;
        assert_eq!(s.bob.balance(&s.env, &gbp).expect("balance"), 10);
    });
}
