//! The follower (SPEC 5.6) reads posts from receipt logs and keeps a batch only when batch
//! data rebuilds to the root the post committed. Needs `forge` and `anvil`.
use alloy::{
    providers::Provider,
    rpc::types::TransactionRequest,
    sol_types::SolCall,
};
use host::{
    Error,
    chain::{
        EEZ,
        PolicyContract,
        Verifier,
    },
    follow::{
        Candidate,
        Publisher,
    },
    legs,
    prove::Mode,
    roles::{
        self,
        BatchPost,
        LeafState,
    },
    scenario::Scenario,
};
use std::sync::{
    Mutex,
    PoisonError,
};
use zone_core::{
    model::{
        leg::{
            Terms,
            VKEY_PAD,
            VKEY_TRANSFER,
        },
        state::HistoryLeaf,
    },
    primitives::sizes::BODY,
    statement::batch::Included,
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

/// A zone with Alice holding 1,000,000 GBP and Bob 1,000,000 EUR.
fn issued() -> Scenario {
    let mut s = {
        let _forge = FORGE.lock().unwrap_or_else(PoisonError::into_inner);
        Scenario::deploy(Mode::Native, Verifier::Mock).expect("deployment")
    };
    s.register_assets_and_members().expect("assets and members");
    s.list_owners_and_rules().expect("owners and rules");
    s.issue().expect("issue");
    s
}

#[test]
fn follower_waits_for_batch_data_and_skips_junk() {
    on_large_stack(|| {
        let mut s = issued();
        let gbp = s.assets.gbp;
        let now = s.clock.wait(s.params().anchor_age);
        let to = s.bob.owner_address(&s.env, &gbp);
        let legs = s
            .alice
            .transfer(&s.env, now, &gbp, 10, to)
            .expect("transfer");
        let m = s.prover.prove_match(legs).expect("valid legs");
        s.sequencer.receive_match(&s.prover, m).expect("queued");

        // A well-formed update append waits in anvil's pool, so it lands in the post's block,
        // before the post.
        s.sequencer.follower.sync().expect("sync");
        let inbox_before = s.sequencer.follower.state().inbox.len();
        let update = s.gbp_agent.set_rule(&s.env, &VKEY_TRANSFER, LeafState::On);
        let policy =
            PolicyContract::new(s.env.zone.deployment.policy, &s.env.chain.provider);
        let append = policy
            .append(2, update.into(), Default::default(), Default::default())
            .from(s.bob.account)
            .value(s.env.zone.deployment.fee)
            .gas(1_000_000);
        let pending = s
            .env
            .chain
            .block_on(append.send())
            .expect("append in the pool");
        let posted = s.post_next().expect("post");
        let provider = &s.env.chain.provider;
        let receipt = s
            .env
            .chain
            .block_on(provider.get_transaction_receipt(*pending.tx_hash()))
            .expect("receipt")
            .expect("the append is mined");
        assert!(receipt.status(), "the append lands");
        let append_block = receipt.block_number;
        let head = s
            .env
            .chain
            .block_on(provider.get_block_number())
            .expect("head");
        assert_eq!(append_block, Some(head));

        // Take the batch data off the board before any party reads it.
        let (root, real) = {
            let mut board = s.env.board.lock().unwrap();
            let root = *board
                .iter()
                .find(|(_, by)| {
                    by.get(&Publisher::Sequencer)
                        .is_some_and(|c| c.batch_time == posted.batch_time)
                })
                .expect("the sequencer published the batch data")
                .0;
            let real = board.remove(&root).unwrap().remove(&Publisher::Sequencer);
            (root, real.unwrap())
        };
        assert!(matches!(
            s.alice.balance(&s.env, &gbp),
            Err(Error::BatchDataMissing { root: r, .. }) if r == root
        ));
        assert_eq!(s.alice.follower.waiting().map(|(r, _)| r), Some(root));
        // A second sync stops at the same post; nothing of it was kept.
        assert!(matches!(
            s.alice.follower.sync(),
            Err(Error::BatchDataMissing { .. })
        ));

        // One committee party serves junk, another the real data.
        let junk = Candidate {
            batch_time: posted.batch_time,
            data: Included {
                updates: vec![vec![0xee; 8]],
                ..Default::default()
            },
        };
        s.committee[1].serve(&s.env, root, junk);
        s.committee[2].serve(&s.env, root, real);
        assert_eq!(s.alice.balance(&s.env, &gbp).expect("balance"), 999_990);
        assert_eq!(s.alice.follower.waiting(), None);
        let alice = s.alice.follower.state();
        s.sequencer.follower.sync().expect("sync");
        let sequencer = s.sequencer.follower.state();
        assert_eq!(alice.zone_root(), sequencer.zone_root());
        assert_eq!(alice.inbox.len(), sequencer.inbox.len());
        assert_eq!(alice.inbox.len(), inbox_before + 1);
        assert_eq!(alice.roots.last(), Some(&root));
    });
}

#[test]
fn follower_records_only_the_legs_a_batch_settles() {
    on_large_stack(|| {
        let mut s = issued();
        let gbp = s.assets.gbp;
        let now = s.clock.wait(s.params().anchor_age);
        let to = s.bob.owner_address(&s.env, &gbp);
        let legs = s
            .alice
            .transfer(&s.env, now, &gbp, 10, to)
            .expect("transfer");
        let m = s.prover.prove_match(legs).expect("valid legs");
        s.sequencer
            .receive_match(&s.prover, m.clone())
            .expect("queued");
        s.post_next().expect("the match settles");

        // Anyone proves two padding legs at an anchor past any history, and re-appends the
        // settled match. Both entries are void when applied.
        let terms = Terms {
            vkeys: [VKEY_PAD; 2],
            body: [0; BODY],
        };
        let mut rng = s.env.rng(99);
        let pad = [0, 1].map(|index| {
            let w = legs::blank(
                &mut rng,
                [9; 32],
                &terms,
                index,
                u64::MAX,
                HistoryLeaf::default(),
            );
            legs::finish(&s.env.zone.cfg.leg, w, None).expect("padding leg")
        });
        let pad = s
            .prover
            .prove_match(pad)
            .expect("the leg statement accepts padding");
        let t = s.clock.next_batch();
        roles::append_match(&s.env, &s.prover, t, s.bob.account, &pad).expect("append");
        let t = s.clock.next_batch();
        roles::append_match(&s.env, &s.prover, t, s.bob.account, &m).expect("re-append");
        let t = s.clock.wait(s.params().force_delay);
        s.post_at(t).expect("the entries are applied");

        s.sequencer.follower.sync().expect("sync");
        let state = s.sequencer.follower.state();
        assert_eq!(state.applied, state.inbox.len() as u64);
        assert!(state.legs.iter().all(|l| l.data.anchor.number != u64::MAX));
        for leg in &m.legs {
            let recorded = state
                .legs
                .iter()
                .filter(|l| l.data.nullifiers == leg.data.nullifiers)
                .count();
            assert_eq!(recorded, 1);
        }
        assert_eq!(s.alice.balance(&s.env, &gbp).expect("balance"), 999_990);
        assert_eq!(s.bob.balance(&s.env, &gbp).expect("balance"), 10);
    });
}

/// `selector ‖ 0x40 ‖ 0^32 ‖ batch`, with the batch's `callData` offset (head word 8) set to
/// −32: it points at the inserted zero word, an empty `bytes`. EEZ reads it; alloy does not.
fn backwards(canon: &[u8]) -> Vec<u8> {
    let mut out = canon[..4].to_vec();
    out.extend_from_slice(&{
        let mut w = [0; 32];
        w[31] = 0x40;
        w
    });
    out.extend_from_slice(&[0; 32]);
    out.extend_from_slice(&canon[36..]);
    let word8 = 68 + 8 * 32;
    out[word8..word8 + 32].fill(0xff);
    out[word8 + 31] = 0xe0;
    out
}

#[test]
fn follower_follows_a_post_it_cannot_decode() {
    on_large_stack(|| {
        let mut s = issued();
        let t = s.clock.next_batch();
        s.sequencer.follower.sync().expect("sync");
        let sequencer = alloy::primitives::Address::from(s.env.zone.cfg.sequencer);
        let post = roles::build_post(
            &s.env,
            &s.prover,
            s.sequencer.follower.state(),
            BatchPost {
                poster: sequencer,
                batch_time: t,
                block_time: t,
                included: Included::default(),
                leg_receipts: &[],
            },
        )
        .expect("empty batch");
        let odd = backwards(&EEZ::postAndVerifyBatchCall { batch: post }.abi_encode());
        assert!(EEZ::postAndVerifyBatchCall::abi_decode(&odd).is_err());
        let tx = TransactionRequest::default()
            .from(sequencer)
            .to(s.env.zone.deployment.eez)
            .input(odd.into());
        s.env.chain.mine(t, vec![tx]).expect("EEZ accepts the post");

        let eez = EEZ::new(s.env.zone.deployment.eez, &s.env.chain.provider);
        let rollup = s
            .env
            .chain
            .block_on(eez.rollups(s.rollup_id()).call())
            .expect("rollup");
        let before = s.sequencer.follower.state().roots.len();
        s.sequencer.follower.sync().expect("sync");
        let state = s.sequencer.follower.state();
        assert_eq!(state.roots.len(), before + 1);
        assert_eq!(state.roots.last(), Some(&rollup.root.0));
    });
}

#[test]
fn committee_halts_the_zone_while_batch_data_is_missing() {
    on_large_stack(|| {
        let mut s = issued();
        let gbp = s.assets.gbp;
        let now = s.clock.wait(s.params().anchor_age);
        let to = s.bob.owner_address(&s.env, &gbp);
        let legs = s
            .alice
            .transfer(&s.env, now, &gbp, 10, to)
            .expect("transfer");
        let m = s.prover.prove_match(legs).expect("valid legs");
        s.sequencer.receive_match(&s.prover, m).expect("queued");
        let posted = s.post_next().expect("post");
        // The sequencer withholds the batch data from the committee.
        let (root, real) = {
            let mut board = s.env.board.lock().unwrap();
            let root = *board
                .iter()
                .find(|(_, by)| {
                    by.get(&Publisher::Sequencer)
                        .is_some_and(|c| c.batch_time == posted.batch_time)
                })
                .expect("published")
                .0;
            (
                root,
                board
                    .remove(&root)
                    .unwrap()
                    .remove(&Publisher::Sequencer)
                    .unwrap(),
            )
        };
        let policy =
            PolicyContract::new(s.env.zone.deployment.policy, &s.env.chain.provider);
        let halted = |s: &Scenario| {
            s.env
                .chain
                .block_on(policy.halted().call())
                .expect("halted")
        };

        // Within `skew` of the post, no party approves.
        let now = s.clock.now();
        assert!(
            s.committee[0]
                .halt_duty(&s.env, now)
                .expect("duty")
                .is_none()
        );
        let t = s.clock.wait(s.params().skew);
        let approvals: Vec<_> = s.committee[..2]
            .iter_mut()
            .map(|p| {
                p.halt_duty(&s.env, t)
                    .expect("duty")
                    .expect("a halt approval")
            })
            .collect();
        s.env.chain.mine(t, approvals).expect("halt");
        assert!(halted(&s));
        assert!(s.committee[0].halt_duty(&s.env, t).expect("duty").is_none());

        // The data arrives. Any two parties that hold it resume, also party 3, which did not
        // approve the halt; a party whose approval is stored does not send it again.
        s.committee[2].serve(&s.env, root, real);
        let first = s.committee[1]
            .halt_duty(&s.env, t)
            .expect("duty")
            .expect("a resume approval");
        s.env
            .chain
            .mine(s.clock.next_batch(), vec![first])
            .expect("approval");
        assert!(s.committee[1].halt_duty(&s.env, t).expect("duty").is_none());
        let second = s.committee[2]
            .halt_duty(&s.env, t)
            .expect("duty")
            .expect("a resume approval");
        s.env
            .chain
            .mine(s.clock.next_batch(), vec![second])
            .expect("resume");
        assert!(!halted(&s));

        // A halt with other `params` is not the duty's to resume.
        let manual: Vec<_> = s.committee[..2]
            .iter()
            .map(|p| p.approve(&s.env, 0, vec![]).expect("halt approval"))
            .collect();
        s.env
            .chain
            .mine(s.clock.next_batch(), manual)
            .expect("manual halt");
        assert!(halted(&s));
        for p in &mut s.committee {
            assert!(p.halt_duty(&s.env, t).expect("duty").is_none());
        }
    });
}
