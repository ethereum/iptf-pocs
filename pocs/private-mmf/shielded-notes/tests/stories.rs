//! The fund's stories, recorded as demo traces (`tests/common/trace.rs`). Each
//! answers one product question, and all of them start from the same trunk:
//! the seed, then day 1, when Alice, Bob and Carol subscribe. The replay draws
//! them as one tree, merging the steps they share, so every story runs the
//! trunk through `trunk`, word for word.
//!
//! - `mmf_day_one`: how do subscriptions stay private?
//! - `mmf_alice_pays_carol`: can investors pay each other, with custody sign-off?
//! - `mmf_carol_redeems`: what does the public see of redemptions?
//! - `mmf_freeze_then_release`: can the agent act on a sanctions hit, and undo it?
//! - `mmf_freeze_then_seize`: can the agent act on a court order?
//! - `mmf_lock_up`: can the fund enforce lock-ups? It forks at day 1's second
//!   hand-out, which creates Carol's note held until day 3.
//!
//! Each day opens at 09:00 UTC. On a day with orders, the clock then moves to
//! the 14:00 UTC cut-off (`CUT_OFF_HOUR`), where the transfer agent closes the
//! day's orders before it processes them.
//!
//! The calls are those of `common::seed`, `onboard_and_attest`,
//! `aggregate_deposit` and `hand_out`, made a step at a time so that each
//! step's receipts reach the trace. Record with real proofs:
//! `cargo test --release --test stories --features trace -- --test-threads=1`.
//! Check them with mock proofs, as for the flows:
//! `SN_USE_MOCK_PROOFS=1 cargo test --release --test stories --features test-mocks`.

mod common;

use std::time::Instant;

use alloy::{
    primitives::U256,
    rpc::types::TransactionReceipt,
};
use common::{
    trace::{
        CUT_OFF_HOUR,
        Claim,
        Fund,
        INVESTORS,
        Proved,
        Seeded,
        Trace,
    },
    *,
};
use serde_json::{
    Value,
    json,
};
use shielded_notes::{
    agent::{
        ClaimAction,
        HandOutOrder,
        HandOutSource,
        Holder,
    },
    chain::{
        self,
        AttestationBatch,
        to_address,
    },
    client,
    domain::note::LockOpening,
    error::{
        ClientError,
        ProverError,
    },
    wallet::{
        BuiltTransfer,
        Output,
    },
};

const ALICE: usize = 0;
const BOB: usize = 1;
const CAROL: usize = 2;

/// About 5% a year, reinvested daily: 1.37 basis points.
const DAILY_YIELD: u64 = 137 * BASIS_POINT / 100;

/// When each day opens, in hours UTC.
const OPENING_HOUR: u64 = 9;

/// Day 1's subscription orders, in USD at USD 1 a share. The fund's income
/// starts on day 2, so on day 1 a unit is worth one share, and each order is its
/// USD in units.
const SUBSCRIPTIONS: [(usize, u64); 3] = [(ALICE, 100), (BOB, 200), (CAROL, 300)];

#[tokio::test]
async fn day_one() {
    let (_, t) = trunk(
        "mmf_day_one",
        "Three investors subscribe privately",
        "How do subscriptions stay private? The fund opens an omnibus account beside its token. On day 1 Alice, Bob and Carol pass eligibility checks and subscribe for 100, 200 and 300 units. The transfer agent deposits the 600 units in one public deposit and hands them out privately in two transfers, and the transfer agent's register matches the account.",
        false,
    )
    .await;
    t.finish().await;
}

#[tokio::test]
async fn alice_pays_carol() {
    let (mut f, mut t) = trunk(
        "mmf_alice_pays_carol",
        "Alice transfers to Carol, approved by Alice's custodian",
        "Can investors transfer to each other, with custody approval? After the first day, Alice's custodian checks a transfer of 30 units to Carol and approves it, and the transfer goes through because both are eligible investors. Carol's wallet finds the units; the public sees only that a transfer happened.",
        false,
    )
    .await;
    day_two(&mut f, &mut t).await;
    approved_payment(&mut f, &mut t, ALICE, CAROL, 30 * SHARE).await;
    t.finish().await;
}

#[tokio::test]
async fn carol_redeems() {
    let (mut f, mut t) = trunk(
        "mmf_carol_redeems",
        "Carol redeems part of a holding",
        "What does the public see of redemptions? On day 2 Carol redeems 80 units by transferring them to the transfer agent, which to the public is one more transfer. The transfer agent takes the day's redemptions out of the account in one withdrawal at the day's price, the issuer burns the shares, and the register still matches the account.",
        false,
    )
    .await;
    day_two(&mut f, &mut t).await;
    let built = {
        let (view, env) = chain_now(&f).await;
        let carol = &f.investors[CAROL];
        carol
            .wallet
            .pay(
                &carol.signer,
                &view,
                &env,
                f.agent.owner(),
                f.agent.wallet.vpk(),
                80 * SHARE,
            )
            .expect("build the redemption")
    };
    let proved = relay(&f, &built).await;
    t.redeem(&mut f, CAROL, &proved).await;
    cut_off(&mut f, &mut t, &[]).await;

    // SPEC, Redemption, step 3: the agent withdraws the redeemed note to its own
    // address, burns the shares and pays the cash off-chain.
    let sender = f.h.client(AGENT);
    let view = sender.view().await.expect("read the chain");
    let env = sender.env().await.expect("read the pool");
    f.agent.read_feed(&view).expect("read the feed");
    let redemption = f
        .agent
        .redemptions(&view)
        .into_iter()
        .next()
        .expect("Carol's redemption");
    assert_eq!(redemption.investor_id, "INV-CAROL");
    let note = *f
        .agent
        .wallet
        .notes
        .iter()
        .find(|n| n.commitment == redemption.commitment)
        .expect("the redeemed note");
    let agent_address = f.h.account(AGENT);
    let witness = f
        .agent
        .wallet
        .withdraw(
            f.agent.signer(),
            &view,
            &env,
            &note,
            to_address(agent_address),
        )
        .expect("build the withdrawal");
    let before = f.h.balance(agent_address).await;
    let start = Instant::now();
    let submission = client::prove_withdraw(&prover(), &witness)
        .await
        .expect("prove the withdrawal");
    let proving = start.elapsed();
    let receipt = sender.submit(&submission).await.expect("the withdrawal");
    let paid = f.h.balance(agent_address).await - before;
    let proved = Proved::new(
        receipt,
        witness.public_inputs(),
        &submission,
        proving,
        Vec::new(),
        Vec::new(),
    );
    t.withdraw(&mut f, &proved).await;
    let receipt =
        f.h.token(AGENT)
            .burn(agent_address, U256::from(paid))
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
    t.burn(&mut f, &receipt).await;
    checkpoint(&mut f, &mut t).await;
    t.finish().await;
}

#[tokio::test]
async fn freeze_then_release() {
    let (mut f, mut t) = trunk(
        "mmf_freeze_then_release",
        "A freeze, then a release",
        "Can the transfer agent act on a sanctions hit, and undo it? On day 2 the transfer agent freezes Bob's holding, and Bob's transfer to Alice is refused. On day 3 the transfer agent lifts the freeze, and Bob transfers to Alice.",
        false,
    )
    .await;
    frozen_day(&mut f, &mut t).await;
    next_day(&mut f, &mut t).await;
    claim(&mut f, &mut t, Claim::Release, BOB).await;
    payment(&mut f, &mut t, BOB, ALICE, 50 * SHARE).await;
    t.finish().await;
}

#[tokio::test]
async fn freeze_then_seize() {
    let (mut f, mut t) = trunk(
        "mmf_freeze_then_seize",
        "A freeze, then a seizure",
        "Can the transfer agent act on a court order? On day 2 the transfer agent freezes Bob's holding, and Bob's transfer to Alice is refused. On day 3 the transfer agent seizes Bob's units into its own holding.",
        false,
    )
    .await;
    frozen_day(&mut f, &mut t).await;
    next_day(&mut f, &mut t).await;
    claim(&mut f, &mut t, Claim::Seize, BOB).await;
    t.finish().await;
}

#[tokio::test]
async fn lock_up() {
    let (mut f, mut t) = trunk(
        "mmf_lock_up",
        "A subscription with a lock-up",
        "Can the fund enforce lock-ups? On day 1 Carol receives 300 units held until day 3. Carol's transfer to Bob on day 2 is refused; on day 3 the lock-up has ended, and Carol transfers to Bob.",
        true,
    )
    .await;
    day_two(&mut f, &mut t).await;
    refused_payment(&mut f, &mut t, CAROL, BOB, 50 * SHARE).await;
    next_day(&mut f, &mut t).await;
    payment(&mut f, &mut t, CAROL, BOB, 50 * SHARE).await;
    t.finish().await;
}

/// Every story's start: the seed, then day 1. With `lock_up`, Carol's
/// hand-out is held until day 3, and the story forks there.
async fn trunk(
    scenario: &'static str,
    title: &str,
    summary: &str,
    lock_up: bool,
) -> (Fund, Trace) {
    let mut f = Fund::start();
    let mut t = Trace::begin(&f, scenario, title, summary).await;

    // Before day 1, the seed (SPEC, Deployment Parameters), as `common::seed`:
    // the agent attests its own owner value, padded; the issuer mints one share;
    // the agent deposits it into its own note and freezes it through the claim
    // path, so `U` never returns to 0.
    let (batch, attested) = attest(&mut f).await;
    let issued = issue(&f, SHARE).await;
    let (seed_approve, seed_deposit) = deposit(&mut f, SHARE, true).await;
    let (view, env) = chain_now(&f).await;
    f.agent.read_feed(&view).expect("read the feed");
    let built = f
        .agent
        .freeze_seed(&view, &env)
        .expect("build the seed's freeze");
    let freeze = relay(&f, &built).await;
    let seeded = Seeded {
        batch,
        attested,
        issued,
        approve: seed_approve,
        deposit: seed_deposit,
        freeze,
    };
    t.seed(&mut f, &seeded).await;

    next_day(&mut f, &mut t).await;
    let day_one = f.h.client(AGENT).env().await.expect("read the pool").epoch;

    // Onboarding, as `onboard_and_attest`: each investor's wallet builds a
    // registration, its custody signer signs it, and the agent checks it and
    // computes the owner value. The trace records each registration as the
    // message it is.
    let env = f.h.client(AGENT).env().await.expect("read the pool");
    let mut joined = Vec::new();
    for (i, investor) in f.investors.iter().enumerate() {
        let registration = investor.wallet.registration(&env, &investor.id);
        let signature = investor
            .signer
            .sign_registration(&registration)
            .expect("a registration of its own key");
        let owner = investor.register_with(&mut f.agent, &env);
        assert_eq!(owner, investor.owner());
        joined.push((i, registration, signature));
    }
    let (batch, receipts) = attest(&mut f).await;
    t.attest(&mut f, &joined, &batch, &receipts).await;

    // Subscription (SPEC, Subscription), as `aggregate_deposit`: the agent
    // closes the day's orders at the cut-off, the issuer mints the day's shares
    // once cash is confirmed, and the agent deposits them into its own note, one
    // public aggregate.
    cut_off(&mut f, &mut t, &SUBSCRIPTIONS).await;
    let day_total: u64 = SUBSCRIPTIONS.iter().map(|(_, usd)| usd * SHARE).sum();
    let issued = issue(&f, day_total).await;
    t.issue(&mut f, &issued).await;
    let (approve, proved) = deposit(&mut f, day_total, false).await;
    t.deposit(&mut f, &approve, &proved).await;

    // The hand-out tree, as `hand_out_held`: each transfer spends one of the
    // agent's notes and creates two, an investor's or an agent note a later
    // round splits again. A held order's transfer goes through the claim path.
    let orders: Vec<HandOutOrder> = SUBSCRIPTIONS
        .into_iter()
        .map(|(i, usd)| HandOutOrder {
            owner: f.investors[i].owner(),
            vpk: f.investors[i].vpk(),
            units: usd * SHARE,
            hold_until: (lock_up && i == CAROL).then_some(day_one + 2),
        })
        .collect();
    let plan = f.agent.plan_hand_out(&orders);
    let mut sent: Vec<BuiltTransfer> = Vec::with_capacity(plan.len());
    for step in plan {
        let (view, env) = chain_now(&f).await;
        f.agent.read_feed(&view).expect("read the feed");
        let source = match step.source {
            HandOutSource::Aggregate => f
                .agent
                .wallet
                .spendable(env.epoch)
                .into_iter()
                .find(|n| n.note.units == day_total)
                .expect("an agent note carrying the day's total"),
            HandOutSource::Output { transfer, index } => {
                let c = sent[transfer].outputs[index].commitment();
                *f.agent
                    .wallet
                    .notes
                    .iter()
                    .find(|n| n.commitment == c)
                    .expect("an earlier transfer's output")
            }
        };
        let built = f
            .agent
            .hand_out_transfer(&view, &env, source, step.outputs)
            .expect("build hand-out");
        let proved = relay(&f, &built).await;
        t.hand_out(&mut f, &proved).await;
        sent.push(built);
    }

    // The close: the agent's reconciliation and checkpoint. The fund's income
    // starts on day 2 (`day_two`).
    checkpoint(&mut f, &mut t).await;

    let positions = f.agent.positions();
    assert_eq!(positions.get("INV-ALICE"), Some(&(100 * SHARE)));
    assert_eq!(positions.get("INV-BOB"), Some(&(200 * SHARE)));
    assert_eq!(positions.get("INV-CAROL"), Some(&(300 * SHARE)));
    (f, t)
}

/// Day 2 of both freeze stories: the agent freezes Bob's note, and Bob's
/// payment to Alice fails.
async fn frozen_day(f: &mut Fund, t: &mut Trace) {
    day_two(f, t).await;
    claim(f, t, Claim::Freeze, BOB).await;
    refused_payment(f, t, BOB, ALICE, 50 * SHARE).await;
}

async fn next_day(f: &mut Fund, t: &mut Trace) {
    clock_to(f, 1, OPENING_HOUR).await;
    t.next_day(f).await;
}

/// Day 2 opens, and the fund reinvests the day's income before any order, so
/// that a deposit that day would not share it (SPEC, Subscription, step 2). The
/// fund's income starts on day 2: on day 1, before any investor holds units,
/// only the agent's frozen seed share would earn it.
async fn day_two(f: &mut Fund, t: &mut Trace) {
    next_day(f, t).await;
    let receipt =
        f.h.token(AGENT)
            .reinvest(vec![f.h.deployment.pool], U256::from(DAILY_YIELD))
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
    t.reinvest(f, &receipt).await;
}

/// The day's cut-off: the clock moves to `CUT_OFF_HOUR`, and the agent closes
/// the day's orders, `subscriptions` and any redemptions it has received.
async fn cut_off(f: &mut Fund, t: &mut Trace, subscriptions: &[(usize, u64)]) {
    clock_to(f, 0, CUT_OFF_HOUR).await;
    t.close_orders(f, subscriptions).await;
}

/// Moves the chain's clock to `hour` UTC, `days` days on, and mines a block
/// there. It mines a block first, so the time it reads is the node's now.
async fn clock_to(f: &Fund, days: u64, hour: u64) {
    f.h.mine().await;
    let now =
        f.h.client(AGENT)
            .env()
            .await
            .expect("read the pool")
            .timestamp;
    let day = shielded_notes::EPOCH_SECONDS;
    let target = (now / day + days) * day + hour * 3_600;
    assert!(target > now, "the clock moves forward");
    f.h.advance_seconds(target - now).await;
}

/// The chain and the pool as a relayer reads them now.
async fn chain_now(f: &Fund) -> (chain::ChainView, chain::PoolEnv) {
    let relayer = f.h.client(RELAYER);
    (
        relayer.view().await.expect("read the chain"),
        relayer.env().await.expect("read the pool"),
    )
}

/// The agent's next attestation batch, as `attest_due`, with its receipts.
async fn attest(f: &mut Fund) -> (AttestationBatch, Vec<TransactionReceipt>) {
    let client = f.h.client(AGENT);
    let env = client.env().await.expect("read the pool");
    let view = client.view().await.expect("read the chain");
    let public = holding_publicly(&f.h, &f.agent).await;
    let round = f
        .agent
        .attestation_batch(&view, &env, &public, 0)
        .expect("build the attestation batch");
    assert!(round.over_cap.is_empty(), "within the investor cap");
    let receipts =
        chain::add_attestations(&f.h.provider(AGENT), &f.h.deployment, &round.batch)
            .await
            .expect("attest");
    (round.batch, receipts)
}

/// The issuer's side of a deposit of `units`, as `mint_for_deposit`: it
/// allowlists the agent and mints exactly the shares the deposit pulls,
/// ceil(units * m / S). The agent's approval goes with its deposit.
async fn issue(f: &Fund, units: u64) -> Vec<TransactionReceipt> {
    let token = f.h.token(AGENT);
    let agent = f.h.account(AGENT);
    let m = chain::pool_totals(&f.h.provider(AGENT), &f.h.deployment)
        .await
        .expect("read the pool's totals")
        .multiplier;
    let shares = (U256::from(units) * m).div_ceil(U256::from(shielded_notes::S));
    vec![
        token
            .setAllowlisted(agent, true)
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap(),
        token
            .mint(agent, shares)
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap(),
    ]
}

/// The agent approves the pool and deposits `units` into its own owner value:
/// the seed, or the day's aggregate. It proves and sends the deposit itself, as
/// the deposit's funding address.
async fn deposit(f: &mut Fund, units: u64, seed: bool) -> (TransactionReceipt, Proved) {
    let approve =
        f.h.token(AGENT)
            .approve(f.h.deployment.pool, U256::MAX)
            .send()
            .await
            .unwrap()
            .get_receipt()
            .await
            .unwrap();
    let sender = f.h.client(AGENT);
    let view = sender.view().await.expect("read the chain");
    let env = sender.env().await.expect("read the pool");
    f.agent.read_feed(&view).expect("read the feed");
    let funder = to_address(f.h.account(AGENT));
    let (witness, payload) = if seed {
        f.agent.seed_deposit(&view, &env, units, funder)
    } else {
        f.agent
            .wallet
            .deposit(f.agent.signer(), &view, &env, units, funder)
    }
    .expect("build the deposit");
    let start = Instant::now();
    let submission = client::prove_deposit(&prover(), &witness, &payload)
        .await
        .expect("prove the deposit");
    let proving = start.elapsed();
    let receipt = sender.submit(&submission).await.expect("the deposit");
    let proved = Proved::new(
        receipt,
        witness.public_inputs(),
        &submission,
        proving,
        payload,
        vec![witness.commitment],
    );
    (approve, proved)
}

/// The owner proves a transfer and hands the relayer only the submission.
async fn relay(f: &Fund, built: &BuiltTransfer) -> Proved {
    let start = Instant::now();
    let submission = client::prove_transfer(&prover(), built)
        .await
        .expect("prove the transfer");
    let proving = start.elapsed();
    let receipt =
        f.h.client(RELAYER)
            .submit(&submission)
            .await
            .expect("the transfer");
    Proved::new(
        receipt,
        built.witness.public_inputs(),
        &submission,
        proving,
        built.payload.clone(),
        built.witness.commitments_out.to_vec(),
    )
}

/// The agent reconciles its register against the pool and checkpoints it.
async fn checkpoint(f: &mut Fund, t: &mut Trace) {
    let view = f.h.client(AGENT).view().await.expect("read the chain");
    f.agent.read_feed(&view).expect("read the feed");
    let remainder = assert_register_reconciles(&f.h, &mut f.agent).await;
    let env = f.h.client(AGENT).env().await.expect("read the pool");
    let receipt = chain::checkpoint(
        &f.h.provider(AGENT),
        &f.h.deployment,
        env.epoch,
        f.agent.register_hash(env.epoch),
        f.agent.total_units(),
    )
    .await
    .expect("checkpoint");
    t.checkpoint(f, &receipt, remainder).await;
}

/// An owner-path payment, the wallet's custody signer signing in one go.
async fn payment(f: &mut Fund, t: &mut Trace, from: usize, to: usize, units: u64) {
    let built = {
        let (view, env) = chain_now(f).await;
        let (payer, payee) = (&f.investors[from], &f.investors[to]);
        payer
            .wallet
            .pay(
                &payer.signer,
                &view,
                &env,
                payee.owner(),
                payee.vpk(),
                units,
            )
            .expect("build the payment")
    };
    let proved = relay(f, &built).await;
    t.pay(f, from, to, &proved).await;
}

/// A payment the custodian approves first (SPEC, Transaction Plan): the wallet
/// fixes the plan, the custody signer rebuilds its digest from the fields and
/// the output openings and signs it, and the wallet finishes the witness
/// against the chain as it is then.
async fn approved_payment(
    f: &mut Fund,
    t: &mut Trace,
    from: usize,
    to: usize,
    units: u64,
) {
    let (view, env) = chain_now(f).await;
    let (payer, payee) = (&f.investors[from], &f.investors[to]);
    let input = payer
        .wallet
        .spendable(env.epoch)
        .into_iter()
        .filter(|n| n.note.units >= units)
        .min_by_key(|n| n.note.units)
        .expect("a note that covers the payment");
    let change = input.note.units - units;
    let outputs = [
        Output {
            owner: payee.owner(),
            units,
            lock_terms: LockOpening::NONE,
            vpk: payee.vpk(),
        },
        Output {
            owner: payer.owner(),
            units: change,
            lock_terms: LockOpening::NONE,
            vpk: payer.vpk(),
        },
    ];
    let pending = payer
        .wallet
        .prepare_transfer(&env, vec![input], outputs)
        .expect("prepare the payment");
    let request = json!({
        "pay": INVESTORS[to].label,
        "units": (units / SHARE).to_string(),
        "from_note_units": (input.note.units / SHARE).to_string(),
        "change_units": (change / SHARE).to_string(),
        "to_owner_value": chain::b256(payee.owner()).to_string(),
        "recipient_attested": view
            .attestation_of(payee.owner(), env.epoch, env.min_accepted_generation)
            .is_some(),
        "valid_until_epoch": pending.plan.expiry / shielded_notes::EPOCH_SECONDS,
        "plan_digest": chain::b256(pending.plan.digest()).to_string(),
    });
    let signature = payer
        .signer
        .sign_plan(&pending.plan, &pending.outputs)
        .expect("the custody signer signs");
    t.approve(f, from, to, request, &signature).await;

    let (view, env) = chain_now(f).await;
    let built = pending
        .finish(signature, &view, &env)
        .expect("finish the payment");
    let proved = relay(f, &built).await;
    t.pay(f, from, to, &proved).await;
}

/// A payment whose units are locked: the wallet refuses it, and, with real
/// proofs, so does the circuit if the wallet tries anyway. Nothing is sent.
async fn refused_payment(
    f: &mut Fund,
    t: &mut Trace,
    from: usize,
    to: usize,
    units: u64,
) {
    let (view, env) = chain_now(f).await;
    f.investors[from].wallet.scan(&view);
    let (payer, payee) = (&f.investors[from], &f.investors[to]);
    let wallet = payer
        .wallet
        .pay(
            &payer.signer,
            &view,
            &env,
            payee.owner(),
            payee.vpk(),
            units,
        )
        .err()
        .expect("the wallet refuses");
    let locked = *payer
        .wallet
        .notes
        .iter()
        .find(|n| !n.spent && n.note.units > 0)
        .expect("the locked note");
    let circuit: Value = if use_mock_proofs() {
        json!("not tried: mock proofs check no circuit")
    } else {
        let attempt = payer.wallet.transfer(
            &payer.signer,
            &view,
            &env,
            vec![locked],
            [
                Output {
                    owner: payee.owner(),
                    units,
                    lock_terms: LockOpening::NONE,
                    vpk: payee.vpk(),
                },
                Output {
                    owner: payer.owner(),
                    units: locked.note.units - units,
                    lock_terms: LockOpening::NONE,
                    vpk: payer.vpk(),
                },
            ],
        );
        match attempt {
            Err(e) => json!(format!("the wallet will not build it: {e}")),
            Ok(built) => match client::prove_transfer(&prover(), &built).await {
                Err(ClientError::Prover(ProverError::Unsatisfied {
                    assertion, ..
                })) => {
                    json!(format!(
                        "no proof exists: the circuit asserts \"{assertion}\""
                    ))
                }
                other => panic!("the circuit should refuse a locked note: {other:?}"),
            },
        }
    };
    let attempt = json!({
        "tried": format!("pay {} {} units", INVESTORS[to].label, units / SHARE),
        "wallet": format!("{wallet}"),
        "circuit": circuit,
        "spendable_units": (payer.wallet.balance(env.epoch) / SHARE).to_string(),
        "locked_units": (locked.note.units / SHARE).to_string(),
    });
    t.refuse(f, from, to, units, attempt).await;
}

/// The agent's claim on an investor's one note, sent by the relayer.
async fn claim(f: &mut Fund, t: &mut Trace, claim: Claim, investor: usize) {
    let (view, env) = chain_now(f).await;
    f.agent.read_feed(&view).expect("read the feed");
    let id = f.investors[investor].id.clone();
    let target = f
        .agent
        .register
        .iter()
        .find(|e| {
            !e.spent
                && e.note.units > 0
                && e.holder.as_ref().map(Holder::as_str) == Some(&id)
        })
        .expect("the investor's note")
        .commitment;
    let action = match claim {
        Claim::Freeze => ClaimAction::Freeze,
        Claim::Release => ClaimAction::Release,
        Claim::Seize => ClaimAction::Seize {
            to: f.agent.owner(),
            to_vpk: f.agent.wallet.vpk(),
        },
    };
    let built = f
        .agent
        .claim(&view, &env, target, action)
        .expect("build the claim");
    let proved = relay(f, &built).await;
    t.claim(f, claim, investor, &proved).await;
}
