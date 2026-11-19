//! The end-to-end demo of SPEC 6 on anvil. `--mode native` (default) runs every statement
//! natively with mock seals; `--mode prove` makes RISC Zero receipts (fake under
//! `RISC0_DEV_MODE=1`, real otherwise) and verifies Groth16 seals on chain.
//! `STOP_AFTER=swap` stops after the swap. `--zone b` deploys zone A, then runs the demo in
//! zone B, which registers with zone A's EEZ. `--cross-zone` deploys both zones and settles a
//! swap with one leg in each in one joint post (README, "Cross-zone extension").
use anyhow::{
    Context,
    Result,
};
use host::{
    chain::Verifier,
    prove::Mode,
    scenario::{
        self,
        Scenario,
    },
    zone,
};

/// Runs the demo on a thread with a 64 MiB stack; a scenario overflows the default 8 MiB.
fn main() -> Result<()> {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(demo)
        .context("demo thread")?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn demo() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let flag = |name: &str| {
        let i = args.iter().position(|a| a == name)?;
        args.get(i + 1).map(String::as_str)
    };
    let mode = match flag("--mode") {
        Some("prove") => Mode::Prove,
        _ => Mode::Native,
    };
    let dev_mode = std::env::var("RISC0_DEV_MODE").is_ok_and(|v| v == "1");
    let verifier = if mode == Mode::Native || dev_mode {
        Verifier::Mock
    } else {
        Verifier::Groth16
    };
    println!(
        "mode {mode:?}, mock verifier {}",
        verifier == Verifier::Mock
    );

    let mut s = Scenario::deploy(mode, verifier).context("deployment")?;
    if args.iter().any(|a| a == "--cross-zone") {
        return cross_zone(s, verifier);
    }
    if flag("--zone") == Some("b") {
        s = s.join(&zone::B, verifier).context("zone B deployment")?;
    }
    println!("deployed; rollup {}", s.rollup_id());

    let t = s
        .register_assets_and_members()
        .context("assets and members")?;
    println!("batch {}: 3 assets, 2 members", t.batch_time);

    let t = s.list_owners_and_rules().context("owners and rules")?;
    println!("batch {}: 6 owners, 8 rules", t.batch_time);

    let t = s.issue().context("issue")?;
    println!(
        "batch {}: issued 1,000,000 GBP to Alice and 1,000,000 EUR to Bob",
        t.batch_time
    );

    let swap = s.swap().context("swap")?;
    println!("batch {}: swap settled", swap.batch_time);
    println!(
        "  Alice GBP {} EUR {}; Bob GBP {} EUR {}",
        swap.alice_gbp, swap.alice_eur, swap.bob_gbp, swap.bob_eur
    );
    if std::env::var("STOP_AFTER").is_ok_and(|v| v == "swap") {
        return Ok(());
    }

    let shield = s.deposit_and_shield().context("deposit and shield")?;
    println!("deposit of 500,000 T-bill tokens appended");
    println!(
        "batch {}: shielded; Alice T-bill {}",
        shield.batch_time, shield.alice_tbill
    );

    let draw = s.draw().context("draw")?;
    println!(
        "batch {}: draw settled; repayment {}; Alice GBP {} T-bill {}",
        draw.batch_time, draw.repayment, draw.alice_gbp, draw.alice_tbill
    );

    let repay = s.repay().context("repay")?;
    println!(
        "batch {}: repaid; Alice GBP {} T-bill {}; Bob GBP {}",
        repay.batch_time, repay.alice_gbp, repay.alice_tbill, repay.bob_gbp
    );

    let payout = s.unshield_and_pay_out().context("unshield and payout")?;
    println!(
        "batch {}: unshielded; paid out record {}; Alice holds {} tokens on Ethereum",
        payout.batch_time, payout.record_id, payout.alice_tokens
    );

    let forced = s.forced_inclusion().context("forced inclusion")?;
    println!(
        "batch {} by Bob: forced transfer of 5,000 EUR applied; Alice EUR {}",
        forced.batch_time, forced.alice_eur
    );

    let resumed = s.halt_and_resume().context("halt and resume")?;
    println!("halted one hour and resumed; h = {}", resumed.halt_total);

    let disclosed = s.disclose().context("disclosure")?;
    println!(
        "regulator read {} of Alice's leg plaintexts for day {}",
        disclosed.legs_read, disclosed.day
    );

    let claimed = s
        .claim_after_missed_repayment()
        .context("claim after a missed repayment")?;
    println!(
        "batch {}: Alice missed a repayment; Bob claimed {} T-bills; Bob T-bill {}",
        claimed.batch_time, claimed.collateral, claimed.bob_tbill_after
    );

    let voided = s.void_inbox_match().context("void inbox match")?;
    println!(
        "batch {}: Bob's inbox match void, its note already spent; Alice EUR {}",
        voided.batch_time, voided.alice_eur_after
    );

    let switched = s.switch_adapter().context("adapter switch")?;
    println!(
        "adapter {} chosen; batch {} through the old adapter, batch {} through the new one",
        switched.new_adapter,
        switched.before_timelock.batch_time,
        switched.after_timelock.batch_time
    );
    Ok(())
}

/// Zone B joins zone A's EEZ; Alice pays Bob GBP in zone A and Bob pays Alice EUR in zone B,
/// both legs settled in one joint post; each zone's regulator reads its leg.
fn cross_zone(mut a: Scenario, verifier: Verifier) -> Result<()> {
    let mut b = a.join(&zone::B, verifier).context("zone B deployment")?;
    println!(
        "deployed; zone A rollup {}, zone B rollup {}",
        a.rollup_id(),
        b.rollup_id()
    );
    scenario::issue_in_both(&mut a, &mut b).context("issue in both zones")?;
    println!("each zone: issued 1,000,000 GBP to Alice and 1,000,000 EUR to Bob");

    let [in_a, in_b] =
        scenario::cross_zone_swap(&mut a, &mut b).context("cross-zone swap")?;
    println!(
        "joint batch {}: cross-zone swap settled in both zones",
        in_a.batch_time
    );
    println!(
        "  zone A: Alice GBP {} Bob GBP {}; zone B: Alice EUR {} Bob EUR {}",
        in_a.alice_gbp, in_a.bob_gbp, in_b.alice_eur, in_b.bob_eur
    );

    let day = (a.clock.now() / 86_400) as u32;
    let read_a = a.disclose().context("zone A disclosure")?;
    let read_b = b
        .disclose_of(b.bob.entity, b.bob.ak, day)
        .context("zone B disclosure")?;
    println!(
        "zone A's regulator read {} of Alice's legs; zone B's read {} of Bob's",
        read_a.legs_read, read_b.legs_read
    );
    Ok(())
}
