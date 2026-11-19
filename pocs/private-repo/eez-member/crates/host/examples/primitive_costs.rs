//! Guest cycle costs of the primitives, then a succinct proof and its Groth16 wrap.
use k256::{
    ProjectivePoint,
    Scalar,
    elliptic_curve::PrimeField,
    schnorr::SigningKey,
};
use methods::{
    BENCH_ELF,
    BENCH_ID,
};
use risc0_zkvm::{
    ExecutorEnv,
    ProverOpts,
    default_executor,
    default_prover,
};
use std::time::Instant;
use zone_core::crypto::{
    daykey,
    sig,
};

fn main() {
    let sk = SigningKey::from_bytes(&[1; 32]).unwrap();
    let digest = [2u8; 32];
    let mut input = Vec::new();
    input.extend_from_slice(&sig::public(&sk));
    input.extend_from_slice(&digest);
    input.extend_from_slice(&sig::sign(&sk, &digest, &[0; 32]));
    input.extend_from_slice(&Scalar::from(12_345u64).to_repr());
    input.extend_from_slice(&daykey::compress(
        &(ProjectivePoint::GENERATOR * Scalar::from(777u64)),
    ));
    let env = || {
        ExecutorEnv::builder()
            .write(&input)
            .unwrap()
            .build()
            .unwrap()
    };

    let t = Instant::now();
    let session = default_executor().execute(env(), BENCH_ELF).unwrap();
    let cycles: Vec<(String, u64)> = session.journal.decode().unwrap();
    for (n, c) in &cycles {
        println!("{c:>10}  {n}");
    }
    println!(
        "total user cycles {}, segments {}, executed in {:?}",
        session.cycles(),
        session.segments.len(),
        t.elapsed()
    );
    if std::env::args().any(|a| a == "--execute") {
        return;
    }

    let split = std::env::args().any(|a| a == "--split");
    let runs = if split {
        vec![
            ("composite", ProverOpts::composite()),
            ("succinct", ProverOpts::succinct()),
        ]
    } else {
        vec![
            ("succinct", ProverOpts::succinct()),
            ("groth16", ProverOpts::groth16()),
        ]
    };
    for (name, opts) in runs {
        let t = Instant::now();
        let info = default_prover()
            .prove_with_opts(env(), BENCH_ELF, &opts)
            .unwrap();
        let took = t.elapsed();
        info.receipt.verify(BENCH_ID).unwrap();
        let seal = bincode_len(&info.receipt);
        println!(
            "{name}: proved+verified in {took:?}, receipt ~{seal} bytes, kind {:?}",
            kind(&info.receipt)
        );
    }
}

fn kind(r: &risc0_zkvm::Receipt) -> &'static str {
    use risc0_zkvm::InnerReceipt::*;
    match &r.inner {
        Composite(_) => "composite",
        Succinct(_) => "succinct",
        Groth16(_) => "groth16",
        Fake(_) => "fake",
        _ => "other",
    }
}

fn bincode_len(r: &risc0_zkvm::Receipt) -> usize {
    use risc0_zkvm::InnerReceipt::*;
    match &r.inner {
        Succinct(s) => s.seal.len() * 4,
        Groth16(g) => g.seal.len(),
        _ => 0,
    }
}
