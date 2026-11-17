//! Test-side `ProofBackend` selector. Picks `BBProver` (real proofs) or
//! `MockProofBackend` (empty bytes) based on `RDR_USE_MOCK_PROOFS=1`.
//!
//! The on-chain verifier choice is controlled by the same env var via
//! `AnvilHarness::start(use_mock)`, so the backend in this module and the
//! deployed verifier always agree.

use std::path::PathBuf;

use resilient_disbursement_rails::{
    adapters::{
        bb_prover::BBProver,
        mock_proof::MockProofBackend,
    },
    error::ProofError,
    ports::proof::ProofBackend,
    types::{
        ClaimWitness,
        PoolWithdrawWitness,
    },
};

/// Returns `true` when the `RDR_USE_MOCK_PROOFS=1` env var is set. Tests
/// that strictly require real proofs (cross-card-spend, wrong-recipient)
/// gate on this and skip in mock mode.
pub fn is_mock_mode() -> bool {
    matches!(
        std::env::var("RDR_USE_MOCK_PROOFS").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    )
}

/// Enum dispatch over the two ProofBackend implementations. Avoids
/// monomorphizing the Relay generics across every test.
pub enum TestBackend {
    Mock(MockProofBackend),
    Real(BBProver, ProverInputs),
}

/// The tracked `circuits/*/Prover.toml` files, which `BBProver` overwrites on every
/// proof. Dropping this writes them back.
pub struct ProverInputs(Vec<(PathBuf, String)>);

impl ProverInputs {
    fn snapshot(project_root: &std::path::Path) -> Self {
        Self(
            ["claim", "withdraw"]
                .map(|circuit| {
                    let path = project_root
                        .join("circuits")
                        .join(circuit)
                        .join("Prover.toml");
                    let text =
                        std::fs::read_to_string(&path).expect("a tracked Prover.toml");
                    (path, text)
                })
                .into(),
        )
    }
}

impl Drop for ProverInputs {
    fn drop(&mut self) {
        for (path, text) in &self.0 {
            std::fs::write(path, text).expect("Prover.toml restores");
        }
    }
}

impl TestBackend {
    pub fn from_env() -> Self {
        if is_mock_mode() {
            Self::Mock(MockProofBackend)
        } else {
            let project_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let inputs = ProverInputs::snapshot(&project_root);
            Self::Real(BBProver::new(project_root), inputs)
        }
    }
}

impl ProofBackend for TestBackend {
    fn generate_claim_proof(
        &self,
        witness: &ClaimWitness,
    ) -> Result<Vec<u8>, ProofError> {
        match self {
            Self::Mock(b) => b.generate_claim_proof(witness),
            Self::Real(b, _) => b.generate_claim_proof(witness),
        }
    }
    fn generate_pool_withdraw_proof(
        &self,
        witness: &PoolWithdrawWitness,
    ) -> Result<Vec<u8>, ProofError> {
        match self {
            Self::Mock(b) => b.generate_pool_withdraw_proof(witness),
            Self::Real(b, _) => b.generate_pool_withdraw_proof(witness),
        }
    }
}
