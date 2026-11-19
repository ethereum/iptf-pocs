//! The two demo zones. A `Program` is what a zone's guests fix and the guests themselves, known
//! before deployment; a `Zone` adds what its deployment left on chain.
use crate::{
    chain::Deployment,
    prove::image,
};
use zone_core::{
    Hash,
    model::config::BatchConfig,
};

/// A zone before deployment: its statements' fixed values, its guests, and the demo's
/// host-side choices for it.
pub struct Program {
    /// The zone's name; `Deploy.s.sol` reads the zone's inputs under `*_<name>` keys.
    pub name: &'static str,
    pub fixed: &'static deploy::Fixed,
    pub leg_id: [u32; 8],
    pub leg_elf: &'static [u8],
    pub batch_id: [u32; 8],
    pub batch_elf: &'static [u8],
    /// The anvil account that deploys the zone, at the nonces `fixed.policy` assumes.
    pub deployer: usize,
    /// The anvil accounts of committee parties 1 to 3, the `approvals_<name>` of
    /// `deployments.toml`.
    pub approvers: [usize; 3],
    /// Committee party `k` holds the secret key `[committee_seed + k; 32]`.
    pub committee_seed: u8,
    /// The sequencer key's secret is `[sequencer_seed; 32]`.
    pub sequencer_seed: u8,
    /// The GBP, EUR and T-bill agents hold `[agent_seed; 32]`, `[agent_seed + 1; 32]` and
    /// `[agent_seed + 2; 32]`.
    pub agent_seed: u8,
}

impl Program {
    pub fn leg_key(&self) -> Hash {
        image(self.leg_id)
    }

    pub fn batch_key(&self) -> Hash {
        image(self.batch_id)
    }

    /// What the zone's batch statement fixes.
    pub fn cfg(&self) -> BatchConfig {
        self.fixed.batch(self.leg_key())
    }
}

pub static A: Program = Program {
    name: "a",
    fixed: &deploy::A,
    leg_id: methods::LEG_A_ID,
    leg_elf: methods::LEG_A_ELF,
    batch_id: methods_batch::BATCH_A_ID,
    batch_elf: methods_batch::BATCH_A_ELF,
    deployer: 0,
    approvers: [2, 3, 4],
    committee_seed: 0xc0,
    sequencer_seed: 0x5a,
    agent_seed: 0x61,
};

pub static B: Program = Program {
    name: "b",
    fixed: &deploy::B,
    leg_id: methods::LEG_B_ID,
    leg_elf: methods::LEG_B_ELF,
    batch_id: methods_batch::BATCH_B_ID,
    batch_elf: methods_batch::BATCH_B_ELF,
    deployer: 10,
    approvers: [12, 13, 14],
    committee_seed: 0xd0,
    sequencer_seed: 0x5b,
    agent_seed: 0x64,
};

/// A deployed zone: what its statements fix, and where its contracts are.
#[derive(Clone, Copy)]
pub struct Zone {
    pub program: &'static Program,
    pub cfg: BatchConfig,
    pub deployment: Deployment,
}
