//! Values a statement fixes (SPEC 5.1, 5.3). They are compile-time constants of each guest
//! and never come from a witness.
use crate::primitives::hash::{
    Hash,
    ZoneHasher,
    ZoneId,
};

pub const SECONDS_PER_DAY: u64 = 86_400;

/// The parameters of SPEC 4.2 that are not set per collateral asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneParams {
    pub cadence: u64,
    pub skew: u64,
    pub anchor_age: u64,
    pub window: u64,
    pub force_delay: u64,
    pub grace: u64,
    pub adapter_timelock: u64,
    pub slots: u32,
    pub days: u32,
    pub d0: u32,
}

impl ZoneParams {
    /// The defaults of SPEC 4.2, with `d_0` set by the deployment.
    pub const fn defaults(d0: u32) -> Self {
        Self {
            cadence: 30,
            skew: 300,
            anchor_age: 480,
            window: 900,
            force_delay: 600,
            grace: 1800,
            adapter_timelock: 2 * SECONDS_PER_DAY,
            slots: 32,
            days: 16_384,
            d0,
        }
    }

    /// `settle = window + force_delay + cadence`.
    pub const fn settle(&self) -> u64 {
        self.window + self.force_delay + self.cadence
    }
}

/// What the leg statement fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegConfig {
    /// The zone's hasher, from its zone ID.
    pub zh: ZoneHasher,
    pub params: ZoneParams,
}

/// The one other zone a zone settles cross-zone deals with in a joint post (README,
/// "Cross-zone extension"). The statement fixes no program key of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Partner {
    /// `zone_id` of the partner, from the chain ID and `policy`.
    pub zone_id: ZoneId,
    /// The partner's policy contract, the target of its call in a joint post.
    pub policy: [u8; 20],
    /// The partner's sequencer, which may send a joint post.
    pub sequencer: [u8; 20],
}

/// What the batch statement fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchConfig {
    pub leg: LegConfig,
    /// The leg program key: the leg guest's image ID.
    pub leg_key: Hash,
    /// BIP-340 keys of committee parties 1 (regulator), 2 (members' nominee), 3 (independent).
    pub committee: [Hash; 3],
    pub sequencer: [u8; 20],
    pub policy: [u8; 20],
    /// The fixed nonzero constant the policy contract reports as its proof adapter's vkey.
    pub vkey_constant: Hash,
    /// The BIP-340 key of the sequencer, which signs this zone's public inputs hash in a joint
    /// post.
    pub sequencer_key: Hash,
    pub partner: Partner,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bounds_hold() {
        let p = ZoneParams::defaults(0);
        assert_eq!(p.settle(), 1530, "25.5 min");
        assert!(p.grace >= p.window + p.force_delay, "4.2 grace");
        assert!(
            p.window >= p.anchor_age + 2 * p.cadence + p.skew,
            "4.2 window"
        );
        assert!(p.anchor_age >= p.skew);
        // 4.2: adapter_timelock > max_tenor + grace + cadence + skew + 2·settle, max_tenor 1 day.
        assert!(
            p.adapter_timelock
                > SECONDS_PER_DAY + p.grace + p.cadence + p.skew + 2 * p.settle()
        );
        assert!(p.days.is_power_of_two());
    }
}
