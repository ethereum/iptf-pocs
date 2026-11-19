//! The values the leg and batch statements of each demo zone fix (SPEC 5.1, 5.3), as
//! constants that the guests compile in. Both zones run on one anvil chain and register with
//! one EEZ. Addresses the statements do not fix (EEZ, verifier, adapter, token) come from the
//! deployment at run time.
#![no_std]
use zone_core::{
    Hash,
    ZoneHasher,
    model::config::{
        BatchConfig,
        LegConfig,
        Partner,
        ZoneParams,
    },
    primitives::hash::zone_id,
};

pub const CHAIN_ID: u64 = 31_337;
/// 2026-11-11, the UTC day both demo zones start.
pub const D0: u32 = 20_768;
/// The policy contract's `VKEY`.
pub const VKEY_CONSTANT: Hash = {
    let mut h = [0u8; 32];
    h[31] = 1;
    h
};

/// What a zone's statements fix, besides the leg program key, which comes from its guest
/// build.
pub struct Fixed {
    /// The policy contract: a CREATE address of the zone's deployer, so the zone ID is
    /// known before any program key (SPEC 6.1).
    pub policy: [u8; 20],
    pub sequencer: [u8; 20],
    /// The sequencer's BIP-340 key, which signs the zone's public inputs hash in a joint post.
    pub sequencer_key: Hash,
    /// BIP-340 keys of committee parties 1 to 3.
    pub committee: [Hash; 3],
    /// The zone hasher of `zone_id(CHAIN_ID, policy)`, and the SPEC 4.2 defaults.
    pub leg: LegConfig,
    /// The other zone of the demo, the one zone this zone settles cross-zone deals with.
    pub partner: Partner,
}

/// A demo zone's policy contract and sequencer address.
struct Addresses {
    policy: [u8; 20],
    sequencer: [u8; 20],
}

impl Fixed {
    const fn new(
        own: Addresses,
        sequencer_key: Hash,
        committee: [Hash; 3],
        partner: Addresses,
    ) -> Self {
        Self {
            policy: own.policy,
            sequencer: own.sequencer,
            sequencer_key,
            committee,
            leg: LegConfig {
                zh: ZoneHasher::new(zone_id(CHAIN_ID, own.policy)),
                params: ZoneParams::defaults(D0),
            },
            partner: Partner {
                zone_id: zone_id(CHAIN_ID, partner.policy),
                policy: partner.policy,
                sequencer: partner.sequencer,
            },
        }
    }

    /// What the batch statement fixes, with the zone's leg program key.
    pub const fn batch(&self, leg_key: Hash) -> BatchConfig {
        BatchConfig {
            leg: self.leg,
            leg_key,
            committee: self.committee,
            sequencer: self.sequencer,
            policy: self.policy,
            vkey_constant: VKEY_CONSTANT,
            sequencer_key: self.sequencer_key,
            partner: self.partner,
        }
    }
}

const ZONE_A: Addresses = Addresses {
    policy: hex("Cf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"),
    sequencer: hex("70997970C51812dc3A010C7d01b50e0d17dc79C8"),
};

const ZONE_B: Addresses = Addresses {
    policy: hex("CABEe62adFB2a4d4172Fc2F7536f324FC52C274a"),
    sequencer: hex("71bE63f3384f5fb98995898A86B02Fb2426c5788"),
};

/// Zone A, whose partner is zone B. Anvil account 0 deploys EEZ, the verifier, the adapter,
/// the policy contract and the token at nonces 0 to 4. Anvil account 1 sequences, and its
/// sequencer key's secret is `[0x5a; 32]`. The committee's secret keys are `[0xc1; 32]` to
/// `[0xc3; 32]`.
///
/// A static: the hasher's midstates and empty-subtree roots are computed at compile time.
#[allow(long_running_const_eval)]
pub static A: Fixed = Fixed::new(
    ZONE_A,
    hex("9c5530e4385ebc41cdaf8257edf9a2baaf8506a4099103211e6ed7382103ed67"),
    [
        hex("f4f6a5667475b3b52468751c478faad9ea15075c79adeca9f5288311ef176443"),
        hex("e90f208fb3cf3a276404b8213af59fa30bff2aa1fb92cc2c7f433a9f0331d123"),
        hex("438a4f623099e7c238970a8481b03d449fd45cc2c2185e739b28f28ce5342bb3"),
    ],
    ZONE_B,
);

/// Zone B, registered with zone A's EEZ, and zone A's partner. Anvil account 10 deploys the
/// verifier, the adapter, the policy contract and the token at nonces 0 to 3. Anvil account
/// 11 sequences, and its sequencer key's secret is `[0x5b; 32]`. The committee's secret keys
/// are `[0xd1; 32]` to `[0xd3; 32]`.
#[allow(long_running_const_eval)]
pub static B: Fixed = Fixed::new(
    ZONE_B,
    hex("1fd22aba903a3ee542ba62dca598bd19da4e0af9001ff0d5cefbb3878b2aaaf4"),
    [
        hex("0612c5e8c98a9677a2ddd13770e26f5f1e771a088c88ce519a1e1b65872423f9"),
        hex("5d1f8700144cd0a31d30a474a10931182fa5017dece7db9c7b78f30ccbadbe60"),
        hex("eca87a7d6bbc63f9316c3c5a1d2fda977fe17dd68a713230e47cdf4f8f6aa002"),
    ],
    ZONE_A,
);

/// Parses `2N` hex digits.
pub const fn hex<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    assert!(b.len() == 2 * N, "hex length");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("hex"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{
        Address,
        address,
    };

    #[test]
    fn policy_addresses_are_the_deployers_create_addresses() {
        // Anvil accounts 0 and 10, at the nonce `Deploy.s.sol` deploys the policy contract with.
        let a = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266").create(3);
        let b = address!("Bcd4042DE499D14e55001CcbB24a551F3b954096").create(2);
        assert_eq!(Address::from(A.policy), a);
        assert_eq!(Address::from(B.policy), b);
    }

    #[test]
    fn each_zone_is_the_other_zones_partner() {
        for (z, p) in [(&A, &B), (&B, &A)] {
            assert_eq!(z.partner.zone_id, *p.leg.zh.zone_id());
            assert_eq!(
                (z.partner.policy, z.partner.sequencer),
                (p.policy, p.sequencer)
            );
        }
    }

    #[test]
    fn sequencer_keys_are_those_of_the_documented_secrets() {
        for (z, secret) in [(&A, 0x5a), (&B, 0x5b)] {
            let sk =
                k256::schnorr::SigningKey::from_bytes(&[secret; 32]).expect("a scalar");
            assert_eq!(zone_core::crypto::sig::public(&sk), z.sequencer_key);
        }
    }
}
