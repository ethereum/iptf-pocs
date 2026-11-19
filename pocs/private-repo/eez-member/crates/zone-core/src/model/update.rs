//! Registry entries and registry updates (SPEC 4.6).
use crate::{
    crypto::{
        daykey::Point33,
        sig::{
            self,
            Sig,
        },
    },
    model::leg::Reader,
    primitives::{
        hash::{
            Hash,
            Tag,
            ZoneHasher,
        },
        sizes::{
            COMMITTEE_SIG,
            HASH,
            PARAMS,
            POINT,
            SIG,
            UPDATE,
            UPDATE_HEAD,
        },
    },
};
use alloc::vec::Vec;

/// Leaf of `rules_root` or `allow_root`.
pub const ON: Hash = leaf_state(1);
pub const OFF: Hash = leaf_state(2);
pub const UNSET: Hash = [0u8; 32];

const fn leaf_state(s: u8) -> Hash {
    let mut h = [0u8; 32];
    h[31] = s;
    h
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize,
)]
pub struct Params {
    pub basis_days: u16,
    pub max_tenor: u64,
    pub max_price_age: u64,
    /// Price source key, or zero bytes for an asset that is not collateral.
    pub price_key: Hash,
}

impl Params {
    pub fn encode(&self) -> [u8; PARAMS] {
        let mut b = [0u8; PARAMS];
        b[0..2].copy_from_slice(&self.basis_days.to_be_bytes());
        b[2..10].copy_from_slice(&self.max_tenor.to_be_bytes());
        b[10..18].copy_from_slice(&self.max_price_age.to_be_bytes());
        b[18..50].copy_from_slice(&self.price_key);
        b
    }

    pub fn decode(b: &[u8; PARAMS]) -> Self {
        let mut r = Reader(b);
        Self {
            basis_days: u16::from_be_bytes(r.take()),
            max_tenor: u64::from_be_bytes(r.take()),
            max_price_age: u64::from_be_bytes(r.take()),
            price_key: r.take(),
        }
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize,
)]
pub struct AssetEntry {
    pub agent_key: Hash,
    pub agent_enc: Point33,
    pub rules_root: Hash,
    pub allow_root: Hash,
    pub params: Params,
    pub version: u64,
}

impl AssetEntry {
    /// `asset_leaf = H("zone/asset", asset ‖ agent_key ‖ agent_enc ‖ rules_root ‖ allow_root ‖ params ‖ u64(version))`.
    pub fn leaf(&self, zh: &ZoneHasher, asset: &Hash) -> Hash {
        zh.hash(
            Tag::Asset,
            &[
                asset,
                &self.agent_key,
                &self.agent_enc,
                &self.rules_root,
                &self.allow_root,
                &self.params.encode(),
                &self.version.to_be_bytes(),
            ],
        )
    }
}

/// Registry key of a member entry: `H("zone/member", ak)`.
pub fn member_key(zh: &ZoneHasher, ak: &Hash) -> Hash {
    zh.hash(Tag::Member, &[ak])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    SetAsset = 0,
    SetOwner = 1,
    SetRule = 2,
    AddMember = 3,
}

impl Kind {
    pub fn from_u8(k: u8) -> Option<Self> {
        Some(match k {
            0 => Kind::SetAsset,
            1 => Kind::SetOwner,
            2 => Kind::SetRule,
            3 => Kind::AddMember,
            _ => return None,
        })
    }

    fn payload_len(self) -> usize {
        match self {
            Kind::SetAsset => HASH + POINT + PARAMS,
            Kind::SetOwner | Kind::SetRule => HASH + 1,
            Kind::AddMember => 2 * HASH,
        }
    }

    /// Bytes of the asset agent's or the member's signature, before the committee's.
    fn subject_sig_len(self) -> usize {
        match self {
            Kind::SetAsset => 0,
            _ => SIG,
        }
    }

    fn committee_sigs(self) -> usize {
        match self {
            Kind::SetAsset | Kind::AddMember => 2,
            _ => 0,
        }
    }
}

/// `u8(kind) ‖ key ‖ u64(version) ‖ payload ‖ sigs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub kind: Kind,
    pub key: Hash,
    pub version: u64,
    pub payload: Vec<u8>,
    pub sigs: Vec<u8>,
}

impl Update {
    /// Parses an update of a fixed length for its kind; `None` for any other bytes.
    pub fn parse(b: &[u8]) -> Option<Self> {
        let kind = Kind::from_u8(*b.first()?)?;
        if b.len() != UPDATE[kind as usize] {
            return None;
        }
        let payload_end = UPDATE_HEAD + kind.payload_len();
        let mut head = Reader(&b[1..UPDATE_HEAD]);
        Some(Self {
            kind,
            key: head.take(),
            version: u64::from_be_bytes(head.take()),
            payload: b[UPDATE_HEAD..payload_end].to_vec(),
            sigs: b[payload_end..].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(UPDATE[self.kind as usize]);
        b.push(self.kind as u8);
        b.extend_from_slice(&self.key);
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&self.payload);
        b.extend_from_slice(&self.sigs);
        b
    }

    /// `H("zone/update", u8(kind) ‖ key ‖ u64(version) ‖ payload)`.
    pub fn digest(&self, zh: &ZoneHasher) -> Hash {
        zh.hash(
            Tag::Update,
            &[
                &[self.kind as u8],
                &self.key,
                &self.version.to_be_bytes(),
                &self.payload,
            ],
        )
    }

    /// The asset agent's or the member's signature; `None` for kind 0, or when `sigs` is too
    /// short to hold it.
    fn subject_sig(&self) -> Option<Sig> {
        if self.kind.subject_sig_len() != SIG {
            return None;
        }
        self.sigs.first_chunk().copied()
    }

    /// Two committee signatures from distinct parties in increasing order of `party`, each
    /// over the digest under the key of that party (`committee[party - 1]`).
    fn committee_ok(&self, digest: &Hash, committee: &[Hash; 3]) -> bool {
        let n = self.kind.committee_sigs();
        if n == 0 {
            return true;
        }
        let start = self.kind.subject_sig_len();
        let mut last = 0u8;
        (0..n).all(|i| {
            let at = start + i * COMMITTEE_SIG;
            let Some([party, signature @ ..]) = self
                .sigs
                .get(at..)
                .and_then(<[u8]>::first_chunk::<COMMITTEE_SIG>)
            else {
                return false;
            };
            let party = *party;
            let ok = (1..=3).contains(&party)
                && party > last
                && sig::verify(&committee[party as usize - 1], digest, signature);
            last = party;
            ok
        })
    }

    /// Signature checks of 4.6 that do not depend on registry state other than the asset
    /// agent's key. `agent_key` is the key of the asset entry under `key` for kinds 1 and 2.
    pub fn signatures_ok(
        &self,
        zh: &ZoneHasher,
        committee: &[Hash; 3],
        agent_key: Option<&Hash>,
    ) -> bool {
        let d = self.digest(zh);
        let subject_ok = match (self.kind, self.subject_sig()) {
            (Kind::SetAsset, _) => true,
            (Kind::SetOwner | Kind::SetRule, Some(s)) => {
                agent_key.is_some_and(|k| sig::verify(k, &d, &s))
            }
            (Kind::AddMember, Some(s)) => self.member_keys().is_some_and(|(ak, _)| {
                self.key == member_key(zh, &ak) && sig::verify(&ak, &d, &s)
            }),
            (_, None) => false,
        };
        subject_ok && self.committee_ok(&d, committee)
    }

    /// The payload as an array, when it has `N` bytes.
    fn fixed_payload<const N: usize>(&self) -> Option<&[u8; N]> {
        self.payload.as_slice().try_into().ok()
    }

    /// Kinds 1 and 2: the key in the payload and the state, 1 (on) or 2 (off).
    pub fn set_target(&self) -> Option<(Hash, Hash)> {
        if !matches!(self.kind, Kind::SetOwner | Kind::SetRule) {
            return None;
        }
        let [key @ .., state] = self.fixed_payload::<{ HASH + 1 }>()?;
        let state = match *state {
            1 => ON,
            2 => OFF,
            _ => return None,
        };
        Some((*key, state))
    }

    /// Kind 0: `agent_key ‖ agent_enc ‖ params`.
    pub fn asset_keys(&self) -> Option<(Hash, Point33, Params)> {
        if self.kind != Kind::SetAsset {
            return None;
        }
        let mut r = Reader(self.fixed_payload::<{ HASH + POINT + PARAMS }>()?);
        Some((r.take(), r.take(), Params::decode(&r.take())))
    }

    /// Kind 3: `ak ‖ D`.
    pub fn member_keys(&self) -> Option<(Hash, Hash)> {
        if self.kind != Kind::AddMember {
            return None;
        }
        let mut r = Reader(self.fixed_payload::<{ 2 * HASH }>()?);
        Some((r.take(), r.take()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hash::zone_id;
    use k256::schnorr::SigningKey;

    fn sk(i: u8) -> SigningKey {
        SigningKey::from_bytes(&[i; 32]).unwrap()
    }

    fn committee_sig(zh: &ZoneHasher, u: &Update, party: u8) -> Vec<u8> {
        let mut v = alloc::vec![party];
        v.extend_from_slice(&sig::sign(&sk(100 + party), &u.digest(zh), &[0; 32]));
        v
    }

    #[test]
    fn add_member_roundtrip_and_signatures() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let committee = [1, 2, 3].map(|p| sig::public(&sk(100 + p)));
        let member = sk(7);
        let ak = sig::public(&member);
        let mut u = Update {
            kind: Kind::AddMember,
            key: member_key(&zh, &ak),
            version: 0,
            payload: [ak, [9; 32]].concat(),
            sigs: Vec::new(),
        };
        u.sigs
            .extend_from_slice(&sig::sign(&member, &u.digest(&zh), &[0; 32]));
        u.sigs.extend(committee_sig(&zh, &u, 1));
        u.sigs.extend(committee_sig(&zh, &u, 3));
        let bytes = u.encode();
        assert_eq!(bytes.len(), 299);
        let parsed = Update::parse(&bytes).unwrap();
        assert!(parsed.signatures_ok(&zh, &committee, None));

        // Parties out of order, or the same party twice, fail.
        let mut swapped = u.clone();
        swapped.sigs.truncate(64);
        swapped.sigs.extend(committee_sig(&zh, &u, 3));
        swapped.sigs.extend(committee_sig(&zh, &u, 1));
        assert!(!swapped.signatures_ok(&zh, &committee, None));
        let mut twice = u.clone();
        twice.sigs.truncate(64);
        twice.sigs.extend(committee_sig(&zh, &u, 2));
        twice.sigs.extend(committee_sig(&zh, &u, 2));
        assert!(!twice.signatures_ok(&zh, &committee, None));
        assert!(Update::parse(&bytes[..298]).is_none(), "fixed length");
    }

    #[test]
    fn zero_set_rule_update_is_void() {
        // 6.9 step 3: kind 2 with every byte after kind zero parses, and has version 0.
        let mut b = alloc::vec![0u8; 138];
        b[0] = 2;
        let u = Update::parse(&b).unwrap();
        assert_eq!(u.version, 0);
        assert_eq!(u.set_target(), None, "state 0 is neither on nor off");
    }
}
