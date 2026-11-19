//! Owners, notes, deposit vouchers (SPEC 4.7) and the match identifiers of 4.10.
use crate::{
    model::leg::Reader,
    primitives::{
        hash::{
            Hash,
            Tag,
            ZoneHasher,
            ZoneId,
            cross_hash,
        },
        sizes::{
            NOTE,
            TERMS,
        },
    },
};

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    borsh::BorshSerialize,
    borsh::BorshDeserialize,
)]
pub struct Note {
    pub asset: Hash,
    pub amount: u128,
    pub owner: Hash,
    pub data: Hash,
    pub rho: Hash,
    pub rseed: Hash,
}

impl Note {
    pub fn encode(&self) -> [u8; NOTE] {
        let mut b = [0u8; NOTE];
        b[0..32].copy_from_slice(&self.asset);
        b[32..48].copy_from_slice(&self.amount.to_be_bytes());
        b[48..80].copy_from_slice(&self.owner);
        b[80..112].copy_from_slice(&self.data);
        b[112..144].copy_from_slice(&self.rho);
        b[144..176].copy_from_slice(&self.rseed);
        b
    }

    pub fn decode(b: &[u8; NOTE]) -> Self {
        let mut r = Reader(b);
        Self {
            asset: r.take(),
            amount: u128::from_be_bytes(r.take()),
            owner: r.take(),
            data: r.take(),
            rho: r.take(),
            rseed: r.take(),
        }
    }

    /// `cm = H("zone/note", note)`.
    pub fn cm(&self, zh: &ZoneHasher) -> Hash {
        zh.hash(Tag::Note, &[&self.encode()])
    }
}

/// `nf = H("zone/nf", nk ‖ cm)`. For a joint note `nk` is the draw's salt.
pub fn nullifier(zh: &ZoneHasher, nk: &Hash, cm: &Hash) -> Hash {
    zh.hash(Tag::Nf, &[nk, cm])
}

/// `nkh = H("zone/nk", nk)`.
pub fn nkh(zh: &ZoneHasher, nk: &Hash) -> Hash {
    zh.hash(Tag::Nk, &[nk])
}

/// Member owner `H("zone/owner", ak ‖ nkh)` of the owner address `ak ‖ nkh`.
pub fn member_owner(zh: &ZoneHasher, ak: &Hash, nkh: &Hash) -> Hash {
    zh.hash(Tag::Owner, &[ak, nkh])
}

/// Joint owner `H("zone/joint", o_b ‖ o_l ‖ H("zone/nk", salt))`.
pub fn joint_owner(zh: &ZoneHasher, o_b: &Hash, o_l: &Hash, salt: &Hash) -> Hash {
    zh.hash(Tag::Joint, &[o_b, o_l, &nkh(zh, salt)])
}

/// `lock = H("zone/lock", secret)`.
pub fn lock(zh: &ZoneHasher, secret: &Hash) -> Hash {
    zh.hash(Tag::Lock, &[secret])
}

/// The voucher record `0^12 ‖ token ‖ u128(amount) ‖ lock ‖ 0^32 ‖ acc_i ‖ 0^32`.
pub fn voucher(token: &[u8; 20], amount: u128, lock: &Hash, acc_i: &Hash) -> [u8; NOTE] {
    let mut asset = [0u8; 32];
    asset[12..].copy_from_slice(token);
    Note {
        asset,
        amount,
        owner: *lock,
        data: [0; 32],
        rho: *acc_i,
        rseed: [0; 32],
    }
    .encode()
}

/// Voucher leaf `H("zone/deposit", v)`.
pub fn voucher_leaf(zh: &ZoneHasher, v: &[u8; NOTE]) -> Hash {
    zh.hash(Tag::Deposit, &[v])
}

/// Voucher nullifier `H("zone/nf", secret ‖ leaf)`.
pub fn voucher_nf(zh: &ZoneHasher, secret: &Hash, leaf: &Hash) -> Hash {
    zh.hash(Tag::Nf, &[secret, leaf])
}

/// `part` of a nullifier slot's padding.
pub const PAD_NULLIFIER: u8 = 0;
/// `part` of a commitment slot's padding.
pub const PAD_COMMITMENT: u8 = 1;

/// `pad(part, j) = H("zone/pad", pseed ‖ u8(part) ‖ u8(j))`.
pub fn pad(zh: &ZoneHasher, pseed: &Hash, part: u8, j: u8) -> Hash {
    zh.hash(Tag::Pad, &[pseed, &[part, j]])
}

/// `match_id = H("zone/match", salt ‖ terms)`.
pub fn match_id(zh: &ZoneHasher, salt: &Hash, terms: &[u8; TERMS]) -> Hash {
    zh.hash(Tag::Match, &[salt, terms])
}

/// The zones of a cross-zone deal, `[zone_id_0, zone_id_1]`: `own` at leg `index` (0 or 1),
/// `partner` at the other.
pub fn deal_zones(own: &ZoneId, index: u8, partner: &ZoneId) -> [ZoneId; 2] {
    if index == 0 {
        [*own, *partner]
    } else {
        [*partner, *own]
    }
}

/// The `match_id` of leg `index` in the zone of `zh`. A cross-zone leg names its `partner`
/// zone: `H_x(zone_id_0 ‖ zone_id_1 ‖ salt ‖ terms)`, which both legs of the deal compute.
/// Otherwise `H("zone/match", salt ‖ terms)`.
pub fn leg_match_id(
    zh: &ZoneHasher,
    index: u8,
    partner: Option<&ZoneId>,
    salt: &Hash,
    terms: &[u8; TERMS],
) -> Hash {
    match partner {
        None => match_id(zh, salt, terms),
        Some(p) => {
            let [z0, z1] = deal_zones(zh.zone_id(), index, p);
            cross_hash(&[&z0, &z1, salt, terms])
        }
    }
}

/// An asset identifier names a public token when it starts with 12 zero bytes (SPEC 4.6).
pub fn public_token(asset: &Hash) -> Option<[u8; 20]> {
    let (prefix, token) = asset
        .split_last_chunk::<20>()
        .expect("a 32-byte identifier has a 20-byte tail");
    (*prefix == [0u8; 12]).then_some(*token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hash::zone_id;

    #[test]
    fn note_roundtrip_and_voucher_layout() {
        let n = Note {
            asset: [1; 32],
            amount: 7,
            owner: [2; 32],
            data: [3; 32],
            rho: [4; 32],
            rseed: [5; 32],
        };
        assert_eq!(Note::decode(&n.encode()), n);
        let v = voucher(&[9; 20], 5, &[6; 32], &[8; 32]);
        assert_eq!(&v[..12], &[0; 12]);
        assert_eq!(public_token(&v[..32].try_into().unwrap()), Some([9; 20]));
        assert_eq!(&v[80..112], &[0; 32]);
        assert_eq!(&v[112..144], &[8; 32]);
    }

    #[test]
    fn both_legs_of_a_cross_zone_deal_compute_one_match_id() {
        let (a, b) = (zone_id(1, [0xa; 20]), zone_id(1, [0xb; 20]));
        let (za, zb) = (ZoneHasher::new(a), ZoneHasher::new(b));
        let (salt, terms) = ([7; 32], [9; TERMS]);
        let leg0 = leg_match_id(&za, 0, Some(&b), &salt, &terms);
        assert_eq!(leg0, leg_match_id(&zb, 1, Some(&a), &salt, &terms));
        assert_eq!(leg0, cross_hash(&[&a, &b, &salt, &terms]));
        assert_ne!(leg0, leg_match_id(&za, 1, Some(&b), &salt, &terms), "order");
        assert_ne!(
            leg0,
            leg_match_id(&za, 0, None, &salt, &terms),
            "zone-tagged"
        );
        assert_eq!(
            leg_match_id(&za, 0, None, &salt, &terms),
            match_id(&za, &salt, &terms)
        );
    }

    #[test]
    fn voucher_and_note_domains_differ() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let v = voucher(&[9; 20], 5, &[6; 32], &[8; 32]);
        assert_ne!(voucher_leaf(&zh, &v), Note::decode(&v).cm(&zh));
    }
}
