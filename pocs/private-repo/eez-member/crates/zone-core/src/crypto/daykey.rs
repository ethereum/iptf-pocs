//! Day keys and the day-key root `D` (SPEC 4.5).
use crate::{
    primitives::hash::{
        Hash,
        Tag,
        ZoneHasher,
    },
    tree::lean,
};
use alloc::vec::Vec;
use hmac::{
    Hmac,
    Mac,
};
use k256::{
    ProjectivePoint,
    Scalar,
    U256,
    elliptic_curve::{
        ops::Reduce,
        sec1::ToEncodedPoint,
    },
};
use sha2::Sha256;

pub type Point33 = [u8; 33];

/// `r_x(d) = HMAC-SHA256(s_x, H("zone/day", u32(d))) mod n`.
pub fn share(zh: &ZoneHasher, seed: &Hash, d: u32) -> Scalar {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(seed)
        .expect("HMAC takes a key of any length");
    mac.update(&zh.hash(Tag::Day, &[&d.to_be_bytes()]));
    let out: [u8; 32] = mac.finalize().into_bytes().into();
    <Scalar as Reduce<U256>>::reduce_bytes(&out.into())
}

/// `dsk(d) = r_1(d) + r_2(d) + r_3(d) mod n`.
pub fn dsk(zh: &ZoneHasher, seeds: &[Hash; 3], d: u32) -> Scalar {
    seeds
        .iter()
        .map(|s| share(zh, s, d))
        .fold(Scalar::ZERO, |a, b| a + b)
}

pub fn compress(p: &ProjectivePoint) -> Point33 {
    p.to_affine()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("a compressed SEC1 point is 33 bytes")
}

/// `dleaf(d) = H("zone/daykey", u32(d) ‖ dpk(d))`.
pub fn dleaf(zh: &ZoneHasher, d: u32, dpk: &Point33) -> Hash {
    zh.hash(Tag::DayKey, &[&d.to_be_bytes(), dpk])
}

/// The `days` points `dpk(d)`, in day order from `d_0`.
pub fn dpks(zh: &ZoneHasher, seeds: &[Hash; 3], d0: u32, days: u32) -> Vec<Point33> {
    (d0..d0 + days)
        .map(|d| compress(&(ProjectivePoint::GENERATOR * dsk(zh, seeds, d))))
        .collect()
}

/// `D`: the root over `dleaf(d_0) .. dleaf(d_0 + days − 1)`. `days` is a power of two, so
/// the lean tree equals the plain binary tree of depth log2(days).
pub fn root(zh: &ZoneHasher, d0: u32, dpks: &[Point33]) -> Hash {
    debug_assert!(dpks.len().is_power_of_two());
    let leaves: Vec<Hash> = dpks
        .iter()
        .enumerate()
        .map(|(i, p)| dleaf(zh, d0 + i as u32, p))
        .collect();
    lean::root(zh, &leaves)
}

/// The points `r_y(d)·G` for one seed, which a committee party signs and sends (4.5).
pub fn seed_points(zh: &ZoneHasher, seed: &Hash, d0: u32, days: u32) -> Vec<Point33> {
    (d0..d0 + days)
        .map(|d| compress(&(ProjectivePoint::GENERATOR * share(zh, seed, d))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hash::zone_id;
    use k256::{
        AffinePoint,
        EncodedPoint,
        elliptic_curve::sec1::FromEncodedPoint,
    };

    fn pt(b: &Point33) -> ProjectivePoint {
        let ep = EncodedPoint::from_bytes(b).unwrap();
        ProjectivePoint::from(
            Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep)).unwrap(),
        )
    }

    #[test]
    fn three_seed_point_lists_sum_to_dpk() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let seeds = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let (d0, days) = (20_000, 8);
        let dp = dpks(&zh, &seeds, d0, days);
        let lists: Vec<_> = seeds
            .iter()
            .map(|s| seed_points(&zh, s, d0, days))
            .collect();
        for i in 0..days as usize {
            assert_eq!(
                compress(&(pt(&lists[0][i]) + pt(&lists[1][i]) + pt(&lists[2][i]))),
                dp[i]
            );
        }
        // A changed point changes D.
        let d = root(&zh, d0, &dp);
        let mut bad = dp.clone();
        bad[3] = lists[0][3];
        assert_ne!(root(&zh, d0, &bad), d);
    }
}
