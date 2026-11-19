//! The key wrap and the AEAD of the ciphertexts (SPEC 4.9): ECDH, HKDF and ChaCha20-Poly1305
//! with a zero nonce.
use crate::{
    crypto::daykey::{
        Point33,
        compress,
    },
    primitives::{
        hash::{
            Hash,
            Tag,
            ZoneHasher,
        },
        sizes::WRAP,
    },
};
use alloc::vec::Vec;
use chacha20poly1305::{
    ChaCha20Poly1305,
    Nonce,
    aead::{
        Aead,
        KeyInit,
        Payload,
    },
};
use hkdf::Hkdf;
use k256::{
    AffinePoint,
    EncodedPoint,
    ProjectivePoint,
    Scalar,
    elliptic_curve::sec1::FromEncodedPoint,
};
use sha2::Sha256;

pub fn decompress(b: &Point33) -> Option<ProjectivePoint> {
    let ep = EncodedPoint::from_bytes(b).ok()?;
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep))
        .map(ProjectivePoint::from)
}

/// The 32-byte x-coordinate of `s·P`.
fn ecdh(s: &Scalar, p: &ProjectivePoint) -> Hash {
    let [_, x @ ..] = compress(&(*p * s));
    x
}

/// `k_w = HKDF-SHA256(ikm = ECDH(e, P), info = H("zone/wrap", epk ‖ P ‖ u8(pos)))`.
fn wrap_key(zh: &ZoneHasher, shared: &Hash, epk: &Point33, p: &Point33, pos: u8) -> Hash {
    let info = zh.hash(Tag::Wrap, &[epk, p, &[pos]]);
    let mut k = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared)
        .expand(&info, &mut k)
        .expect("HKDF-SHA256 expands to up to 8160 bytes, so 32 always fit");
    k
}

fn aead(k: &Hash) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(k.into())
}

const ZERO_NONCE: [u8; 12] = [0; 12];

pub fn seal(k: &Hash, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    aead(k)
        .encrypt(
            Nonce::from_slice(&ZERO_NONCE),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("encrypting into a growable buffer fails only above 2^38 bytes")
}

pub fn open(k: &Hash, ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    aead(k)
        .decrypt(Nonce::from_slice(&ZERO_NONCE), Payload { msg: ct, aad })
        .ok()
}

/// Wrap `K` for the point `p` at position `pos`, under the ephemeral secret `e`.
pub fn wrap(
    zh: &ZoneHasher,
    e: &Scalar,
    epk: &Point33,
    p: &Point33,
    pos: u8,
    k: &Hash,
) -> Option<[u8; WRAP]> {
    let kw = wrap_key(zh, &ecdh(e, &decompress(p)?), epk, p, pos);
    seal(&kw, k, &[]).try_into().ok()
}

/// Unwrap `K` with the recipient's secret `sk`, whose point is `p`.
pub fn unwrap(
    zh: &ZoneHasher,
    sk: &Scalar,
    p: &Point33,
    epk: &Point33,
    pos: u8,
    w: &[u8],
) -> Option<Hash> {
    let kw = wrap_key(zh, &ecdh(sk, &decompress(epk)?), epk, p, pos);
    open(&kw, w, &[])?.try_into().ok()
}
