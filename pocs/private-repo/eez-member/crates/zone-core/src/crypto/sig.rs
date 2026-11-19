//! BIP-340 Schnorr signatures over 32-byte digests (SPEC 4.1).
use crate::primitives::hash::Hash;
use k256::schnorr::{
    Signature,
    SigningKey,
    VerifyingKey,
};

pub type Sig = [u8; 64];

pub fn verify(key: &Hash, digest: &Hash, sig: &Sig) -> bool {
    let (Ok(vk), Ok(s)) = (VerifyingKey::from_bytes(key), Signature::try_from(&sig[..]))
    else {
        return false;
    };
    vk.verify_raw(digest, &s).is_ok()
}

pub fn sign(sk: &SigningKey, digest: &Hash, aux_rand: &Hash) -> Sig {
    sk.sign_raw(digest, aux_rand)
        .expect(
            "BIP-340 signing fails only when a nonce or `s` is zero, with odds of 2^-256",
        )
        .to_bytes()
}

pub fn public(sk: &SigningKey) -> Hash {
    sk.verifying_key().to_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify() {
        let sk = SigningKey::from_bytes(&[3u8; 32]).unwrap();
        let s = sign(&sk, &[1; 32], &[0; 32]);
        assert!(verify(&public(&sk), &[1; 32], &s));
        assert!(!verify(&public(&sk), &[2; 32], &s));
        assert!(!verify(&[0xff; 32], &[1; 32], &s), "not a key");
    }
}
