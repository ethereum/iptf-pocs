//! The price source (SPEC 2.3): it signs price rounds of a collateral asset in a cash asset.
use super::Env;
use crate::error::Result;
use k256::schnorr::SigningKey;
use zone_core::{
    Hash,
    crypto::sig,
    primitives::{
        hash::Tag,
        sizes::SIGNED_PRICE_ROUND,
    },
};

pub struct PriceSource {
    sk: SigningKey,
}

impl PriceSource {
    pub fn new(seed: u8) -> Result<Self> {
        Ok(Self {
            sk: SigningKey::from_bytes(&[seed; 32])?,
        })
    }

    pub fn key(&self) -> Hash {
        sig::public(&self.sk)
    }

    /// A signed price round (4.16).
    pub fn round(
        &self,
        env: &Env,
        collateral: &Hash,
        quote: &Hash,
        price: u128,
        time: u64,
    ) -> [u8; SIGNED_PRICE_ROUND] {
        let round = [
            &collateral[..],
            quote,
            &price.to_be_bytes(),
            &time.to_be_bytes(),
        ]
        .concat();
        let signature =
            sig::sign(&self.sk, &env.zh().hash(Tag::Price, &[&round]), &[0; 32]);
        [&round[..], &signature]
            .concat()
            .try_into()
            .expect("a round and its signature are SIGNED_PRICE_ROUND bytes")
    }
}
