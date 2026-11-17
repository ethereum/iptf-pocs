//! Opens a sealed note for the checks of `crates/trace-recorder/SPEC.md` Section 4.3.
//! Shared by the traced scenarios and `committed_traces`, which needs nothing else.

use private_payment_shielded_pool_extension::{
    crypto::encryption::{
        NoteDomain as PoolNotes,
        decrypt_note,
    },
    domain::{
        encrypted::EncryptedNote,
        keys::ViewingKey,
    },
};
use sealring::Domain;
use trace_recorder::{
    Key,
    NoteDomain,
    Sealed,
};

/// The PoC's sealring domain tag, which every recorded note names.
pub const DOMAIN_TAG: &str = PoolNotes::DOMAIN_TAG;

/// Every note in this PoC is sealed to a k256 viewing key with empty AAD; the
/// plaintext is the note's JSON, re-encoded as the domain encodes it.
pub fn open(
    domain: &NoteDomain<'_>,
    key: &Key<'_>,
    sealed: &Sealed<'_>,
) -> Option<Vec<u8>> {
    if &*domain.tag != DOMAIN_TAG || !sealed.aad.is_empty() {
        return None;
    }
    let viewing_key = ViewingKey::from_bytes(&key.secret).ok()?;
    let note = decrypt_note(
        &EncryptedNote::new(sealed.ciphertext.to_vec()),
        &viewing_key,
    )
    .ok()?;
    let mut plaintext = Vec::new();
    PoolNotes::encode_note(&note, &mut plaintext).ok()?;
    Some(plaintext)
}
