//! Note and leg ciphertexts (SPEC 4.9). The leg statement recomputes them from `e` and `K`,
//! so sealing is a pure function of its inputs.
use crate::{
    crypto::{
        aead::{
            open,
            seal,
            unwrap,
            wrap,
        },
        daykey::{
            Point33,
            compress,
        },
    },
    model::note::{
        self,
        Note,
    },
    primitives::{
        hash::{
            Hash,
            ZoneHasher,
            ZoneId,
        },
        sizes::{
            HASH,
            LEG_CT,
            LEG_PLAINTEXT,
            NOTE,
            NOTE_CT,
            POINT,
            TERMS,
            WRAP,
        },
    },
};
use alloc::vec::Vec;
use k256::{
    ProjectivePoint,
    Scalar,
};

/// A note ciphertext `epk ‖ w_0 ‖ w_1 ‖ w_2 ‖ ct`. `recipients[0]` is `agent_enc`, then the
/// readers in order. A wrap with no recipient is `filler`, which is random bytes.
pub fn note_ct(
    zh: &ZoneHasher,
    e: &Scalar,
    k: &Hash,
    note: &Note,
    cm: &Hash,
    recipients: &[Option<Point33>; 3],
    filler: &[[u8; WRAP]; 3],
) -> Option<[u8; NOTE_CT]> {
    let epk = compress(&(ProjectivePoint::GENERATOR * e));
    let mut out = Vec::with_capacity(NOTE_CT);
    out.extend_from_slice(&epk);
    for (pos, r) in recipients.iter().enumerate() {
        match r {
            Some(p) => out.extend_from_slice(&wrap(zh, e, &epk, p, pos as u8, k)?),
            None => out.extend_from_slice(&filler[pos]),
        }
    }
    out.extend_from_slice(&seal(k, &note.encode(), cm));
    out.try_into().ok()
}

/// Open a note ciphertext at wrap position `pos`, 0 to 2. `cm` is commitment slot `j` of the
/// leg data that carries note ciphertext `j`. ChaCha20-Poly1305 does not commit to its key, so
/// the note is discarded unless it hashes to `cm` (4.9).
pub fn open_note_ct(
    zh: &ZoneHasher,
    sk: &Scalar,
    p: &Point33,
    pos: u8,
    ct: &[u8; NOTE_CT],
    cm: &Hash,
) -> Option<Note> {
    let (epk, rest) = ct.split_first_chunk::<POINT>()?;
    let (wraps, sealed) = rest.split_at(3 * WRAP);
    let w = wraps.chunks_exact(WRAP).nth(pos.into())?;
    let k = unwrap(zh, sk, p, epk, pos, w)?;
    let pt: [u8; NOTE] = open(&k, sealed, cm)?.try_into().ok()?;
    let note = Note::decode(&pt);
    (note.cm(zh) == *cm).then_some(note)
}

/// Open a leg ciphertext with the subject's day secret. ChaCha20-Poly1305 does not commit to
/// its key, so the plaintext is discarded unless its salt and terms hash to `match_id` (4.9).
/// `partner` is the partner zone a cross-zone leg's journal names, and `None` otherwise.
pub fn open_leg_ct(
    zh: &ZoneHasher,
    dsk: &Scalar,
    dpk: &Point33,
    ct: &[u8; LEG_CT],
    match_id: &Hash,
    index: u8,
    partner: Option<&ZoneId>,
) -> Option<[u8; LEG_PLAINTEXT]> {
    let (epk, rest) = ct.split_first_chunk::<POINT>()?;
    let (w, sealed) = rest.split_at(WRAP);
    let k = unwrap(zh, dsk, dpk, epk, 0, w)?;
    let pt: [u8; LEG_PLAINTEXT] = open(&k, sealed, &leg_aad(match_id, index))?
        .try_into()
        .ok()?;
    let (salt, rest) = pt.split_first_chunk::<HASH>()?;
    let terms = rest.first_chunk::<TERMS>()?;
    (note::leg_match_id(zh, index, partner, salt, terms) == *match_id).then_some(pt)
}

/// `aad` of a leg ciphertext: `match_id ‖ u8(index)`.
pub fn leg_aad(match_id: &Hash, index: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[..32].copy_from_slice(match_id);
    a[32] = index;
    a
}

/// A leg ciphertext `epk ‖ w_0 ‖ ct`, `w_0` for the subject's `dpk(d)`.
pub fn leg_ct(
    zh: &ZoneHasher,
    e: &Scalar,
    k: &Hash,
    subject: &Point33,
    plaintext: &[u8; LEG_PLAINTEXT],
    match_id: &Hash,
    index: u8,
) -> Option<[u8; LEG_CT]> {
    let epk = compress(&(ProjectivePoint::GENERATOR * e));
    let mut out = Vec::with_capacity(LEG_CT);
    out.extend_from_slice(&epk);
    out.extend_from_slice(&wrap(zh, e, &epk, subject, 0, k)?);
    out.extend_from_slice(&seal(k, plaintext, &leg_aad(match_id, index)));
    out.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hash::zone_id;

    fn key(i: u8) -> (Scalar, Point33) {
        let s = Scalar::from(u64::from(i) + 1000);
        (s, compress(&(ProjectivePoint::GENERATOR * s)))
    }

    #[test]
    fn note_ct_opens_for_each_recipient_and_no_one_else() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let (agent, reader, other) = (key(1), key(2), key(3));
        let note = Note {
            amount: 42,
            ..Default::default()
        };
        let cm = note.cm(&zh);
        let e = Scalar::from(77u64);
        let ct = note_ct(
            &zh,
            &e,
            &[9; 32],
            &note,
            &cm,
            &[Some(agent.1), Some(reader.1), None],
            &[[0xee; WRAP]; 3],
        )
        .unwrap();
        assert_eq!(ct.len(), 369);
        assert_eq!(
            open_note_ct(&zh, &agent.0, &agent.1, 0, &ct, &cm),
            Some(note)
        );
        assert_eq!(
            open_note_ct(&zh, &reader.0, &reader.1, 1, &ct, &cm),
            Some(note)
        );
        assert_eq!(
            open_note_ct(&zh, &other.0, &other.1, 1, &ct, &cm),
            None,
            "wrong key"
        );
        assert_eq!(
            open_note_ct(&zh, &reader.0, &reader.1, 0, &ct, &cm),
            None,
            "wrong position"
        );
        assert_eq!(
            open_note_ct(&zh, &reader.0, &reader.1, 1, &ct, &[0; 32]),
            None,
            "wrong cm"
        );
        assert_eq!(
            &ct[33 + 2 * WRAP..33 + 3 * WRAP],
            &[0xee; WRAP],
            "filler kept"
        );
    }

    fn sealed_leg(
        zh: &ZoneHasher,
        subject: &Point33,
        pt: &[u8; LEG_PLAINTEXT],
        match_id: &Hash,
    ) -> [u8; LEG_CT] {
        leg_ct(zh, &Scalar::from(5u64), &[1; 32], subject, pt, match_id, 1).unwrap()
    }

    #[test]
    fn leg_ct_opens_for_the_subject() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let subject = key(4);
        let pt = [7u8; LEG_PLAINTEXT];
        let match_id = note::match_id(&zh, &[7; HASH], &[7; TERMS]);
        let ct = sealed_leg(&zh, &subject.1, &pt, &match_id);
        assert_eq!(
            open_leg_ct(&zh, &subject.0, &subject.1, &ct, &match_id, 1, None),
            Some(pt)
        );
        assert_eq!(
            open_leg_ct(&zh, &subject.0, &subject.1, &ct, &match_id, 0, None),
            None,
            "aad binds index"
        );
    }

    #[test]
    fn cross_zone_leg_ct_opens_with_its_partner() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let partner = zone_id(1, [1; 20]);
        let subject = key(4);
        let pt = [7u8; LEG_PLAINTEXT];
        let match_id =
            note::leg_match_id(&zh, 1, Some(&partner), &[7; HASH], &[7; TERMS]);
        let ct = sealed_leg(&zh, &subject.1, &pt, &match_id);
        let open = |p| open_leg_ct(&zh, &subject.0, &subject.1, &ct, &match_id, 1, p);
        assert_eq!(open(Some(&partner)), Some(pt));
        assert_eq!(open(None), None, "the zone-tagged match_id differs");
        assert_eq!(open(Some(&zone_id(1, [2; 20]))), None, "another partner");
    }

    #[test]
    fn leg_ct_is_discarded_when_plaintext_does_not_hash_to_match_id() {
        let zh = ZoneHasher::new(zone_id(1, [0; 20]));
        let subject = key(4);
        let pt = [7u8; LEG_PLAINTEXT];
        // Decrypts and authenticates under this match_id, but its salt and terms hash elsewhere.
        let ct = sealed_leg(&zh, &subject.1, &pt, &[2; 32]);
        assert_eq!(
            open_leg_ct(&zh, &subject.0, &subject.1, &ct, &[2; 32], 1, None),
            None
        );
    }
}
