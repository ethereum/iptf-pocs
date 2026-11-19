//! The leg statement (SPEC 5.1): a pure function from the fixed config and a witness to the
//! leg data. The leg guest runs it, and a host runs it natively to check a leg before proving.
//!
//! `witness` holds the witness and its checked forms; `member`, `agent` and `credit` hold the
//! rules of each leg form and of the credit-line legs.
mod agent;
mod credit;
mod member;
pub mod witness;

use crate::{
    crypto::sig,
    model::{
        ciphertext,
        config::{
            LegConfig,
            SECONDS_PER_DAY,
        },
        leg::{
            Anchor,
            LegData,
            Place,
            Reader,
            Terms,
            VKEY_AGENT,
            VKEY_CREDIT,
            VKEY_PAD,
            VKEY_TRANSFER,
            leg_plaintext,
            rule_input,
        },
        note::{
            self,
            Note,
            PAD_COMMITMENT,
            PAD_NULLIFIER,
        },
        update::UNSET,
    },
    primitives::{
        hash::{
            Hash,
            Tag,
            ZoneHasher,
        },
        invalid::{
            Invalid,
            ensure,
        },
        sizes::{
            ADDRESS,
            LEG_CT,
            NOTE_CT,
            SLOTS,
            WITHDRAWAL,
        },
    },
    statement::{
        leg::{
            credit::{
                Credit,
                claim_checks,
                credit_kind,
                draw_checks,
                repay_checks,
            },
            witness::{
                CheckedView,
                Consumed,
                ConsumedFrom,
                CreatedNotes,
                CreatedSlot,
                LegSigner,
                LegWitness,
                Recipient,
                SpendKey,
            },
        },
        ports::RuleVerifier,
    },
    tree::lean,
};
use alloc::vec::Vec;
use k256::{
    Scalar,
    elliptic_curve::PrimeField,
};
use zone_rule::{
    RuleInput,
    Vkey,
};

/// The digest a leg's signer signs (4.8 rule 6).
pub fn auth_digest(zh: &ZoneHasher, l: &LegData) -> Hash {
    let mut parts: Vec<&[u8]> = Vec::new();
    let n = l.anchor.number.to_be_bytes();
    let idx = [l.index];
    parts.extend([&l.match_id[..], &idx[..], &n[..], &l.anchor.hash[..]]);
    l.nullifiers.iter().for_each(|h| parts.push(h));
    l.commitments.iter().for_each(|h| parts.push(h));
    parts.push(&l.withdrawal);
    zh.hash(Tag::Auth, &parts)
}

fn ephemeral_scalar(b: &Hash) -> Result<Scalar, Invalid> {
    Option::<Scalar>::from(Scalar::from_repr((*b).into()))
        .filter(|s| !bool::from(s.is_zero()))
        .ok_or(Invalid::BadEphemeralSecret)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Member,
    Agent,
}

/// Whether the leg statement verifies the signer's signature.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SignatureCheck {
    Verify,
    /// For computing the digest the signer will sign.
    Skip,
}

/// Checks a leg and computes its leg data. `rules` checks an external rule's proof over its
/// 2601-byte public input. The leg's journal is `LegData::journal(w.partner)`.
pub fn leg(
    cfg: &LegConfig,
    w: &LegWitness,
    rules: &mut impl RuleVerifier,
) -> Result<LegData, Invalid> {
    run(cfg, w, rules, SignatureCheck::Verify)
}

/// The signing digest's rule check: the signer signs before the rule is proved.
struct Unchecked;

impl RuleVerifier for Unchecked {
    fn verify(&mut self, _: &Vkey, _: &RuleInput<'_>) -> bool {
        true
    }
}

/// The digest the signer of `w` signs (rule 6): every check but the signature and the rule
/// proof, then `auth_digest` of the outputs. `w.signer` names the signer; its signature is
/// not read.
pub fn signing_digest(cfg: &LegConfig, w: &LegWitness) -> Result<Hash, Invalid> {
    let d = run(cfg, w, &mut Unchecked, SignatureCheck::Skip)?;
    Ok(auth_digest(&cfg.zh, &d))
}

fn run(
    cfg: &LegConfig,
    w: &LegWitness,
    rules: &mut impl RuleVerifier,
    signature_check: SignatureCheck,
) -> Result<LegData, Invalid> {
    let zh = &cfg.zh;
    let p = &cfg.params;
    ensure(w.index <= 1, Invalid::LegIndexOutOfRange)?;
    let terms = Terms::decode(&w.terms);
    let match_id = note::leg_match_id(zh, w.index, w.partner.as_ref(), &w.salt, &w.terms);
    let vkey = terms.vkeys[w.index as usize];
    let anchor = Anchor {
        number: w.anchor_number,
        hash: w.anchor.hash(zh),
    };
    let (a_t, a_z) = (w.anchor.batch_time, w.anchor.zone_time);
    let pads = |part| -> [Hash; SLOTS] {
        core::array::from_fn(|j| note::pad(zh, &w.pseed, part, j as u8))
    };

    if vkey == VKEY_PAD {
        ensure(
            w.signer.is_none() && w.consumed.iter().all(Option::is_none),
            Invalid::PaddingLegNotEmpty,
        )?;
        let mut note_ct = [[0u8; NOTE_CT]; SLOTS];
        for (ct, slot) in note_ct.iter_mut().zip(&w.created) {
            let CreatedSlot::Unused(random) = slot else {
                return Err(Invalid::PaddingLegNotEmpty);
            };
            *ct = *random;
        }
        return Ok(LegData {
            match_id,
            index: w.index,
            anchor,
            nullifiers: pads(PAD_NULLIFIER),
            commitments: pads(PAD_COMMITMENT),
            withdrawal: [0; WITHDRAWAL],
            leg_ct: w.padding_ct,
            note_ct,
        });
    }

    let day = a_t / SECONDS_PER_DAY;
    ensure(
        day >= u64::from(p.d0) && day < u64::from(p.d0) + u64::from(p.days),
        Invalid::OutsideDayKeyRange,
    )?;
    let view = CheckedView::check(cfg, &w.registry, &w.anchor.registry_root, day)?;
    let LegSigner {
        key: signer,
        signature,
    } = w.signer.ok_or(Invalid::MissingSigner)?;
    let form = if vkey == VKEY_AGENT {
        Form::Agent
    } else {
        Form::Member
    };
    let credit = credit_kind(zh, w, &terms, vkey, &signer)?;

    // Consumed slots.
    let mut nullifiers = pads(PAD_NULLIFIER);
    let mut consumed: [Option<Consumed>; SLOTS] = Default::default();
    let mut places_in = [Place::EMPTY; SLOTS];
    for (j, s) in w.consumed.iter().enumerate() {
        let Some(s) = s else { continue };
        let n = Note::decode(&s.record);
        let (leaf, nf, from, readers) = match &s.key {
            SpendKey::Voucher { secret } => {
                let leaf = note::voucher_leaf(zh, &s.record);
                ensure(n.owner == note::lock(zh, secret), Invalid::BadVoucherSecret)?;
                (
                    leaf,
                    note::voucher_nf(zh, secret, &leaf),
                    ConsumedFrom::Voucher,
                    [[0; 32]; 2],
                )
            }
            SpendKey::Member { ak, nk } => {
                let cm = n.cm(zh);
                ensure(
                    n.owner == note::member_owner(zh, ak, &note::nkh(zh, nk)),
                    Invalid::OwnerAddressMismatch,
                )?;
                (
                    cm,
                    note::nullifier(zh, nk, &cm),
                    ConsumedFrom::Member {
                        ak: *ak,
                        owner: n.owner,
                    },
                    [*ak, [0; 32]],
                )
            }
            SpendKey::Joint => {
                let draw = credit
                    .closed_draw()
                    .ok_or(Invalid::JointNoteSpentOutsideClose)?;
                let cm = n.cm(zh);
                ensure(n.data == draw.match_id, Invalid::LoanNoteMismatch)?;
                ensure(
                    n.owner
                        == note::joint_owner(
                            zh,
                            &draw.body.o_b,
                            &draw.body.o_l,
                            &draw.salt,
                        ),
                    Invalid::JointOwnerMismatch,
                )?;
                ensure(
                    n.asset == draw.body.collateral && n.amount == draw.body.c_amount,
                    Invalid::LoanNoteMismatch,
                )?;
                ensure(
                    s.position >= draw.start.cm_start && s.position < draw.start.cm_end,
                    Invalid::LoanNoteOutsideStartLeaf,
                )?;
                (
                    cm,
                    note::nullifier(zh, &draw.salt, &cm),
                    ConsumedFrom::Joint { owner: n.owner },
                    [draw.owners[2].ak, draw.owners[3].ak],
                )
            }
        };
        ensure(
            lean::root_from_path(zh, &leaf, s.position, w.anchor.cm_end, &s.path)
                == Some(w.anchor.cm_root),
            Invalid::CommitmentPathMismatch,
        )?;
        nullifiers[j] = nf;
        places_in[j] = Place {
            record: s.record,
            readers,
        };
        consumed[j] = Some(Consumed {
            asset: n.asset,
            amount: n.amount,
            from,
        });
    }
    let ins: Vec<&Consumed> = consumed.iter().flatten().collect();
    let vouchers = ins
        .iter()
        .filter(|i| i.from == ConsumedFrom::Voucher)
        .count();

    // Created slots.
    let mut commitments = pads(PAD_COMMITMENT);
    let mut note_ct = [[0u8; NOTE_CT]; SLOTS];
    let mut places_out = [Place::EMPTY; SLOTS];
    let mut created = CreatedNotes {
        notes: Vec::new(),
        loan: None,
    };
    for (j, slot) in w.created.iter().enumerate() {
        let c = match slot {
            CreatedSlot::Unused(random) => {
                note_ct[j] = *random;
                continue;
            }
            CreatedSlot::Note(c) => c,
        };
        let n = c.note;
        ensure(n.rho == nullifiers[j], Invalid::RhoNotSlotNullifier)?;
        let entry = view.asset(&n.asset)?;
        let (first_reader, second_reader) = match &c.to {
            Recipient::Member(to) => {
                ensure(n.owner == to.owner(zh), Invalid::RecipientOwnerMismatch)?;
                if credit.closed_draw().is_none() {
                    // A repay or a claim pays owners whose leaves the draw checked (4.11).
                    ensure(
                        view.allow(&n.asset, &n.owner)? != UNSET,
                        Invalid::RecipientNotListed,
                    )?;
                }
                (to.ak, None)
            }
            Recipient::Joint { borrower, lender } => {
                ensure(
                    matches!(credit, Credit::Draw) && w.index == 1,
                    Invalid::JointNoteCreatedOutsideDraw,
                )?;
                ensure(
                    n.owner
                        == note::joint_owner(
                            zh,
                            &borrower.owner(zh),
                            &lender.owner(zh),
                            &w.salt,
                        ),
                    Invalid::JointOwnerMismatch,
                )?;
                created.loan.get_or_insert(n);
                (borrower.ak, Some(lender.ak))
            }
        };
        let dpk1 = view.dpk(&first_reader)?;
        let dpk2 = second_reader.map(|ak| view.dpk(&ak)).transpose()?;
        let cm = n.cm(zh);
        commitments[j] = cm;
        note_ct[j] = ciphertext::note_ct(
            zh,
            &ephemeral_scalar(&c.ephemeral_secret)?,
            &c.content_key,
            &n,
            &cm,
            &[Some(entry.agent_enc), Some(dpk1), dpk2],
            &c.filler,
        )
        .ok_or(Invalid::ReaderKeyNotAPoint)?;
        places_out[j] = Place {
            record: n.encode(),
            readers: [first_reader, second_reader.unwrap_or([0; 32])],
        };
        created.notes.push(n);
    }
    let outs = &created.notes;

    // 5 withdrawal.
    let withdrawal = w.withdrawal;
    let wd = if withdrawal == [0; WITHDRAWAL] {
        None
    } else {
        let mut r = Reader(&withdrawal);
        let token: [u8; ADDRESS] = r.take();
        let amount = u128::from_be_bytes(r.take());
        ensure(amount > 0, Invalid::ZeroWithdrawal)?;
        // This also keeps every credit-line leg free of a withdrawal (4.8).
        ensure(
            form == Form::Member && matches!(credit, Credit::None) && vouchers == 0,
            Invalid::WithdrawalNotAllowed,
        )?;
        let mut asset = [0u8; 32];
        asset[12..].copy_from_slice(&token);
        Some((asset, amount))
    };

    // 4 conservation.
    let exempt = form == Form::Agent
        && outs.iter().all(|n| note::public_token(&n.asset).is_none())
        && ins.iter().all(|i| note::public_token(&i.asset).is_none());
    if !exempt {
        let mut assets: Vec<Hash> = ins
            .iter()
            .map(|i| i.asset)
            .chain(outs.iter().map(|n| n.asset))
            .collect();
        if let Some((a, _)) = wd {
            assets.push(a);
        }
        for a in &assets {
            let sum_in = ins
                .iter()
                .filter(|i| &i.asset == a)
                .try_fold(0u128, |s, i| s.checked_add(i.amount));
            let sum_out = outs
                .iter()
                .filter(|n| &n.asset == a)
                .try_fold(0u128, |s, n| s.checked_add(n.amount))
                .and_then(|s| {
                    s.checked_add(wd.filter(|(wa, _)| wa == a).map_or(0, |(_, x)| x))
                });
            ensure(
                sum_in.is_some() && sum_in == sum_out,
                Invalid::ValueNotConserved,
            )?;
        }
    }

    // Form rules (4.8 table).
    let subject_ak = match form {
        Form::Agent => agent::subject(w, &view, &ins, outs, signer)?,
        Form::Member => {
            member::subject(w, &view, &ins, outs, signer, vkey, &credit, vouchers, wd)?
        }
    };

    match &credit {
        Credit::None => {}
        Credit::Draw => draw_checks(cfg, w, &view, &ins, &created, &match_id, &signer)?,
        Credit::Repay(draw) => repay_checks(draw, a_z, &ins, outs)?,
        Credit::Claim(draw) => claim_checks(draw, a_z, p.grace, &ins, outs)?,
    }

    let data = LegData {
        match_id,
        index: w.index,
        anchor,
        nullifiers,
        commitments,
        withdrawal,
        leg_ct: [0; LEG_CT],
        note_ct,
    };
    if signature_check == SignatureCheck::Verify {
        ensure(
            sig::verify(&signer, &auth_digest(zh, &data), &signature),
            Invalid::BadSignature,
        )?;
    }

    let plaintext = leg_plaintext(&w.salt, &terms, &places_in, &places_out);
    if !matches!(vkey, VKEY_AGENT | VKEY_CREDIT | VKEY_TRANSFER) {
        let input = rule_input(w.index, a_t, a_z, &withdrawal, &plaintext);
        let input = RuleInput::parse(&input).expect("4.8 layout");
        ensure(
            rules.verify(&Vkey(vkey), &input),
            Invalid::ExternalRuleUnproven,
        )?;
    }
    let subject = view.dpk(&subject_ak)?;
    let leg_ct = ciphertext::leg_ct(
        zh,
        &ephemeral_scalar(&w.leg_ephemeral_secret)?,
        &w.leg_content_key,
        &subject,
        &plaintext,
        &match_id,
        w.index,
    )
    .ok_or(Invalid::ReaderKeyNotAPoint)?;
    Ok(LegData { leg_ct, ..data })
}
