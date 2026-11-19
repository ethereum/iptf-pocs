//! The credit-line legs (SPEC 4.11): which kind a leg is, and the checks of a draw, a repay
//! and a claim.
use crate::{
    crypto::sig::{
        self,
        Sig,
    },
    model::{
        config::LegConfig,
        leg::{
            DrawBody,
            Reader,
            Terms,
            VKEY_CREDIT,
            VKEY_PAD,
        },
        note::{
            self,
            Note,
        },
        state::HistoryLeaf,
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
            BODY,
            PRICE_ROUND,
            SLOTS,
        },
    },
    rules::credit::{
        self,
        BASIS_POINTS,
        PRICE_SCALE,
    },
    statement::leg::witness::{
        CheckedView,
        Consumed,
        CreatedNotes,
        CreditWitness,
        LegWitness,
        OwnerAddress,
    },
    tree::lean,
};
use alloc::vec::Vec;
use k256::elliptic_curve::bigint::U256;

/// The draw a repay or a claim closes, checked against its terms.
pub(crate) struct ClosedDraw {
    pub(crate) match_id: Hash,
    pub(crate) salt: Hash,
    pub(crate) body: DrawBody,
    pub(crate) owners: [OwnerAddress; 4],
    /// The history leaf of `z_s`.
    pub(crate) start: HistoryLeaf,
}

/// The credit-line kind of a leg (4.11).
pub(crate) enum Credit {
    None,
    Draw,
    Repay(ClosedDraw),
    Claim(ClosedDraw),
}

impl Credit {
    pub(crate) fn closed_draw(&self) -> Option<&ClosedDraw> {
        match self {
            Credit::Repay(d) | Credit::Claim(d) => Some(d),
            Credit::None | Credit::Draw => None,
        }
    }
}

/// The credit-line kind of a leg under `vkey`, with the draw a repay or a claim closes.
pub(crate) fn credit_kind(
    zh: &ZoneHasher,
    w: &LegWitness,
    terms: &Terms,
    vkey: Hash,
    signer: &Hash,
) -> Result<Credit, Invalid> {
    let not_close = !matches!(w.credit, Some(CreditWitness::Close { .. }));
    if vkey != VKEY_CREDIT {
        ensure(not_close, Invalid::CreditWitnessMismatch)?;
        return Ok(Credit::None);
    }
    ensure(w.partner.is_none(), Invalid::CrossZoneCreditLeg)?;
    if terms.vkeys[1 - w.index as usize] == VKEY_CREDIT {
        ensure(not_close, Invalid::CreditWitnessMismatch)?;
        return Ok(Credit::Draw);
    }
    ensure(
        w.index == 0 && terms.vkeys[1] == VKEY_PAD,
        Invalid::BadCreditTerms,
    )?;
    let Some(CreditWitness::Close {
        draw_salt,
        draw_terms,
        owners,
        start,
        start_index,
        start_path,
    }) = &w.credit
    else {
        return Err(Invalid::CreditWitnessMismatch);
    };
    let (borrower, lender) = (*signer == owners[2].ak, *signer == owners[3].ak);
    ensure(borrower || lender, Invalid::CloseSignerNotParty)?;
    ensure(terms.body == [0; BODY], Invalid::CloseBodyNotZero)?;
    let dt = Terms::decode(draw_terms);
    ensure(dt.vkeys == [VKEY_CREDIT; 2], Invalid::ClosedMatchNotADraw)?;
    let body = DrawBody::decode(&dt.body).ok_or(Invalid::MalformedDrawBody)?;
    check_owners(zh, &body, owners)?;
    // A member that signed both legs of its draw repays until the deadline, then claims.
    let in_time = u128::from(w.anchor.zone_time)
        <= u128::from(start.zone_time) + u128::from(body.tenor);
    let close: fn(ClosedDraw) -> Credit = if borrower && (!lender || in_time) {
        Credit::Repay
    } else {
        Credit::Claim
    };
    let in_anchor = *start == w.anchor && start_path.is_empty();
    ensure(
        in_anchor
            || lean::root_from_path(
                zh,
                &start.hash(zh),
                *start_index,
                w.anchor_number,
                start_path,
            ) == Some(w.anchor.prev_root),
        Invalid::StartLeafNotUnderAnchor,
    )?;
    Ok(close(ClosedDraw {
        match_id: note::match_id(zh, draw_salt, draw_terms),
        salt: *draw_salt,
        body,
        owners: *owners,
        start: *start,
    }))
}

fn check_owners(
    zh: &ZoneHasher,
    body: &DrawBody,
    owners: &[OwnerAddress; 4],
) -> Result<(), Invalid> {
    let fields = [body.b_cash, body.l_cash, body.o_b, body.o_l];
    ensure(
        owners.iter().zip(fields).all(|(o, f)| o.owner(zh) == f),
        Invalid::DrawOwnersMismatch,
    )
}

/// A note the leg MUST create: `amount` of `asset` for `owner`.
struct Owed {
    asset: Hash,
    amount: u128,
    owner: Hash,
}

/// The owner and asset of the one change note a leg MAY create.
struct Change {
    asset: Hash,
    owner: Hash,
}

/// The created notes are exactly `required`, plus at most one change note of `change`.
fn expect_outs(
    outs: &[Note],
    required: &[Owed],
    change: Option<Change>,
) -> Result<(), Invalid> {
    let mut used = [false; SLOTS];
    for r in required {
        let i = (0..outs.len())
            .find(|&i| {
                let n = &outs[i];
                !used[i]
                    && n.asset == r.asset
                    && n.amount == r.amount
                    && n.owner == r.owner
            })
            .ok_or(Invalid::CreatedNotesMismatch)?;
        used[i] = true;
    }
    let mut rest = outs.iter().zip(used).filter(|(_, u)| !u).map(|(n, _)| n);
    match (rest.next(), rest.next(), change) {
        (None, _, _) => Ok(()),
        (Some(n), None, Some(c)) if n.asset == c.asset && n.owner == c.owner => Ok(()),
        _ => Err(Invalid::CreatedNotesMismatch),
    }
}

/// The owner and asset of the member notes a leg consumes, which MUST be one owner of `asset`.
fn one_owner(ins: &[&Consumed], asset: &Hash) -> Result<Option<Hash>, Invalid> {
    let notes: Vec<&&Consumed> = ins.iter().filter(|i| !i.is_joint()).collect();
    ensure(
        notes.iter().all(|i| &i.asset == asset),
        Invalid::ConsumedAssetMismatch,
    )?;
    let o = notes.first().and_then(|i| i.owner());
    ensure(
        notes.iter().all(|i| i.owner() == o),
        Invalid::ConsumedOwnersMixed,
    )?;
    Ok(o)
}

/// The checks of a draw leg (4.11). A draw consumes no joint note, since only a leg with a
/// closed draw can.
pub(crate) fn draw_checks(
    cfg: &LegConfig,
    w: &LegWitness,
    view: &CheckedView,
    ins: &[&Consumed],
    created: &CreatedNotes,
    match_id: &Hash,
    signer: &Hash,
) -> Result<(), Invalid> {
    let zh = &cfg.zh;
    let terms = Terms::decode(&w.terms);
    let b = DrawBody::decode(&terms.body).ok_or(Invalid::MalformedDrawBody)?;
    let Some(CreditWitness::Draw { owners }) = &w.credit else {
        return Err(Invalid::CreditWitnessMismatch);
    };
    check_owners(zh, &b, owners)?;
    // Own side: l_cash, o_l for leg 0; b_cash, o_b for leg 1. The other side: one ak.
    let (own, other) = if w.index == 0 {
        ([1, 3], [0, 2])
    } else {
        ([0, 2], [1, 3])
    };
    let fields = [b.b_cash, b.l_cash, b.o_b, b.o_l];
    for (k, asset) in own.iter().zip([b.cash, b.collateral]) {
        ensure(owners[*k].ak == *signer, Invalid::OwnOwnerNotSigner)?;
        ensure(
            view.allow(&asset, &fields[*k])? != UNSET,
            Invalid::OwnOwnerNotListed,
        )?;
    }
    ensure(
        owners[other[0]].ak == owners[other[1]].ak,
        Invalid::OtherSideOwnersMixed,
    )?;

    let coll = view.asset(&b.collateral)?;
    let cash = view.asset(&b.cash)?;
    // Check 1: the round names collateral and cash and verifies under price_key.
    let mut round = Reader(&b.round);
    let round_collateral: Hash = round.take();
    let round_quote: Hash = round.take();
    let price = u128::from_be_bytes(round.take());
    let time = u64::from_be_bytes(round.take());
    let round_signature: Sig = round.take();
    ensure(
        round_collateral == b.collateral && round_quote == b.cash,
        Invalid::PriceRoundAssetsMismatch,
    )?;
    let digest = zh.hash(Tag::Price, &[&b.round[..PRICE_ROUND]]);
    ensure(
        sig::verify(&coll.params.price_key, &digest, &round_signature),
        Invalid::BadPriceSignature,
    )?;
    // Check 2: 0 < principal and principal × 10000 ≤ value × (10000 − haircut).
    ensure(
        b.principal > 0 && u64::from(b.haircut) < BASIS_POINTS,
        Invalid::Undercollateralized,
    )?;
    let value = U256::from_u128(b.c_amount)
        .wrapping_mul(&U256::from_u128(price))
        .wrapping_div(&U256::from_u64(PRICE_SCALE));
    let lhs = U256::from_u128(b.principal).wrapping_mul(&U256::from_u64(BASIS_POINTS));
    let rhs = value.wrapping_mul(&U256::from_u64(BASIS_POINTS - u64::from(b.haircut)));
    ensure(lhs <= rhs, Invalid::Undercollateralized)?;
    // Check 3.
    ensure(b.tenor <= coll.params.max_tenor, Invalid::TenorAboveMax)?;
    // Check 4: time ≥ a_t + settle − max_price_age.
    ensure(
        u128::from(time) + u128::from(coll.params.max_price_age)
            >= u128::from(w.anchor.batch_time) + u128::from(cfg.params.settle()),
        Invalid::PriceTooOld,
    )?;
    // Check 5.
    ensure(
        credit::repayment(b.principal, b.rate, b.tenor, cash.params.basis_days)
            == Some(b.repayment),
        Invalid::RepaymentMismatch,
    )?;
    if w.index == 0 {
        let o = one_owner(ins, &b.cash)?;
        expect_outs(
            &created.notes,
            &[Owed {
                asset: b.cash,
                amount: b.principal,
                owner: b.b_cash,
            }],
            o.map(|owner| Change {
                asset: b.cash,
                owner,
            }),
        )?;
    } else {
        let o = one_owner(ins, &b.collateral)?;
        let loan = note::joint_owner(zh, &b.o_b, &b.o_l, &w.salt);
        expect_outs(
            &created.notes,
            &[Owed {
                asset: b.collateral,
                amount: b.c_amount,
                owner: loan,
            }],
            o.map(|owner| Change {
                asset: b.collateral,
                owner,
            }),
        )?;
        let loan_note = created.loan.ok_or(Invalid::LoanNoteMismatch)?;
        ensure(loan_note.data == *match_id, Invalid::LoanNoteMismatch)?;
    }
    Ok(())
}

/// A repay or a claim consumes exactly one joint note, the loan note (4.11).
fn spends_one_loan_note(ins: &[&Consumed]) -> Result<(), Invalid> {
    ensure(
        ins.iter().filter(|i| i.is_joint()).count() == 1,
        Invalid::NotOneLoanNote,
    )
}

pub(crate) fn repay_checks(
    draw: &ClosedDraw,
    a_z: u64,
    ins: &[&Consumed],
    outs: &[Note],
) -> Result<(), Invalid> {
    let b = &draw.body;
    spends_one_loan_note(ins)?;
    ensure(
        u128::from(a_z) <= u128::from(draw.start.zone_time) + u128::from(b.tenor),
        Invalid::RepayPastDeadline,
    )?;
    let o = one_owner(ins, &b.cash)?;
    expect_outs(
        outs,
        &[
            Owed {
                asset: b.cash,
                amount: b.repayment,
                owner: b.l_cash,
            },
            Owed {
                asset: b.collateral,
                amount: b.c_amount,
                owner: b.o_b,
            },
        ],
        o.map(|owner| Change {
            asset: b.cash,
            owner,
        }),
    )
}

pub(crate) fn claim_checks(
    draw: &ClosedDraw,
    a_z: u64,
    grace: u64,
    ins: &[&Consumed],
    outs: &[Note],
) -> Result<(), Invalid> {
    let b = &draw.body;
    spends_one_loan_note(ins)?;
    ensure(
        u128::from(a_z)
            >= u128::from(draw.start.zone_time) + u128::from(b.tenor) + u128::from(grace),
        Invalid::ClaimBeforeClaimTime,
    )?;
    ensure(ins.len() == 1, Invalid::ClaimSpendsMore)?;
    expect_outs(
        outs,
        &[Owed {
            asset: b.collateral,
            amount: b.c_amount,
            owner: b.o_l,
        }],
        None,
    )
}
