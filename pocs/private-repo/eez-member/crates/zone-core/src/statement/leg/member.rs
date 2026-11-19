//! The form rules of a member leg (SPEC 4.8 table).
use crate::{
    model::{
        note::Note,
        update::ON,
    },
    primitives::{
        hash::Hash,
        invalid::{
            Invalid,
            ensure,
        },
    },
    statement::leg::{
        credit::Credit,
        witness::{
            CheckedView,
            Consumed,
            ConsumedFrom,
            CreatedSlot,
            LegWitness,
            Recipient,
        },
    },
};
use alloc::vec::Vec;

/// The checks of a member leg; returns the `ak` of its subject, the signer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn subject(
    w: &LegWitness,
    view: &CheckedView,
    ins: &[&Consumed],
    outs: &[Note],
    signer: Hash,
    vkey: Hash,
    credit: &Credit,
    vouchers: usize,
    wd: Option<(Hash, u128)>,
) -> Result<Hash, Invalid> {
    for i in ins {
        if let ConsumedFrom::Member { ak, owner } = i.from {
            ensure(ak == signer, Invalid::SpendNotBySigner)?;
            ensure(view.allow(&i.asset, &owner)? == ON, Invalid::OwnerNotOn)?;
        }
    }
    if vouchers > 0 {
        ensure(
            vouchers == ins.len() && matches!(credit, Credit::None),
            Invalid::VoucherLegMixed,
        )?;
        let a = ins[0].asset;
        ensure(
            ins.iter().all(|i| i.asset == a),
            Invalid::VoucherLegMixesAssets,
        )?;
        let owner = outs.first().map(|n| n.owner);
        for slot in &w.created {
            if let CreatedSlot::Note(c) = slot {
                let Recipient::Member(to) = &c.to else {
                    return Err(Invalid::VoucherOutputNotForSigner);
                };
                ensure(
                    to.ak == signer && Some(c.note.owner) == owner && c.note.asset == a,
                    Invalid::VoucherOutputNotForSigner,
                )?;
                ensure(view.allow(&a, &c.note.owner)? == ON, Invalid::OwnerNotOn)?;
            }
        }
    }
    if matches!(credit, Credit::None | Credit::Draw) {
        let mut touched: Vec<Hash> = ins
            .iter()
            .map(|i| i.asset)
            .chain(outs.iter().map(|n| n.asset))
            .collect();
        if let Some((a, _)) = wd {
            touched.push(a);
        }
        for a in &touched {
            ensure(view.rule(a, &vkey)? == ON, Invalid::RuleNotOn)?;
        }
    }
    view.dpk(&signer)?;
    Ok(signer)
}
