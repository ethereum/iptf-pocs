//! The form rules of an agent leg (SPEC 4.8 table).
use crate::{
    model::note::Note,
    primitives::{
        hash::Hash,
        invalid::{
            Invalid,
            ensure,
        },
    },
    statement::leg::witness::{
        CheckedView,
        Consumed,
        ConsumedFrom,
        CreatedSlot,
        LegWitness,
        Recipient,
    },
};

/// The checks of an agent leg; returns the `ak` of its subject.
pub(crate) fn subject(
    w: &LegWitness,
    view: &CheckedView,
    ins: &[&Consumed],
    outs: &[Note],
    signer: Hash,
) -> Result<Hash, Invalid> {
    // The `ak` of the one member owner `o` whose notes the leg consumes.
    let mut spent_from: Option<(Hash, Hash)> = None;
    for i in ins {
        let ConsumedFrom::Member { ak, owner } = i.from else {
            return Err(Invalid::AgentLegSpendsNonMemberNote);
        };
        let (_, first_owner) = *spent_from.get_or_insert((ak, owner));
        ensure(owner == first_owner, Invalid::AgentLegMixesOwners)?;
    }
    let asset = ins
        .first()
        .map(|i| i.asset)
        .or(outs.first().map(|n| n.asset))
        .ok_or(Invalid::AgentLegWithoutAsset)?;
    ensure(
        ins.iter().all(|i| i.asset == asset) && outs.iter().all(|n| n.asset == asset),
        Invalid::AgentLegMixesAssets,
    )?;
    ensure(
        view.asset(&asset)?.agent_key == signer,
        Invalid::SignerNotAssetAgent,
    )?;
    Ok(match spent_from {
        Some((ak, _)) => ak,
        None => {
            // An issue creates notes for one member owner only.
            let issued = w
                .created
                .iter()
                .find_map(|slot| match slot {
                    CreatedSlot::Note(c) => Some(c),
                    CreatedSlot::Unused(_) => None,
                })
                .expect("an agent leg that consumes nothing took its asset from a note it creates");
            let Recipient::Member(to) = &issued.to else {
                return Err(Invalid::IssueNotToMemberOwner);
            };
            ensure(
                outs.iter().all(|n| n.owner == issued.note.owner),
                Invalid::AgentLegMixesOwners,
            )?;
            to.ak
        }
    })
}
