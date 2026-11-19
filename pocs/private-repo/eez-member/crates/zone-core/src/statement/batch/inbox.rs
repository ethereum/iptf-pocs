//! Inbox entries (SPEC 4.13) and the rules of each item a batch applies: a deposit, a
//! match and a registry update, whether from the inbox or included by the sequencer.
use crate::{
    model::{
        config::BatchConfig,
        leg::{
            LegData,
            Reader,
        },
        note,
        update::{
            AssetEntry,
            Kind,
            Update,
            member_key,
        },
    },
    primitives::{
        hash::{
            Hash,
            ZoneHasher,
        },
        invalid::{
            Invalid,
            ensure,
        },
        sizes::{
            DEPOSIT,
            WITHDRAWAL,
        },
    },
    statement::batch::hints::{
        AssetTree,
        RegistryEntry,
        Store,
    },
    tree::sparse,
};
use alloc::vec::Vec;

/// Inbox entry kinds (SPEC 4.13).
pub(crate) const INBOX_DEPOSIT: u8 = 0;
pub(crate) const INBOX_MATCH: u8 = 1;
pub(crate) const INBOX_UPDATE: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct InboxEntry {
    pub tau: u64,
    pub kind: u8,
    /// The stored entry: for a match, `leg_key ‖` both legs' leg data.
    pub bytes: Vec<u8>,
}

/// An item that breaks a rule is void (4.6, 4.10, 4.13); a hint fault still fails the batch,
/// so that a prover cannot void a valid item with a bad path.
pub(crate) fn void_on_violation(item: Result<(), Invalid>) -> Result<(), Invalid> {
    match item {
        Err(e) if e.is_hint_fault() => Err(e),
        _ => Ok(()),
    }
}

/// A deposit entry appends its voucher leaf (4.7, 4.13). The policy contract fixed its length.
pub(crate) fn deposit(
    zh: &ZoneHasher,
    st: &mut impl Store,
    entry: &[u8],
    acc_i: &Hash,
) -> Result<(), Invalid> {
    ensure(entry.len() == DEPOSIT, Invalid::MalformedDeposit)?;
    let mut r = Reader(entry);
    let token = r.take();
    let amount = u128::from_be_bytes(r.take());
    let lock = r.take();
    let v = note::voucher(&token, amount, &lock, acc_i);
    st.append_commitment(&note::voucher_leaf(zh, &v));
    Ok(())
}

/// Settles one match (4.10, 4.12) with validity time `tv`. A failed check leaves each root as
/// it was.
pub(crate) fn settle(
    cfg: &BatchConfig,
    st: &mut impl Store,
    legs: [&[u8]; 2],
    tv: u64,
    count: u64,
    records: &mut Vec<[u8; WITHDRAWAL]>,
) -> Result<(), Invalid> {
    let l0 = LegData::decode(legs[0]).ok_or(Invalid::MalformedLegData)?;
    let l1 = LegData::decode(legs[1]).ok_or(Invalid::MalformedLegData)?;
    ensure(
        l0.index == 0 && l1.index == 1,
        Invalid::LegIndexesNotZeroAndOne,
    )?;
    ensure(
        l0.match_id == l1.match_id && l0.anchor == l1.anchor,
        Invalid::LegsNotOneMatch,
    )?;
    settle_legs(cfg, st, &[&l0, &l1], tv, count, records)
}

/// Settles the legs of one anchor, a match's two or a cross-zone half's one, with validity
/// time `tv`: the anchor, the nullifiers, the commitments and the withdrawal records, in leg
/// order. A failed check leaves each root as it was.
pub(crate) fn settle_legs(
    cfg: &BatchConfig,
    st: &mut impl Store,
    legs: &[&LegData],
    tv: u64,
    count: u64,
    records: &mut Vec<[u8; WITHDRAWAL]>,
) -> Result<(), Invalid> {
    let zh = &cfg.leg.zh;
    let p = &cfg.leg.params;
    let anchor = legs[0].anchor;
    ensure(anchor.number < count, Invalid::AnchorMissing)?;
    let a = st.history_leaf(anchor.number)?;
    ensure(a.hash(zh) == anchor.hash, Invalid::AnchorHashMismatch)?;
    ensure(
        a.batch_time <= tv && tv - a.batch_time <= p.window,
        Invalid::AnchorOutsideWindow,
    )?;
    let nfs: Vec<&Hash> = legs.iter().flat_map(|l| &l.nullifiers).collect();
    for (i, x) in nfs.iter().enumerate() {
        ensure(!nfs[..i].contains(x), Invalid::NullifierRepeated)?;
    }
    st.checkpoint();
    for nf in &nfs {
        // A hint fault fails the whole batch, so it needs no rollback.
        if !st.insert_nullifier(nf)? {
            st.rollback();
            return Err(Invalid::NullifierAlreadySpent);
        }
    }
    for cm in legs.iter().flat_map(|l| &l.commitments) {
        st.append_commitment(cm);
    }
    for l in legs {
        if l.withdrawal != [0; WITHDRAWAL] {
            records.push(l.withdrawal);
        }
    }
    Ok(())
}

/// Applies one registry update (4.6). Every check precedes every write.
pub(crate) fn update(
    cfg: &BatchConfig,
    st: &mut impl Store,
    bytes: &[u8],
) -> Result<(), Invalid> {
    let zh = &cfg.leg.zh;
    let u = Update::parse(bytes).ok_or(Invalid::MalformedUpdate)?;
    let cur = st.read_registry(&u.key)?;
    match u.kind {
        Kind::SetAsset => {
            let (agent_key, agent_enc, params) = u
                .asset_keys()
                .expect("Update::parse fixes the payload length of a kind 0 update");
            let p = &cfg.leg.params;
            ensure(
                matches!(params.basis_days, 360 | 365),
                Invalid::UnsupportedBasisDays,
            )?;
            let bound = params
                .max_tenor
                .checked_add(p.grace + p.cadence + p.skew + 2 * p.settle());
            ensure(
                bound.is_some_and(|b| p.adapter_timelock > b),
                Invalid::MaxTenorAboveTimelockBound,
            )?;
            ensure(
                u.signatures_ok(zh, &cfg.committee, None),
                Invalid::BadUpdateSignatures,
            )?;
            let empty = sparse::empty_hashes(zh)[sparse::DEPTH];
            let (rules_root, allow_root, version) = match (u.version, cur) {
                (0, RegistryEntry::Empty) => (empty, empty, 0),
                (v, RegistryEntry::Asset(e)) if v == e.version && v > 0 => {
                    (e.rules_root, e.allow_root, v)
                }
                _ => return Err(Invalid::UpdateVersionMismatch),
            };
            let e = AssetEntry {
                agent_key,
                agent_enc,
                rules_root,
                allow_root,
                params,
                version: version + 1,
            };
            st.set_asset(&u.key, &e);
        }
        Kind::SetOwner | Kind::SetRule => {
            let RegistryEntry::Asset(mut e) = cur else {
                return Err(Invalid::NotAnAssetEntry);
            };
            ensure(u.version == e.version, Invalid::UpdateVersionMismatch)?;
            let (key, state) = u.set_target().ok_or(Invalid::InvalidLeafState)?;
            ensure(
                u.signatures_ok(zh, &cfg.committee, Some(&e.agent_key)),
                Invalid::BadUpdateSignatures,
            )?;
            if u.kind == Kind::SetOwner {
                e.allow_root = st.set_asset_tree_leaf(
                    &u.key,
                    AssetTree::Allow,
                    &e.allow_root,
                    &key,
                    &state,
                )?;
            } else {
                e.rules_root = st.set_asset_tree_leaf(
                    &u.key,
                    AssetTree::Rules,
                    &e.rules_root,
                    &key,
                    &state,
                )?;
            }
            e.version += 1;
            st.set_asset(&u.key, &e);
        }
        Kind::AddMember => {
            ensure(
                cur == RegistryEntry::Empty && u.version == 0,
                Invalid::RegistryKeyNotEmpty,
            )?;
            ensure(
                u.signatures_ok(zh, &cfg.committee, None),
                Invalid::BadUpdateSignatures,
            )?;
            let (ak, d_root) = u
                .member_keys()
                .expect("Update::parse fixes the payload length of a kind 3 update");
            debug_assert_eq!(u.key, member_key(zh, &ak));
            st.add_member(&ak, &d_root);
        }
    }
    Ok(())
}
