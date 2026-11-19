//! Cross-zone halves (README, "Cross-zone extension"): a half is one leg of a deal whose other
//! leg settles in the partner zone, in the same joint post. The post's call data lists the
//! deals it settles, and each zone's batch applies exactly the listed deals.
use crate::{
    model::{
        config::BatchConfig,
        leg::LegData,
        note::deal_zones,
    },
    primitives::{
        hash::{
            Hash,
            ZoneId,
        },
        invalid::{
            Invalid,
            ensure,
        },
        sizes::{
            DEAL,
            HASH,
            ZONE_ID,
        },
    },
};
use alloc::vec::Vec;

/// An item of the list of deals: `match_id ‖ zone_id_0 ‖ zone_id_1`. The list is the items
/// joined, with no other bytes.
pub fn deal(match_id: &Hash, zones: &[ZoneId; 2]) -> [u8; DEAL] {
    let mut b = [0u8; DEAL];
    b[..HASH].copy_from_slice(match_id);
    b[HASH..HASH + ZONE_ID].copy_from_slice(&zones[0]);
    b[HASH + ZONE_ID..].copy_from_slice(&zones[1]);
    b
}

/// The list of deals that `halves` settle in this zone, in their order: the only list
/// `check_list` accepts for them, up to order. `None` for a half that does not decode.
pub fn list_of(cfg: &BatchConfig, halves: &[Vec<u8>]) -> Option<Vec<u8>> {
    let own = cfg.leg.zh.zone_id();
    let mut list = Vec::with_capacity(halves.len() * DEAL);
    for h in halves {
        let (d, partner) = LegData::decode_half(h)?;
        if d.index > 1 {
            return None;
        }
        list.extend(deal(&d.match_id, &deal_zones(own, d.index, &partner)));
    }
    Some(list)
}

/// Decodes the halves and checks them against `list`, the joint post's call data. Each item
/// names this zone and its partner, once. Each half's deal, with this zone at the half's index
/// and the half's partner at the other, is an item. Each item is the deal of exactly one half.
pub(crate) fn check_list(
    cfg: &BatchConfig,
    list: &[u8],
    halves: &[Vec<u8>],
) -> Result<Vec<LegData>, Invalid> {
    ensure(list.len().is_multiple_of(DEAL), Invalid::ListTrailingBytes)?;
    let items: Vec<&[u8]> = list.chunks_exact(DEAL).collect();
    let own = cfg.leg.zh.zone_id();
    let pairs = [0, 1].map(|i| deal_zones(own, i, &cfg.partner.zone_id));
    for (k, item) in items.iter().enumerate() {
        let (z0, z1) = item[HASH..].split_at(ZONE_ID);
        ensure(
            pairs.iter().any(|[p0, p1]| z0 == p0 && z1 == p1),
            Invalid::ListNamesOtherZone,
        )?;
        ensure(!items[..k].contains(item), Invalid::ListItemRepeated)?;
    }
    let mut legs = Vec::with_capacity(halves.len());
    let mut deals = Vec::with_capacity(halves.len());
    for h in halves {
        let (d, partner) = LegData::decode_half(h).ok_or(Invalid::MalformedLegData)?;
        ensure(d.index <= 1, Invalid::LegIndexOutOfRange)?;
        let item = deal(&d.match_id, &deal_zones(own, d.index, &partner));
        ensure(items.contains(&&item[..]), Invalid::HalfNotListed)?;
        deals.push(item);
        legs.push(d);
    }
    for item in &items {
        match deals.iter().filter(|d| d[..] == **item).count() {
            0 => return Err(Invalid::ListedDealNotApplied),
            1 => {}
            _ => return Err(Invalid::ListedDealAppliedTwice),
        }
    }
    Ok(legs)
}
