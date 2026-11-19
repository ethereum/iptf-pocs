// Policy v2 for the `compliance_upgrade_refuses_old_transfer` scenario, which swaps it
// in for `circuits/lib/src/policy.nr` in a copy of the workspace. Same `K`, slots and
// flags as v1; a single transaction over the threshold is a hard block, not a flag.
use crate::tx_facts::TxFacts;

pub global K: u32 = 1;
global TOTAL: u32 = 0;

pub global FLAG_SINGLE_TX: u64 = 1;
pub global FLAG_AGGREGATE: u64 = 2;

global SINGLE_TX_THRESHOLD: u64 = 10_000_000_000;
global AGGREGATE_THRESHOLD: u64 = 50_000_000_000;

pub struct State {
    pub s: [u64; K],
}

pub fn zero() -> State {
    State { s: [0; K] }
}

pub fn advance(prev: State, tx: TxFacts) -> State {
    let mut next = prev;
    next.s[TOTAL] = prev.s[TOTAL] + tx.value_out;
    next
}

pub fn evaluate(tx: TxFacts, _prev: State, next: State) -> u64 {
    assert(tx.value_out <= SINGLE_TX_THRESHOLD, "single transaction over the threshold");
    let mut flags: u64 = 0;
    if next.s[TOTAL] > AGGREGATE_THRESHOLD {
        flags = flags | FLAG_AGGREGATE;
    }
    flags
}
