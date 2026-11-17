//! Parses every file in `traces/` and runs the consumer's checks on it: the validation
//! rules of trace SPEC Section 4.2, then opening each note and summing each balance
//! (Section 4.3). It needs no chain and no prover, so a `trace-recorder` change that
//! breaks a committed trace fails here first.

mod common;

use std::fs;

use common::{
    project_root,
    trace::open,
};

#[test]
fn every_committed_trace_checks() {
    let mut checked = 0;
    for entry in fs::read_dir(project_root().join("traces")).expect("traces/") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("a readable trace");
        let trace = trace_recorder::parse(&text)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            !trace.header.mock_proofs,
            "{} has mock proofs",
            path.display()
        );
        trace_recorder::check_notes(&trace, open)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        checked += 1;
    }
    assert_eq!(checked, 3, "the three recorded scenarios");
}
