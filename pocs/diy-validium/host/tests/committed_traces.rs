//! Parses and checks every committed trace without a chain or a prover.

mod common;

use common::{project_root, trace::open};

#[test]
fn committed_traces() {
    let dir = project_root().join("traces");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).expect("traces/ exists") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("the trace reads");
        let trace =
            trace_recorder::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            !trace.header.mock_proofs,
            "{} has mock proofs",
            path.display()
        );
        trace_recorder::check_notes(&trace, open)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        checked += 1;
    }
    assert_eq!(checked, 7, "one trace per scenario");
}
