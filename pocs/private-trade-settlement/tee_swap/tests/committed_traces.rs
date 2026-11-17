//! Every committed trace in `traces/` passes the checks a consumer runs: SPEC Section
//! 4.2, then Section 4.3. A change to `trace-recorder` that breaks a committed trace
//! fails here, without a chain or a prover.

use std::{
    fs,
    path::Path,
};

#[test]
fn every_committed_trace_checks() {
    let traces = Path::new(env!("CARGO_MANIFEST_DIR")).join("traces");
    let mut checked = 0;
    for entry in fs::read_dir(traces).expect("traces/") {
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
        // No note in this PoC is a sealring ciphertext, so no key opens one.
        trace_recorder::check_notes(&trace, |_, _, _| None)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        checked += 1;
    }
    assert_eq!(checked, 4, "the four recorded scenarios");
}
