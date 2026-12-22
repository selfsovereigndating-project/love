//! Exercise the wire examples in the LP-20 draft.
use love_vectors::{Registry, Verdict, load_dir, run_vector};
use std::path::Path;

#[test]
fn transport_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/LP-20");
    let (vectors, problems) = load_dir(&dir);
    assert!(problems.is_empty(), "{problems:?}");
    assert!(vectors.len() >= 10);
    let registry = Registry::reference();
    for vector in vectors {
        assert_eq!(
            run_vector(&registry, &vector),
            Verdict::Passed,
            "{}",
            vector.id
        );
    }
}
