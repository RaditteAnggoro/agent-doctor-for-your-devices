use std::path::Path;

#[test]
fn workspace_crates_follow_the_adr_boundaries() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let graph = workspace_rules::load(&crates).expect("read crate manifests");
    assert!(
        graph.len() >= 12,
        "expected the 12 planned crates, found {}",
        graph.len()
    );
    let broken = workspace_rules::violations(&graph);
    assert!(
        broken.is_empty(),
        "crate boundary violations:\n{}",
        broken.join("\n")
    );
}
