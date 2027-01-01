//! `proofs/COVERAGE.md` says of every source file what is proven about it, or
//! why nothing is.

use std::collections::BTreeSet;
use std::path::Path;

fn sources(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, root, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.insert(path.strip_prefix(root).unwrap().display().to_string());
        }
    }
}

#[test]
fn every_file_is_accounted_for() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let proofs = crates.with_file_name("proofs");
    if !proofs.exists() {
        return; // Packages are built without them.
    }
    let mut there = BTreeSet::new();
    for entry in std::fs::read_dir(crates).unwrap().flatten() {
        sources(&entry.path().join("src"), crates, &mut there);
    }
    let text = std::fs::read_to_string(proofs.join("COVERAGE.md")).unwrap();
    let rows = text.lines().filter_map(|l| l.strip_prefix("| `"));
    let rows: Vec<(&str, &str)> = rows.filter_map(|l| l.split_once("` | ")).collect();
    let listed: BTreeSet<String> = rows.iter().map(|(f, _)| (*f).to_owned()).collect();
    let missing: Vec<_> = there.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&there).collect();
    assert!(missing.is_empty(), "not in proofs/COVERAGE.md: {missing:?}");
    assert!(gone.is_empty(), "proofs/COVERAGE.md has {gone:?}");
    assert_eq!(rows.len(), listed.len(), "a file is listed twice");
    // What is said to be without tests is.
    let (_, without) = text.split_once("\n## Without\n").unwrap();
    for line in without.lines().filter_map(|l| l.strip_prefix("| `")) {
        let file = line.split('`').next().unwrap();
        let code = std::fs::read_to_string(crates.join(file)).unwrap();
        let tested = ["#[test]", "#[tokio::test", "#[kani::proof]"];
        assert!(!tested.iter().any(|t| code.contains(t)), "{file} has tests");
    }
    // The models are there.
    let models = text.split("## Without").next().unwrap();
    for name in models.split('`').skip(1).step_by(2) {
        if name.starts_with(char::is_uppercase) {
            let model = proofs.join(format!("Ownlab/{name}.lean"));
            assert!(model.exists(), "no {}", model.display());
        }
    }
}
