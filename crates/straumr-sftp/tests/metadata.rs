//! Crate-scoped checks for wire metadata shared by implementations and fixtures.

use std::{fs, path::Path};

#[test]
fn wire_metadata_has_one_source() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in fs::read_dir(root.join("src")).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "rs") && !path.ends_with("wire.rs") {
            let source = fs::read_to_string(&path).unwrap();
            assert!(
                !source.contains("@openssh.com"),
                "extension spelling in {path:?}"
            );
        }
    }

    // The standalone wire harness deliberately spells out independent vectors.
    for fixture in [
        "alloc.rs",
        "hostile.rs",
        "openssh.rs",
        "tokio.rs",
        "interop.rs",
        "common/mod.rs",
    ] {
        let source = fs::read_to_string(root.join("tests").join(fixture)).unwrap();
        for argument in source.split(".message(").skip(1) {
            assert!(
                !argument
                    .trim_start()
                    .starts_with(|c: char| c.is_ascii_digit()),
                "use wire::kind in {fixture}"
            );
        }
    }
}

#[test]
fn resource_limit_constants_live_in_limits() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let limits = fs::read_to_string(root.join("limits.rs")).unwrap();
    let owned: Vec<_> = limits.lines().filter_map(constant_name).collect();
    assert!(!owned.is_empty());
    for file in fs::read_dir(root).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "rs") && !path.ends_with("limits.rs") {
            let source = fs::read_to_string(&path).unwrap();
            for name in source.lines().filter_map(constant_name) {
                assert!(
                    !owned.contains(&name),
                    "{name} has a second owner in {path:?}"
                );
            }
        }
    }
}

fn constant_name(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("const ")?;
    let (name, _) = rest.split_once(':')?;
    Some(name)
}
