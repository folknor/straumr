//! Every reader of foreign bytes in the published crates has a target, or a reason why not.
//!
//! The list is `readers.txt` beside this file. [`source`] finds the readers in the parsed source,
//! so a new one fails this test until somebody has said what becomes of it. What the list says
//! of the targets is held against their `milestones.txt`, and those against the seeds, by each
//! fuzz package. That a target reports a mark for what it stands for is up to whoever adds the
//! entry.
//!
//! The list has blocks. The first line of one is the evidence for all that follow:
//!
//! - `= TARGET: MARK`: every input that reaches the mark went through these, and they gave an
//!   answer.
//! - `= not: REASON`: no target has them.
//!
//! The others name readers, separated by spaces:
//!
//! - `CRATE: Type::name name` for those that are declared `pub`. Where a crate has several with one
//!   name, `web/form.rs::Type::name` says which file is meant.
//! - `CRATE/src/PATH` for all others in this file, or below this directory if it ends in `/`. The
//!   longest path counts, so a file can have another entry than its directory. A reader that
//!   is new there is taken for a part of what is there already.

mod progress;
mod source;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use source::Reader;

/// A package declares its targets here. The workspace check independently
/// requires a declaration for every binary that uses the engine.
fn packages() -> Vec<std::path::PathBuf> {
    let tools = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut dirs: Vec<_> = std::fs::read_dir(tools)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|dir| dir.join("milestones.txt").is_file())
        .collect();
    dirs.sort();
    assert!(!dirs.is_empty());
    dirs
}

/// The marks of all targets, as `TARGET: MARK`.
fn marks(milestones: &[&str]) -> BTreeSet<String> {
    let lines = milestones.iter().flat_map(|text| text.lines());
    lines
        .flat_map(|line| {
            let mut parts = line.split(" | ");
            let target = parts.next().unwrap_or_default();
            parts.map(move |mark| format!("{target}: {mark}"))
        })
        .collect()
}

/// What is wrong with `list`.
fn faults(list: &str, readers: &BTreeSet<Reader>, marks: &BTreeSet<String>) -> Vec<String> {
    let mut faults = Vec::new();
    let mut named: BTreeSet<&Reader> = BTreeSet::new();
    let mut paths: BTreeMap<&str, bool> = BTreeMap::new();
    let mut evidence = None;
    for line in list.lines().filter(|line| !line.is_empty()) {
        if line.starts_with('#') {
            continue;
        }
        if let Some(says) = line.strip_prefix("= ") {
            evidence = Some(says);
            let reason = says.strip_prefix("not: ");
            if !reason.map_or_else(|| marks.contains(says), |why| !why.is_empty()) {
                faults.push(format!("no seed shows {says:?}"));
            }
            continue;
        }
        if evidence.is_none() {
            faults.push(format!("no evidence before {line:?}"));
        }
        let Some((package, names)) = line.split_once(": ") else {
            if paths.insert(line, false).is_some() {
                faults.push(format!("{line} is there twice"));
            }
            continue;
        };
        for entry in names.split(' ') {
            let (file, name) = match entry.split_once(".rs::") {
                Some((file, name)) => (format!("/{file}.rs"), name),
                None => (String::new(), entry),
            };
            let of: Vec<_> = readers
                .iter()
                .filter(|reader| {
                    reader.name.as_deref() == Some(name)
                        && reader.package() == package
                        && reader.file.ends_with(&file)
                })
                .collect();
            match of[..] {
                [] => faults.push(format!("{package} has no public reader {entry}")),
                [one] if named.insert(one) => {}
                [_] => faults.push(format!("{package}: {entry} is there twice")),
                _ => {
                    let files: Vec<_> = of.iter().map(|reader| &reader.file).collect();
                    faults.push(format!("{package}: {entry} is in each of {files:?}"));
                }
            }
        }
    }
    for reader in readers {
        let file = &reader.file;
        if let Some(name) = &reader.name {
            if !named.contains(reader) {
                faults.push(format!("{file}: {name} is new, and no entry says why"));
            }
            continue;
        }
        let covers = |path: &str| path == file || path.ends_with('/') && file.starts_with(path);
        // The last is the longest: all that cover one file begin alike.
        match paths.iter_mut().rfind(|(path, _)| covers(path)) {
            Some((_, used)) => *used = true,
            None => faults.push(format!("{file} has readers, and no entry says which")),
        }
    }
    let unused = paths.iter().filter(|(_, used)| !**used);
    faults.extend(unused.map(|(path, _)| format!("{path} has no readers of its own")));
    faults
}

#[test]
fn every_reader_is_accounted_for() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let lists: Vec<_> = packages()
        .iter()
        .map(|dir| std::fs::read_to_string(dir.join("milestones.txt")).unwrap())
        .collect();
    let lists: Vec<_> = lists.iter().map(String::as_str).collect();
    // The AST identifies readers. Only the author can say which mark proves
    // a reader ran, or why the reader has no target.
    let list = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/inventory/readers.txt"),
    )
    .unwrap();
    let faults = faults(&list, &source::readers(&crates), &marks(&lists));
    assert!(faults.is_empty(), "readers.txt:\n{}", faults.join("\n"));
}

#[test]
fn a_reader_is_known_by_its_signature() {
    let file = syn::parse_file(
        r#"
        pub fn parse_all(text: &str) {}
        pub fn of(bytes: &[u8]) -> Option<u8> { None }
        pub fn derive(p: Password<'_>) -> Result<(), ()> { Ok(()) }
        pub fn check_salt(s: Salt<'_>) {}
        pub fn read_message(m: Plaintext<'_>) {}
        fn own(from: impl std::io::Read) -> std::io::Result<()> { Ok(()) }
        pub fn length(bytes: &[u8]) -> usize { 0 }
        pub fn fill(room: &mut [u8]) -> Result<(), ()> { Ok(()) }
        pub fn number(n: u32) -> Option<u32> { None }
        struct Of<T>(T);
        impl<T: AsRef<str>> Of<T> {
            pub fn new(text: T) -> Result<Self, ()> { Err(()) }
            pub fn sends(&self, bytes: &[u8]) -> Result<(), ()> { Ok(()) }
            pub fn try_feed(&mut self, bytes: Vec<u8>) {}
            pub fn within<R>(from: R) -> Result<Self, ()> where R: std::io::BufRead { Err(()) }
            pub fn plain<R: Clone>(from: R) -> Result<Self, ()> { Err(()) }
        }
        impl std::str::FromStr for Of<u8> {
            type Err = ();
            fn from_str(text: &str) -> Result<Self, ()> { Err(()) }
        }
        mod inner { pub fn decode(text: String) {} }
        #[cfg(test)] pub fn read_test(text: &str) {}
        #[cfg(all(test, unix))] mod tests { pub fn read(text: &str) {} }
        #[cfg(any(test, unix))] pub fn read_most(text: &str) {}
        "#,
    )
    .unwrap();
    let found = source::functions(&file.items);
    let found: Vec<_> = found
        .iter()
        .map(|(name, public)| format!("{}{name}", if *public { "pub " } else { "" }))
        .collect();
    assert_eq!(
        found,
        [
            "pub parse_all",
            "pub of",
            "pub derive",
            "pub check_salt",
            "pub read_message",
            "own",
            "pub Of::new",
            "pub Of::try_feed",
            "pub Of::within",
            "Of::from_str",
            "pub decode",
            "pub read_most",
        ]
    );
}

#[test]
fn the_list_has_no_gaps() {
    let reader = |file: &str, name: Option<&str>| Reader {
        file: file.into(),
        name: name.map(Into::into),
    };
    let readers = BTreeSet::from([
        reader("a/src/x.rs", Some("T::read")),
        reader("a/src/y/z.rs", Some("T::read")),
        reader("a/src/x.rs", None),
        reader("a/src/y/z.rs", None),
    ]);
    let marks = marks(&["t | m | n o"]);
    assert_eq!(marks, BTreeSet::from(["t: m".into(), "t: n o".into()]));
    let check = |list: &str| faults(list, &readers, &marks);
    let good = "= t: n o\na: x.rs::T::read y/z.rs::T::read\na/src/\n";
    assert_eq!(check(good), [""; 0]);
    let split =
        "# A note.\n= t: m\na: x.rs::T::read y/z.rs::T::read\na/src/\n= not: why\na/src/y/\n";
    assert_eq!(check(split), [""; 0]);
    let with = |more: &str| check(&format!("{good}{more}"));
    assert_eq!(
        with("a: x.rs::T::read"),
        ["a: x.rs::T::read is there twice"]
    );
    assert_eq!(with("a: gone"), ["a has no public reader gone"]);
    assert_eq!(with("a/src/w.rs"), ["a/src/w.rs has no readers of its own"]);
    assert_eq!(with("= t: other"), ["no seed shows \"t: other\""]);
    assert_eq!(with("= not: "), ["no seed shows \"not: \""]);
    assert_eq!(
        check("= t: m\na: T::read\na/src/y/z.rs"),
        [
            "a: T::read is in each of [\"a/src/x.rs\", \"a/src/y/z.rs\"]",
            "a/src/x.rs has readers, and no entry says which",
            "a/src/x.rs: T::read is new, and no entry says why",
            "a/src/y/z.rs: T::read is new, and no entry says why",
        ]
    );
}
