//! Textual review of known growth syntax. Each growth expression needs its own
//! budget note. Only the allocator and protocol tests check the actual bounds.
//!
//! The guards:
//!
//! - `max_message`: `Limits::max_message` (reassembly, delivered messages).
//! - `max_output`: `Limits::max_output`, plus the headroom for automatic
//!   frames and the Close.
//! - `input_buffer`: `Limits::input_buffer`.
//! - `max_head`: the head budgets of `AcceptPolicy` and `ClientHandshake`, or a head that the
//!   HTTP layer in front has limited.
//! - `fixed`: a constant size.
//! - `capacity`: writes within capacity already allocated; never grows.
//! - `caller`: sized by the caller's own arguments or configuration, never
//!   by the peer.
//!
//! Out-of-line test modules are identified from their declarations. As with
//! inline items, this assumes rustfmt layout. Indirect allocations in arbitrary
//! methods, macros or trait implementations require separate review.

use std::{collections::BTreeMap, fs, path::Path};

const GUARDS: &[&str] = &[
    "max_message",
    "max_output",
    "input_buffer",
    "max_head",
    "fixed",
    "capacity",
    "caller",
];

const GROWTH: &[&str] = &[
    ".join(",
    ".concat(",
    ".repeat(",
    "write!(",
    ".push(",
    ".push_str(",
    ".extend_from_slice(",
    ".extend(",
    ".reserve(",
    ".reserve_exact(",
    ".try_reserve(",
    ".try_reserve_exact(",
    ".resize(",
    ".insert(",
    ".append(",
    "with_capacity(",
    "vec![",
    ".to_vec()",
    ".to_owned()",
    "String::from(",
    "format!(",
    ".collect()",
    ".collect::<",
    ".to_string()",
    "Box::new(",
    "Vec::from(",
    "Arc::new(",
    "Arc::from(",
    "Box::from(",
    "::to_owned",
    "::to_string",
    "::to_vec",
    ".into_boxed_slice()",
    ".into_boxed_str()",
    "text.into()",
    "bytes.into()",
    "frames.into()",
    "list.into()",
    "preference)?.into()",
];

/// Whether `line` starts a function.
fn starts_fn(line: &str) -> bool {
    let mut rest = line.trim_start();
    for prefix in [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "const ",
        "async ",
        "unsafe ",
    ] {
        rest = rest.strip_prefix(prefix).unwrap_or(rest);
    }
    rest.starts_with("fn ")
}

/// Top-level test items end at a semicolon or an unindented closing brace.
/// Resume there so a helper between drivers cannot hide the next driver.
fn production_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut test_attribute = false;
    let mut in_test_item = false;
    text.lines().enumerate().filter(move |&(_, line)| {
        if in_test_item {
            in_test_item = line != "}";
            return false;
        }
        if matches!(line, "#[cfg(test)]" | "#[test]") {
            test_attribute = true;
            return false;
        }
        if test_attribute {
            if !line.starts_with("#[") {
                test_attribute = false;
                in_test_item = !line.ends_with(';') && !line.ends_with('}');
            }
            return false;
        }
        true
    })
}

#[test]
fn audit_resumes_after_test_items_and_resets_async_guards() {
    let source = "#[cfg(test)]\nstruct Helper;\n#[cfg(test)]\nmod tests {\n}\npub async fn run() {";
    assert_eq!(
        production_lines(source).last(),
        Some((5, "pub async fn run() {"))
    );
    assert!(starts_fn("    pub(crate) async unsafe fn run() {"));
    let drivers = include_str!("../src/dial.rs");
    for driver in ["pub(crate) mod blocking;", "pub(crate) mod tokio;"] {
        assert!(production_lines(drivers).any(|(_, line)| line == driver));
    }
}

/// The guard a `// budget:` note names, if the line is one.
fn note(line: &str) -> Option<&str> {
    let rest = line.trim_start().strip_prefix("// budget: ")?;
    let end = rest.find([':', '.', ' ']).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn sites(code: &str) -> usize {
    if code.trim_start().starts_with("//") {
        return 0;
    }
    GROWTH
        .iter()
        .map(|pattern| code.matches(pattern).count())
        .sum()
}

fn test_module(path: &Path) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    let Some(stem) = path.file_stem().and_then(|n| n.to_str()) else {
        return false;
    };
    [
        dir.with_extension("rs"),
        dir.join("mod.rs"),
        dir.join("lib.rs"),
    ]
    .into_iter()
    .any(|owner| {
        fs::read_to_string(owner).is_ok_and(|s| {
            let declaration = format!("mod {stem};");
            s.lines().any(|l| l == declaration)
                && !production_lines(&s).any(|(_, l)| l == declaration)
        })
    })
}

#[test]
fn growth_syntax_consumes_one_note_per_expression() {
    for code in [
        "protocol.map(str::to_owned)",
        "bytes.into()",
        "frames.into()",
        "Box::from(x)",
        "x.into_boxed_slice()",
    ] {
        assert_eq!(sites(code), 1, "{code}");
    }
    assert_eq!(sites("v.push(s.to_owned());"), 2);
    assert_eq!(sites("// v.push(s.to_owned());"), 0);
    let mut note = Some("caller");
    let guards: Vec<_> = ["a.push(x);", "b.push(y);"]
        .into_iter()
        .flat_map(|line| 0..sites(line))
        .map(|_| note.take())
        .collect();
    assert_eq!(guards, [Some("caller"), None]);
}

#[test]
fn test_budget_audit_every_growth_site_names_its_guard() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut directories = vec![src.clone()];
    while let Some(dir) = directories.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            // Out-of-line #[cfg(test)] modules.
            if entry.file_type().unwrap().is_dir() {
                if !test_module(&path.with_extension("rs")) {
                    directories.push(path);
                }
            } else if path.extension().is_some_and(|x| x == "rs") && !test_module(&path) {
                files.push(path);
            }
        }
    }
    assert!(files.contains(&src.join("memory.rs")));
    assert!(files.contains(&src.join("dial/blocking.rs")));
    assert!(files.contains(&src.join("dial/tokio.rs")));
    assert!(files.contains(&src.join("blocking/handshake.rs")));
    assert!(files.contains(&src.join("tokio/handshake.rs")));
    files.sort();
    let mut missing = Vec::new();
    let mut unknown = Vec::new();
    let mut by_guard: BTreeMap<&str, usize> = BTreeMap::new();
    let mut total = 0;
    let texts: Vec<_> = files
        .iter()
        .map(|f| {
            (
                f.strip_prefix(&src).unwrap().to_string_lossy().into_owned(),
                fs::read_to_string(f).unwrap(),
            )
        })
        .collect();
    for (name, text) in &texts {
        let mut guard: Option<&str> = None;
        let mut formatting = false;
        for (i, line) in production_lines(text) {
            if starts_fn(line) {
                // A formatter writes to a destination supplied by its caller.
                formatting =
                    line.trim_start().starts_with("fn fmt(") && line.contains("fmt::Formatter");
                guard = None;
            }
            if let Some(g) = note(line) {
                if GUARDS.contains(&g) {
                    guard = Some(g);
                } else {
                    unknown.push(format!("{name}:{}: {g}", i + 1));
                }
                continue;
            }
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if matches!(
                guard,
                Some("max_message" | "max_output" | "input_buffer" | "max_head")
            ) && [
                "with_capacity(",
                ".reserve(",
                ".reserve_exact(",
                ".to_vec()",
                ".to_string()",
                ".to_owned()",
                "::to_owned",
                "vec![",
            ]
            .iter()
            .any(|site| code.contains(site))
            {
                missing.push(format!(
                    "{name}:{}: use fallible buffer growth: {code}",
                    i + 1
                ));
            }
            for _ in 0..sites(code) {
                total += 1;
                match guard
                    .take()
                    .or_else(|| (formatting && code.contains("write!(")).then_some("caller"))
                {
                    Some(g) => *by_guard.entry(g).or_default() += 1,
                    None => missing.push(format!("{name}:{}: {}", i + 1, code)),
                }
            }
        }
    }
    println!("{total} growth sites: {by_guard:?}");
    assert!(
        unknown.is_empty(),
        "budget notes naming no known guard:\n{}",
        unknown.join("\n")
    );
    assert!(
        missing.is_empty(),
        "growth sites without a `// budget:` note in their function:\n{}",
        missing.join("\n")
    );
    // The scan itself still finds the sites (a broken pattern would pass
    // vacuously).
    assert!(total > 50, "only {total} growth sites found");
    for g in ["max_message", "max_output", "input_buffer", "max_head"] {
        assert!(by_guard.contains_key(g), "no site guarded by {g}");
    }
}
