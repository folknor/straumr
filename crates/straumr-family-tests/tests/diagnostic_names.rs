//! Drivers own policy and display. Their diagnostic counterparts must have the
//! same complete set of names, including variants no driver currently emits.
use std::collections::BTreeSet;

fn variants<'a>(source: &'a str, name: &str) -> BTreeSet<&'a str> {
    let (_, body) = source.split_once(&format!("pub enum {name} {{")).unwrap();
    let (fields, _) = body.split_once("\n}").unwrap();
    fields
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .map(|line| line.strip_suffix(',').unwrap().split('(').next().unwrap())
        .collect()
}

/// `mapping` begins the match of the driver, and `answer` turns the name of a variant into the
/// start of its arm.
fn check(
    (driver, source): (&str, &str),
    (model, target): (&str, &str),
    mapping: &str,
    answer: impl Fn(&str) -> String,
) {
    let names = variants(driver, source);
    assert_eq!(names, variants(model, target));
    let (_, arms) = driver.split_once(mapping).unwrap();
    let (arms, _) = arms.split_once("\n        }").unwrap();
    let mapped: BTreeSet<_> = arms
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("Self::"))
        .map(|line| {
            let (from, to) = line.split_once(" => ").unwrap();
            let from = from.strip_suffix("(_)").unwrap_or(from);
            assert!(to.starts_with(&answer(from)), "{line}");
            from
        })
        .collect();
    assert_eq!(names, mapped);
}

#[test]
fn diagnostic_names_agree_in_both_directions() {
    let http = concat!(
        include_str!("../../straumr-http/src/error.rs"),
        "\n",
        include_str!("../../straumr-http/src/error/client.rs"),
    );
    let model = include_str!("../../straumr-diagnostics/src/http.rs");
    for (source, target) in [
        ("ConnectStage", "HttpDialStage"),
        ("LimitKind", "HttpLimit"),
    ] {
        check(
            (http, source),
            (model, target),
            &format!("fn diagnostic(self) -> {target} {{"),
            |name| format!("{target}::{name},"),
        );
    }
    // The alert stands beside the name there.
    check(
        (
            include_str!("../../straumr-tls/src/tls/error.rs"),
            "TlsLimit",
        ),
        (
            include_str!("../../straumr-diagnostics/src/tls.rs"),
            "TlsFailureLimit",
        ),
        "let (limit, alert) = match self {",
        |name| format!("(L::{name}, A::"),
    );
}
