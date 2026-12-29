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

fn check(driver: &str, source: &str, model: &str, target: &str) {
    let names = variants(driver, source);
    assert_eq!(names, variants(model, target));
    let (_, mapping) = driver
        .split_once(&format!("fn diagnostic(self) -> {target} {{"))
        .unwrap();
    let (arms, _) = mapping.split_once("\n        }").unwrap();
    let mapped: BTreeSet<_> = arms
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("Self::"))
        .map(|line| {
            let (from, to) = line.split_once(" => ").unwrap();
            let from = from.strip_suffix("(_)").unwrap_or(from);
            assert_eq!(to, format!("{target}::{from},"));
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
    check(http, "ConnectStage", model, "HttpDialStage");
    check(http, "LimitKind", model, "HttpLimit");
    check(
        include_str!("../../straumr-tls/src/tls/error.rs"),
        "TlsLimit",
        include_str!("../../straumr-diagnostics/src/tls.rs"),
        "TlsFailureLimit",
    );
}
