//! Exact settings tables and prose claims rendered from their owners.
use straumr_base::time::Timeout;

pub const GUIDE: &str = include_str!("../../../docs/timeouts-and-errors.md");
pub const SECURITY: &str = include_str!("../../../docs/security.md");
pub const TIMEOUTS: &str = "| Setting | Default | What it counts |";

pub type Row = (&'static str, String);

pub fn tables(name: &str, expected: &[(&str, &[Row])]) {
    assert!(!expected.is_empty(), "no tables for {name}");
    let heading = format!("### `straumr-{name}`");
    assert_eq!(
        GUIDE.lines().filter(|line| *line == heading).count(),
        1,
        "{heading}"
    );
    let mut lines = GUIDE
        .lines()
        .skip_while(|line| *line != heading)
        .skip(1)
        .take_while(|line| !line.starts_with("##"));

    for &(header, rows) in expected {
        assert!(!rows.is_empty(), "no rows for {header}");
        assert_eq!(
            lines.find(|line| line.starts_with('|')),
            Some(header),
            "{heading}"
        );
        assert!(matches!(
            lines.next(),
            Some("| --- | --- | --- |" | "|---|---:|---|")
        ));
        for &(setting, ref value) in rows {
            let line = lines
                .next()
                .unwrap_or_else(|| panic!("{heading} missing {setting}"));
            let cells: Vec<_> = line.split('|').map(str::trim).collect();
            let ["", actual, default, description, ""] = cells[..] else {
                panic!("{heading} malformed row {line}");
            };
            assert!(!description.is_empty(), "{line}");
            assert_eq!(actual, setting, "{heading} {line}");
            assert_eq!(default, value, "{heading} {setting}");
        }
        assert!(
            lines.next().is_none_or(str::is_empty),
            "{heading} extra row after {header}"
        );
    }
    assert!(
        !lines.any(|line| line.starts_with('|')),
        "{heading} unexpected table"
    );
}

pub fn time(d: impl Into<Timeout>) -> String {
    let Timeout::After(d) = d.into() else {
        return "off".into();
    };
    assert_eq!(d.subsec_nanos() % 1_000_000, 0, "{d:?}");
    if d.subsec_nanos() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{} ms", d.as_millis())
    }
}

pub fn optional(d: Option<Timeout>) -> String {
    d.map_or_else(|| "`None`".into(), |d| format!("`Some({})`", time(d)))
}

pub fn count(n: impl ToString + Copy) -> String {
    let digits = n.to_string();
    let mut grouped = String::new();
    for (i, digit) in digits.char_indices() {
        if i != 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

pub fn bytes(n: impl TryInto<u64>) -> String {
    let Ok(n) = n.try_into() else {
        panic!("byte count must fit in u64")
    };
    render_bytes(n, |n| format!("{n} B"))
}

pub fn render_bytes(n: u64, raw: impl FnOnce(u64) -> String) -> String {
    for (bits, unit) in [(30, "GiB"), (20, "MiB"), (10, "KiB")] {
        if n >= 1 << bits && n.trailing_zeros() >= bits {
            return format!("{} {unit}", n >> bits);
        }
    }
    raw(n)
}

pub fn contains_once(text: &str, claim: &str) {
    assert!(!claim.trim().is_empty());
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(flat.matches(claim).count(), 1, "expected once: {claim}");
}

/// Select one paragraph, list item or table row by a unique literal on one line.
/// Wrapped lines belong to the preceding item. A nested item starts its own block.
pub fn paragraph_with<'a>(document: &'a str, anchor: &str) -> &'a str {
    assert!(!anchor.trim().is_empty() && !anchor.contains('\n'));
    let mut hits = document.match_indices(anchor);
    let (at, _) = hits.next().unwrap_or_else(|| panic!("missing {anchor}"));
    assert!(hits.next().is_none(), "ambiguous {anchor}");
    let mut start = 0;
    let mut offset = 0;
    for line in document.split_inclusive('\n') {
        let text = line.trim_start();
        let numbered = text.trim_start_matches(|c: char| c.is_ascii_digit());
        if text.is_empty()
            || text.starts_with("- ")
            || text.starts_with("* ")
            || text.starts_with('|')
            || text.starts_with('#')
            || (numbered.len() < text.len() && numbered.starts_with(". "))
        {
            if offset > at {
                return &document[start..offset];
            }
            start = offset;
        }
        offset += line.len();
    }
    &document[start..]
}

/// Keep the document-wide uniqueness check as well as checking placement.
pub fn contains_in(document: &str, anchor: &str, claim: &str) {
    contains_once(document, claim);
    contains_once(paragraph_with(document, anchor), claim);
}

#[test]
fn claims_cannot_move_to_a_neighbour() {
    let doc = "first\r\n\r\nsecond\r\n  continued\r\n- third\n  - fourth\n* fifth\n  2. sixth\n| seventh |\n| eighth |";
    contains_in(doc, "second", "second continued");
    for (anchor, next) in [
        ("first", "second"),
        ("second", "third"),
        ("third", "fourth"),
        ("fourth", "fifth"),
        ("fifth", "sixth"),
        ("sixth", "seventh"),
        ("seventh", "eighth"),
    ] {
        assert!(!paragraph_with(doc, anchor).contains(next));
    }
}

#[test]
#[should_panic(expected = "ambiguous")]
fn a_repeated_anchor_is_no_choice() {
    paragraph_with("a\n\na", "a");
}
