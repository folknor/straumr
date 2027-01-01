use super::*;

#[test]
fn a_line_ends_between_characters() {
    let line = Line(format!("\n\u{2028}{}", "ø".repeat(500))).to_string();
    assert!(line.starts_with(r"\n\u{2028}"));
    assert!(line.ends_with("..."));
    assert!(line.len() <= 512);
}

#[test]
fn direction_marks_are_escaped() {
    assert_eq!(
        Line("\u{61c}\u{200e}\u{200f}").to_string(),
        r"\u{61c}\u{200e}\u{200f}"
    );
}

#[test]
fn swallowing_an_error_cannot_fill_the_gap_after_a_cut() {
    let prefix = "x".repeat(508);
    let line = Line(fmt::from_fn(|f| {
        f.write_str(&prefix)?;
        assert!(f.write_str("\u{200e}").is_err());
        f.write_str("y")
    }));
    assert_eq!(line.to_string(), format!("{prefix}..."));
}
