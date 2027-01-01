use super::*;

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
