//! Wildcards with explicit work and deadline accounting.
/// `*` and `?` wildcards, for patterns the operator wrote.
pub(crate) fn glob(pattern: &str, text: &str) -> bool {
    let mut steps = u64::MAX;
    glob_within(pattern, text, &mut Meter::new(&mut steps, || false)).unwrap_or(false)
}

/// What a glob may spend. One unit is a byte of text a search may cover or
/// a byte of pattern compared. Work is charged before it runs. `expired` is
/// asked whenever the units charged since it was last asked reach
/// [`crate::tuning::glob::GLOB_POLL`], refunds not counted, and once more before an answer if
/// any were charged: a deadline ends a match still within its units, and a
/// match that finished after the deadline does not answer. Between asks one
/// search window runs, at most `max(64 KiB, 2 x segment)` bytes.
pub(crate) struct Meter<'a, F> {
    steps: &'a mut u64,
    expired: F,
    /// Units charged since `expired` was last asked.
    unasked: u64,
}
impl<'a, F: Fn() -> bool> Meter<'a, F> {
    pub(crate) fn new(steps: &'a mut u64, expired: F) -> Self {
        Self {
            steps,
            expired,
            unasked: 0,
        }
    }
    /// None when the units or the time ran out.
    fn charge(&mut self, units: usize) -> Option<()> {
        let units = u64::try_from(units).ok()?;
        *self.steps = self.steps.checked_sub(units)?;
        self.unasked = self.unasked.saturating_add(units);
        if self.unasked >= crate::tuning::glob::GLOB_POLL {
            self.ask()?;
        }
        Some(())
    }
    /// None once the deadline has passed.
    fn ask(&mut self) -> Option<()> {
        self.unasked = 0;
        (!(self.expired)()).then_some(())
    }
    /// The answer, unless the deadline passed during work not yet asked about.
    fn answer(&mut self, answer: bool) -> Option<bool> {
        if self.unasked > 0 {
            self.ask()?;
        }
        Some(answer)
    }
    /// Give back units charged ahead for work that was not done.
    fn refund(&mut self, units: usize) {
        let units = u64::try_from(units).unwrap_or(u64::MAX);
        *self.steps = self.steps.saturating_add(units);
    }
}

/// `*` any run of characters and `?` exactly one character, line terminators
/// included; everything else is literal and case-sensitive, and the whole
/// text must match. None means the meter ran out, which is never a false.
///
/// Leftmost placement of each star-separated segment is exact: every
/// occurrence of a segment spans the same number of characters, so placing
/// one earlier never takes a place a later segment could use. The first and
/// last segments are anchored, the last reserved before the middle is
/// searched, so `a*a` does not match `a` twice over. A literal segment is
/// found by substring search, linear in the text, so the common patterns
/// cost what they scan however the text is padded; only a segment holding
/// `?` is tried at each position, up to segment x text comparisons, which
/// the meter bounds.
pub(crate) fn glob_within(
    pattern: &str,
    text: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<bool> {
    let answer = placed(pattern, text, meter)?;
    meter.answer(answer)
}

fn placed(pattern: &str, text: &str, meter: &mut Meter<'_, impl Fn() -> bool>) -> Option<bool> {
    meter.charge(pattern.len())?;
    let mut segments = pattern.split('*');
    let first = segments.next().unwrap_or_default();
    let Some(last) = segments.next_back() else {
        return Some(match_at(text, 0, text.len(), first, meter)? == Some(text.len()));
    };
    let Some(low) = match_at(text, 0, text.len(), first, meter)? else {
        return Some(false);
    };
    let length = last.chars().count();
    meter.charge(length)?;
    let high = match length {
        0 => text.len(),
        n => match text[low..].char_indices().rev().nth(n - 1) {
            Some((at, _)) => low + at,
            None => return Some(false),
        },
    };
    if match_at(text, high, text.len(), last, meter)? != Some(text.len()) {
        return Some(false);
    }
    let mut at = low;
    for segment in segments.filter(|s| !s.is_empty()) {
        let found = if segment.contains('?') {
            find_wild(text, at, high, segment, meter)?
        } else {
            find_literal(text, at, high, segment, meter)?
        };
        match found {
            Some(end) => at = end,
            None => return Some(false),
        }
    }
    Some(true)
}

/// Where `segment` ends if it matches `text` from byte `at` without passing
/// byte `end`.
fn match_at(
    text: &str,
    at: usize,
    end: usize,
    segment: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<Option<usize>> {
    let rest = &text[at..end];
    if !segment.contains('?') {
        meter.charge(segment.len())?;
        return Some(rest.starts_with(segment).then_some(at + segment.len()));
    }
    // Literal runs compared whole, `?` stepping over one character.
    // Charged whole, given back for what a mismatch left unread.
    meter.charge(segment.len())?;
    let mut rest = rest;
    let mut read = 0;
    for (index, run) in segment.split('?').enumerate() {
        if index > 0 {
            let mut chars = rest.chars();
            if chars.next().is_none() {
                meter.refund(segment.len() - read);
                return Some(None);
            }
            rest = chars.as_str();
            read += 1;
        }
        // The run was compared, matched or not: only what follows it is
        // given back.
        read += run.len();
        if !rest.starts_with(run) {
            meter.refund(segment.len() - read);
            return Some(None);
        }
        rest = &rest[run.len()..];
    }
    Some(Some(end - rest.len()))
}

/// The end of the leftmost `segment`, which holds no `?`, in
/// `text[at..end]`. Searched in windows, each charged before it runs, so a
/// search never starts what the meter cannot pay for, and a find gives back
/// the window past its match: the charge is the extent searched, the needle
/// included. Windows start small and double on each miss, so an early match
/// needs little in reserve however long the text. They overlap by one byte
/// short of the segment, so no match straddles a cut unseen.
fn find_literal(
    text: &str,
    mut at: usize,
    end: usize,
    segment: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<Option<usize>> {
    use crate::tuning::glob::{GLOB_FIRST, GLOB_WIDEST};
    let length = segment.len();
    let widest = GLOB_WIDEST.max(2 * length);
    let mut width = GLOB_FIRST.max(2 * length);
    loop {
        if end - at < length {
            return Some(None);
        }
        let mut stop = at.saturating_add(width).min(end);
        while !text.is_char_boundary(stop) {
            stop -= 1;
        }
        let charged = stop - at + length;
        meter.charge(charged)?;
        if let Some(offset) = text[at..stop].find(segment) {
            let found = at + offset + length;
            meter.refund(stop - found);
            return Some(Some(found));
        }
        if stop == end {
            return Some(None);
        }
        // Every start before this was searched: a match there would have
        // ended by `stop`. A literal match starts on a char boundary.
        at = stop + 1 - length;
        while !text.is_char_boundary(at) {
            at += 1;
        }
        width = widest.min(2 * width);
    }
}

/// The end of the leftmost `segment`, which holds a `?`, in `text[at..end]`.
fn find_wild(
    text: &str,
    at: usize,
    end: usize,
    segment: &str,
    meter: &mut Meter<'_, impl Fn() -> bool>,
) -> Option<Option<usize>> {
    for (offset, _) in text[at..end].char_indices() {
        meter.charge(1)?;
        if let Some(found) = match_at(text, at + offset, end, segment, meter)? {
            return Some(Some(found));
        }
    }
    Some(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    proptest::proptest! {
        #[test]
        fn glob_agrees_with_the_backtracking_oracle(
            pattern in "[ab*?é\n]{0,12}",
            text in "[abé\n*?]{0,24}",
        ) {
            proptest::prop_assert_eq!(glob(&pattern, &text), oracle(&pattern, &text));
        }
    }

    /// The matcher this one replaced, kept as the oracle: backtracking to
    /// the last star, no budget. Adapted from rama-pac's `glob_match` under
    /// MIT. See NOTICE.
    fn oracle(pattern: &str, text: &str) -> bool {
        let (mut p, mut t) = (0, 0);
        let mut star: Option<(usize, usize)> = None;
        while t < text.len() {
            let actual = text[t..].chars().next();
            match pattern[p..].chars().next() {
                Some('*') => {
                    star = Some((p, t));
                    p += 1;
                }
                Some('?') => {
                    t += actual.map_or(1, char::len_utf8);
                    p += 1;
                }
                Some(c) if Some(c) == actual => {
                    t += c.len_utf8();
                    p += c.len_utf8();
                }
                _ => {
                    let Some((at, from)) = star else {
                        return false;
                    };
                    let Some(swallow) = text[from..].chars().next() else {
                        return false;
                    };
                    p = at + 1;
                    t = from + swallow.len_utf8();
                    star = Some((at, t));
                }
            }
        }
        pattern[p..].chars().all(|c| c == '*')
    }

    fn metered(pattern: &str, text: &str, steps: u64) -> (Option<bool>, u64) {
        let mut left = steps;
        let answer = glob_within(pattern, text, &mut Meter::new(&mut left, || false));
        (answer, steps - left)
    }

    #[test]
    fn glob_edges() {
        for (pattern, text, expected) in [
            ("", "", true),
            ("", "a", false),
            ("*", "", true),
            ("**", "abc", true),
            ("a*a", "a", false),
            ("a*a", "aa", true),
            ("*é", "éé", true),
            ("?", "é", true),
            ("??", "é", false),
            ("a?c", "a\nc", true),
            ("*.Example.com", "www.example.com", false),
            ("*b*", "aaa", false),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXcYb", false),
            // A four-byte character among the ones `?` steps over.
            ("a*?é??", "a\né\u{1F642}b", true),
            ("a*?é??", "aé\u{1F642}b", false),
            ("??", "\u{1F642}é", true),
            ("?*?", "é", false),
        ] {
            assert_eq!(glob(pattern, text), expected, "{pattern:?} {text:?}");
            assert_eq!(oracle(pattern, text), expected, "{pattern:?} {text:?}");
        }
    }

    /// Across the 64 KiB window cuts: a match that straddles one, and a
    /// multibyte character sitting on one.
    #[test]
    fn literal_search_sees_across_window_cuts() {
        for pad in [65_530, 65_533, 65_535, 65_536, 131_070] {
            let mut text = "a".repeat(pad);
            text.push_str("éxyz");
            text.push_str(&"a".repeat(10));
            assert!(glob("*éxyz*", &text), "{pad}");
            assert!(glob("*xyz*", &text), "{pad}");
            assert!(!glob("*éxyq*", &text), "{pad}");
        }
        let text = "é".repeat(100_000) + "b";
        assert!(glob("*éb*", &text));
        assert!(!glob("*bé*", &text));
        // A needle wide enough to set the window, across the first cut.
        let needle = "x".repeat(40_000) + "y";
        let text = "a".repeat(60_000) + &needle + "aaaa";
        assert!(glob(&format!("*{needle}*"), &text));
        assert!(!glob(&format!("*{needle}y*"), &text));
    }

    /// An early match needs little in reserve, however long the text.
    #[test]
    fn an_easy_match_does_not_need_the_whole_window() {
        let text = "b".to_owned() + &"a".repeat(1_000_000);
        assert_eq!(metered("*b*", &text, 1_000).0, Some(true));
        assert_eq!(metered("a*b*", &text, 1_000).0, Some(false));
    }

    /// A run of a `?` segment that fails is paid for: each place it is tried
    /// at costs the run, or a long run after a `?` would search for free.
    #[test]
    fn a_failing_run_is_charged() {
        let text = "a".repeat(2_000_000);
        let pattern = format!("*?{}b*", "a".repeat(50_000));
        assert_eq!(metered(&pattern, &text, 10_000_000).0, None);
    }

    /// Literal segments cost what they scan: padding the text cannot make an
    /// easy match spend the budget, and a hard literal answer is exact.
    #[test]
    fn literal_globs_are_linear() {
        let text = "a".repeat(100_000);
        let pattern = "*a".repeat(800) + "*";
        let (answer, spent) = metered(&pattern, &text, 50_000_000);
        assert_eq!(answer, Some(true));
        assert!(spent < 10_000, "{spent}");

        let text = "a".repeat(7_000_000);
        for pattern in [
            format!("*{}b", "a".repeat(900_000)),
            format!("*{}b*", "a".repeat(900_000)),
            format!("*{}b*", "a".repeat(9)),
        ] {
            let (answer, spent) = metered(&pattern, &text, 50_000_000);
            assert_eq!(answer, Some(false));
            assert!(spent < 4 * 7_000_000, "{spent}");
        }
    }

    /// A segment with `?` is tried at each place, and the meter bounds it:
    /// running out is None, never false.
    #[test]
    fn wild_segments_run_out_instead_of_answering() {
        let text = "a".repeat(10_000);
        let pattern = format!("*{}?b*", "a".repeat(1_000));
        assert_eq!(metered(&pattern, &text, 1_000_000).0, None);
        assert_eq!(metered(&pattern, &text, u64::MAX).0, Some(false));
    }

    /// The deadline ends a match still within its units.
    #[test]
    fn the_deadline_ends_a_running_match() {
        let asked = std::cell::Cell::new(0);
        let expired = || {
            asked.set(asked.get() + 1);
            asked.get() > 2
        };
        let text = "a".repeat(10_000_000);
        let mut steps = u64::MAX;
        let answer = glob_within("*b*", &text, &mut Meter::new(&mut steps, expired));
        assert_eq!(answer, None);
        assert_eq!(asked.get(), 3);
    }
}
