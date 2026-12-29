// Segment policy adapted from web-net under MIT, see NOTICE.
/// Windows device names, refused everywhere so a site behaves the same on
/// every system.
fn is_device_name(seg: &str) -> bool {
    // Windows ignores spaces before the extension (`CON .txt`) and takes
    // superscript digits as port numbers (`COM¹`).
    let stem = seg
        .split('.')
        .next()
        .unwrap_or(seg)
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(port) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = port.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '¹' | '²' | '³'), None)
    )
}

/// Whether this has the form of the second name that Windows makes for a
/// file whose own does not fit into 8.3 characters. It opens the file as
/// well, and shows nothing of what the first one is refused for: `GIT~1`
/// is `.git`. Refused everywhere, as device names are.
fn is_short_name(seg: &str) -> bool {
    let (stem, extension) = seg.split_once('.').unwrap_or((seg, ""));
    let numbered = stem.rsplit_once('~').is_some_and(|(_, number)| {
        !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
    });
    numbered
        && stem.chars().count() <= 8
        && extension.chars().count() <= 3
        && !extension.contains('.')
}

/// Whether a decoded segment may name a file.
fn safe_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && !seg.contains([':', '\\', '/', '\0'])
        && !seg.ends_with(['.', ' '])
        && !is_device_name(seg)
        && !is_short_name(seg)
}
pub(super) struct Component(String);
impl Component {
    pub(super) fn sibling(&self, coding: straumr_http_core::ContentCoding) -> Self {
        use straumr_http_core::ContentCoding::*;
        let suffix = match coding {
            Br => ".br",
            Zstd => ".zst",
            Gzip => ".gz",
            Identity => "",
        };
        Self(format!("{}{suffix}", self.0))
    }
    pub(super) fn name(&self) -> &str {
        &self.0
    }
}
pub(super) fn segment(s: &str) -> Option<Component> {
    let s = crate::web::RawPath::new(s).decode()?;
    (safe_segment(&s) && !s.chars().any(char::is_control)).then_some(Component(s))
}
