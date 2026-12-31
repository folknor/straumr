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

/// What some file systems leave out when they compare names, so that `.git` with one of these in
/// front opens `.git`. HFS+ does it with some of the format characters, and the directories
/// of Linux that fold case (ext4, F2FS, tmpfs) with all that Unicode calls
/// `Default_Ignorable_Code_Point`. This is the latter, which has the former in it.
fn is_ignorable(c: char) -> bool {
    matches!(c,
        '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
        | '\u{FFA0}' | '\u{FFF0}'..='\u{FFF8}' | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// Whether a name begins with a dot, or with one of the characters whose compatibility
/// decomposition does. ZFS compares names in that form if it is told to (`normalization=formKD`).
/// No other normalisation, and no folding of case, makes a dot of anything else.
fn is_hidden(seg: &str) -> bool {
    seg.starts_with([
        '.', '\u{2024}', '\u{2025}', '\u{2026}', '\u{FE19}', '\u{FE30}', '\u{FE52}', '\u{FF0E}',
    ])
}

/// Whether a decoded segment may name a file. It is judged by what is left for a file system that
/// ignores some characters. That refuses all that would be refused with them.
fn safe_segment(seg: &str) -> bool {
    let seg: &str = &seg
        .chars()
        .filter(|c| !is_ignorable(*c))
        .collect::<String>();
    !seg.is_empty()
        && !is_hidden(seg)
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
