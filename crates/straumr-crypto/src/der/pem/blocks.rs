//! Where the blocks of a PEM text are. Every reader of PEM goes by this, so that none finds a
//! block that another does not see.
//!
//! Text between the blocks can be anything, so a damaged boundary looks like text. What is
//! recognised as a boundary therefore counts for every reader that it concerns, if only to
//! refuse: damage never allows a block to be decoded, and never hides one.

use super::{PemError, PemLabel, base64_decode_into, check_base64};
use crate::secret::SecretBytes;
use alloc::vec::Vec;
use straumr_base::wipe::Zeroizing;

pub(super) const BEGIN: &str = "-----BEGIN ";
pub(super) const END: &str = "-----END ";
pub(super) const DASHES: &str = "-----";
const BOM: &str = "\u{feff}";

/// The blocks of `text`, in order, each with a verdict on it.
///
/// - A block begins with a `BEGIN` line, which can be indented and can have a byte order mark.
///   A marker behind other text in its line, such as a comment sign, begins nothing.
///   The contents can follow in the same line.
/// - It can also begin right behind the end of a sound block, as in files that were joined
///   without a line end between them. Any other marker in the rest of a line that has an `END`
///   gives a block that is [`PemError::Boundary`], whatever is in it.
/// - It ends at the next `END`. If another block begins before that it is
///   [`PemError::Unterminated`].
/// - An `END` without a `BEGIN` is a block by itself, and [`PemError::Boundary`].
///
/// This allocates nothing and takes time in proportion to the text.
pub fn pem_blocks(text: &str) -> PemBlocks<'_> {
    PemBlocks {
        text,
        at: 0,
        place: Place::LineStart,
    }
}

/// One block out of a PEM text, from [`pem_blocks`].
///
/// It can be a private key, so `Debug` shows neither what is in it nor a label that is not known here.
#[derive(Clone)]
pub struct PemBlock<'a> {
    /// What the opening boundary says or was meant to say, and that of a closing one without it.
    named: &'a str,
    /// What the closing one says, if that is something else.
    closed_as: Option<&'a str>,
    /// If it is sound, `body` is Base64.
    verdict: Result<usize, PemError>,
    body: &'a str,
}

impl<'a> PemBlock<'a> {
    /// The label, unless a boundary is damaged. It is input like any other, so it does not belong into a
    /// message. [`known`](Self::known) is for that. [`pem_encode`](super::pem_encode) takes whatever is
    /// returned here.
    pub fn label(&self) -> Option<&'a str> {
        (self.verdict != Err(PemError::Boundary)).then_some(self.named)
    }

    /// The [`label`](Self::label), if it is one of those known here.
    pub fn known(&self) -> Option<PemLabel> {
        self.label().and_then(PemLabel::of)
    }

    /// Whether this is, or was meant to be, a certificate of any kind: its label is `CERTIFICATE`
    /// or ends in that word, as `TRUSTED CERTIFICATE` does. A request for one is none.
    pub fn is_certificate(&self) -> bool {
        self.is_of(Family::Certificate)
    }

    /// Whether this is, or was meant to be, a private key of any kind, readable here or not: its label is
    /// `PRIVATE KEY` or ends in those words.
    pub fn is_private_key(&self) -> bool {
        self.is_of(Family::PrivateKey)
    }

    /// Whether either boundary names a revocation list. A damaged boundary
    /// with an unreadable label may hide one, as may a swallowed opener.
    pub fn crl_boundary(&self) -> CrlBoundary {
        if self.is_of(Family::Crl) {
            return CrlBoundary::Relevant;
        }
        let unknown = |label: &str| Family::of(label).is_none() && PemLabel::of(label).is_none();
        if (matches!(
            self.verdict,
            Err(PemError::Boundary | PemError::Unterminated)
        ) && self.concerns(unknown))
            || (self.verdict.is_err() && self.body.contains(BEGIN))
        {
            return CrlBoundary::Uncertain;
        }
        CrlBoundary::Unrelated
    }

    /// Whether the block is sound: its boundaries, and the Base64 between them. What that
    /// encodes is not looked at.
    pub fn validate(&self) -> Result<(), PemError> {
        self.verdict.map(|_| ())
    }

    /// Exact size after Base64 decoding, available without allocating.
    pub fn decoded_len(&self) -> Result<usize, PemError> {
        self.verdict
    }

    /// What is in the block, in an ordinary buffer. For a secret there is
    /// [`decode_secret`](Self::decode_secret).
    pub fn decode(&self) -> Result<Vec<u8>, PemError> {
        Ok(core::mem::take(&mut *self.guarded()?))
    }

    /// [`decode`](Self::decode) for a secret. It leaves no copy behind.
    pub fn decode_secret(&self) -> Result<SecretBytes, PemError> {
        self.guarded().map(SecretBytes::new)
    }

    /// [`decode`](Self::decode) if this is a sound block with that label.
    pub fn decode_as(&self, label: PemLabel) -> Result<Vec<u8>, PemError> {
        self.verdict?;
        if self.known() != Some(label) {
            return Err(self.unwanted());
        }
        self.decode()
    }

    fn guarded(&self) -> Result<Zeroizing<Vec<u8>>, PemError> {
        base64_decode_into(self.body, self.verdict?)
    }

    /// Why this block will not do for somebody who has no use for its label.
    pub(crate) fn unwanted(&self) -> PemError {
        self.verdict.err().unwrap_or(PemError::OtherLabel {
            found: self.known(),
        })
    }

    /// Whether either boundary has a label that is wanted. One block counts once.
    fn concerns(&self, wanted: impl Fn(&str) -> bool) -> bool {
        wanted(self.named) || self.closed_as.is_some_and(wanted)
    }

    fn is_of(&self, family: Family) -> bool {
        self.concerns(|label| Family::of(label) == Some(family))
    }
}

impl core::fmt::Debug for PemBlock<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PemBlock")
            .field("known", &self.known())
            .field("verdict", &self.validate())
            .finish_non_exhaustive()
    }
}

/// Evidence about the kind of document even when decoding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrlBoundary {
    /// A CRL label, including formats this reader cannot decode.
    Relevant,
    /// The boundary identifies another kind of document.
    Unrelated,
    /// Damage prevents ruling out a CRL.
    Uncertain,
}

/// Labels that stand for the same thing in another format.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Certificate,
    PrivateKey,
    Crl,
}

impl Family {
    fn of(label: &str) -> Option<Self> {
        let ends_in = |words: PemLabel| {
            label
                .strip_suffix(words.as_str())
                .is_some_and(|before| before.is_empty() || before.ends_with(' '))
        };
        if label == "CRL" || label.ends_with(" CRL") {
            Some(Self::Crl)
        } else if ends_in(PemLabel::Certificate) {
            Some(Self::Certificate)
        } else if ends_in(PemLabel::PrivateKey) {
            Some(Self::PrivateKey)
        } else {
            None
        }
    }
}

/// The only block with this label.
pub(super) fn only_labelled<'a>(text: &'a str, label: &str) -> Result<PemBlock<'a>, PemError> {
    only(
        text,
        |block| block.concerns(|l| l == label),
        Family::of(label),
    )
}

pub(crate) fn private_candidate(text: &str) -> Result<PemBlock<'_>, PemError> {
    only(text, PemBlock::is_private_key, None)
}

/// The only block that is `wanted`. If there is none, the error is about the first one of the
/// same `family`, or else about the first one.
fn only<'a>(
    text: &'a str,
    wanted: impl Fn(&PemBlock<'a>) -> bool,
    family: Option<Family>,
) -> Result<PemBlock<'a>, PemError> {
    let (mut found, mut several, mut damaged) = (None, false, false);
    let (mut relative, mut first) = (None, None);
    for block in pem_blocks(text) {
        if wanted(&block) {
            if block.verdict == Err(PemError::Boundary) {
                damaged = true;
            } else if found.is_some() {
                several = true;
            } else {
                found = Some(block);
            }
        } else if relative.is_none() && family.is_some_and(|family| block.is_of(family)) {
            relative = Some(block);
        } else if first.is_none() {
            first = Some(block);
        }
    }
    if several {
        return Err(PemError::Several);
    }
    // How many there are, nobody can say then.
    if damaged {
        return Err(PemError::Boundary);
    }
    found.ok_or_else(|| {
        relative
            .or(first)
            .map_or(PemError::NoBlock, |block| block.unwanted())
    })
}

/// Whether a boundary can have this label. The writers go by it as well.
pub(super) fn is_label(label: &str) -> bool {
    !label.is_empty()
        && trimmed(label) == label
        && !label.contains(DASHES)
        && !label.contains(char::is_control)
}

/// What a damaged boundary was probably meant to say.
fn trimmed(label: &str) -> &str {
    label.trim_matches([' ', '\t', '\u{feff}', '-'])
}

/// The length of the blank at `at`, which can stand before a boundary.
fn blank(text: &str, at: usize) -> Option<usize> {
    let rest = &text.as_bytes()[at..];
    match rest.first() {
        Some(b' ' | b'\t') => Some(1),
        _ => rest.starts_with(BOM.as_bytes()).then_some(BOM.len()),
    }
}

fn is_line_end(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

/// What the scanner has passed in the line that it is in.
#[derive(Clone, Copy)]
enum Place {
    /// Only blanks.
    LineStart,
    /// Some text.
    Text,
    /// An `END`, whose dashes go up to `from`. `joins` is whether a block may begin here: the one
    /// before is sound and only blanks came since.
    Tail { from: usize, joins: bool },
}

/// The iterator of [`pem_blocks`].
#[derive(Clone)]
pub struct PemBlocks<'a> {
    text: &'a str,
    at: usize,
    place: Place,
}

impl core::fmt::Debug for PemBlocks<'_> {
    /// Shows nothing of the text.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PemBlocks").finish_non_exhaustive()
    }
}

/// The label of a boundary.
struct Named<'a> {
    label: &'a str,
    sound: bool,
    /// Where its closing dashes are, or the end of the line without them.
    end: usize,
    /// Behind them.
    next: usize,
}

impl<'a> PemBlocks<'a> {
    fn starts_with(&self, marker: &str) -> bool {
        self.text.as_bytes()[self.at..].starts_with(marker.as_bytes())
    }

    /// Reads the label that begins at `start`.
    fn name(&self, start: usize) -> Named<'a> {
        let bytes = self.text.as_bytes();
        let mut end = start;
        let mut closed = false;
        while end < bytes.len() && !is_line_end(bytes[end]) {
            closed = bytes[end..].starts_with(DASHES.as_bytes());
            if closed {
                break;
            }
            end += 1;
        }
        let label = &self.text[start..end];
        Named {
            label: trimmed(label),
            sound: closed && is_label(label),
            end,
            next: if closed { end + DASHES.len() } else { end },
        }
    }

    /// Goes to the next boundary outside a block. Returns whether a block may begin there.
    fn find(&mut self) -> Option<bool> {
        while let Some(&byte) = self.text.as_bytes().get(self.at) {
            if self.starts_with(BEGIN) || self.starts_with(END) {
                match self.place {
                    Place::LineStart => return Some(true),
                    // Short of dashes, the two boundaries share some.
                    Place::Tail { from, joins } => return Some(joins && self.at >= from),
                    Place::Text => {}
                }
            }
            if is_line_end(byte) {
                self.place = Place::LineStart;
            } else if let Some(blank) = blank(self.text, self.at) {
                self.at += blank;
                continue;
            } else {
                match &mut self.place {
                    Place::Tail { from, joins } => *joins &= self.at < *from,
                    place => *place = Place::Text,
                }
            }
            self.at += 1;
        }
        None
    }

    /// Goes from the opening boundary to the closing one, or to the next block. Returns
    /// whether it is the closing one.
    fn find_end(&mut self) -> bool {
        let mut line_start = false;
        while let Some(&byte) = self.text.as_bytes().get(self.at) {
            if self.starts_with(END) {
                return true;
            }
            if line_start && self.starts_with(BEGIN) {
                return false;
            }
            if let Some(blank) = blank(self.text, self.at) {
                self.at += blank;
            } else {
                line_start = is_line_end(byte);
                self.at += 1;
            }
        }
        false
    }

    /// Goes behind the closing boundary here, up to its dashes: a marker can share them.
    fn close(&mut self) -> Named<'a> {
        let name = self.name(self.at + END.len());
        self.at = name.end;
        self.place = Place::Tail {
            from: name.next,
            joins: false,
        };
        name
    }
}

impl<'a> Iterator for PemBlocks<'a> {
    type Item = PemBlock<'a>;

    fn next(&mut self) -> Option<PemBlock<'a>> {
        let may_begin = self.find()?;
        if self.starts_with(END) {
            let name = self.close();
            return Some(PemBlock {
                named: name.label,
                closed_as: None,
                verdict: Err(PemError::Boundary),
                body: "",
            });
        }
        let name = self.name(self.at + BEGIN.len());
        self.at = name.next;
        // Another dash belongs to neither the boundary nor the contents, unless there are none.
        let dash = self.text[self.at..].starts_with('-') && !self.starts_with(END);
        let sound = may_begin && name.sound && !dash;
        if !self.find_end() {
            self.place = Place::LineStart;
            return Some(PemBlock {
                named: name.label,
                closed_as: None,
                verdict: Err(if sound {
                    PemError::Unterminated
                } else {
                    PemError::Boundary
                }),
                body: &self.text[name.next..self.at],
            });
        }
        let body = &self.text[name.next..self.at];
        let end = self.close();
        let same = end.label == name.label;
        let verdict = if sound && end.sound && same {
            check_base64(body)
        } else {
            Err(PemError::Boundary)
        };
        if let Place::Tail { joins, .. } = &mut self.place {
            *joins = verdict.is_ok();
        }
        Some(PemBlock {
            named: name.label,
            closed_as: (!same).then_some(end.label),
            verdict,
            body,
        })
    }
}

impl core::iter::FusedIterator for PemBlocks<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::{String, ToString};

    /// Each block by its label, if it has one, and the verdict.
    fn scan(text: &str) -> Vec<(Option<&str>, Result<(), PemError>)> {
        pem_blocks(text)
            .map(|block| (block.label(), block.validate()))
            .collect()
    }

    /// The contents of the only block with this label.
    fn read(text: &str, label: &str) -> Result<Vec<u8>, PemError> {
        only_labelled(text, label)?.decode()
    }

    const A: &str = "-----BEGIN A-----\nAAAA\n-----END A-----";
    const B: &str = "-----BEGIN B-----\nBBBB\n-----END B-----";
    const SOUND_A: (Option<&str>, Result<(), PemError>) = (Some("A"), Ok(()));
    const SOUND_B: (Option<&str>, Result<(), PemError>) = (Some("B"), Ok(()));
    const DAMAGED: (Option<&str>, Result<(), PemError>) = (None, Err(PemError::Boundary));

    #[test]
    fn a_block_begins_at_a_line_or_behind_a_sound_one() {
        for between in [
            "",
            "\n",
            "\r",
            "\r\n",
            "  \t",
            "\n \t",
            "\u{feff}",
            "\n\u{feff}",
            "\ntext\n",
            " text\n",
        ] {
            let text = format!("\u{feff}{A}{between}{B}");
            assert_eq!(scan(&text), [SOUND_A, SOUND_B], "{between:?}");
        }
        // Behind a comment sign nothing begins, and its `END` has a line of its own.
        assert_eq!(scan(&format!("# {A}")), [DAMAGED]);
        assert_eq!(scan(&format!("# {}", A.replace('\n', ""))), []);
        assert_eq!(scan(&A.replace("-----B", "----B")), [DAMAGED]);
        assert_eq!(scan("nothing\n-----BEGIN"), []);
    }

    #[test]
    fn contents_can_share_the_line() {
        assert_eq!(read(&A.replace('\n', " "), "A"), Ok(alloc::vec![0; 3]));
        assert_eq!(
            read("-----BEGIN A----------END A-----", "A"),
            Ok(Vec::new())
        );
        assert_eq!(scan("-----BEGIN A------AAAA-----END A-----"), [DAMAGED]);
    }

    /// Of what follows an `END` in its line only a plain join is accepted. Everything else is
    /// noticed all the same, whether or not it takes further lines.
    #[test]
    fn a_doubtful_join_is_seen_and_never_decoded() {
        for b in [B.to_string(), B.replace('\n', "")] {
            // Ten are the two boundaries, and with fewer they share some.
            for dashes in 5..20 {
                let join = "-".repeat(dashes);
                let text = format!("{}{join}{}", &A[..A.len() - 5], &b[5..]);
                let second = if dashes == 10 { SOUND_B } else { DAMAGED };
                assert_eq!(scan(&text), [SOUND_A, second], "{dashes}: {text}");
            }
            for junk in ["-", "x", "# ", " x ", "é"] {
                let text = format!("{A}{junk}{b}{}", A.replace('A', "C"));
                assert_eq!(scan(&text), [SOUND_A, DAMAGED, DAMAGED], "{junk}");
            }
            // Behind a broken block, also if that is of no interest.
            for broken in [A.replace("AAAA", "!!!!"), A.replace("END A", "END C")] {
                let text = format!("{broken}{b}");
                let found = scan(&text);
                assert_eq!(found.len(), 2);
                assert_eq!(found[1], DAMAGED);
                assert_eq!(read(&text, "B"), Err(PemError::Boundary));
                assert_eq!(scan(&format!("{broken}\n{b}"))[1], SOUND_B);
            }
        }
    }

    #[test]
    fn a_missing_end_costs_only_its_block() {
        let cut = "-----BEGIN A-----\nAAAA\n";
        let unterminated = (Some("A"), Err(PemError::Unterminated));
        assert_eq!(scan(cut), [unterminated]);
        assert_eq!(
            scan(&format!("{cut}{cut}{B}")),
            [unterminated, unterminated, SOUND_B]
        );
        // In the middle of a line it is a part of the contents.
        let inside = format!("{cut}# {}", A.replace("AAAA", "BBBB"));
        assert_eq!(scan(&inside), [(Some("A"), Err(PemError::Base64))]);
    }

    /// A block that another one runs into must not take it along in silence.
    #[test]
    fn two_labels_concern_the_readers_of_both() {
        let text = format!("{B}\n-----BEGIN OTHER-----\n# {B}");
        assert_eq!(scan(&text), [SOUND_B, DAMAGED]);
        assert_eq!(read(&text, "B"), Err(PemError::Boundary));
        assert_eq!(read(&text, "OTHER"), Err(PemError::Boundary));
        assert_eq!(read(&text, "A"), Err(PemError::OtherLabel { found: None }));
    }

    #[test]
    fn a_damaged_label_counts_for_what_it_was_meant_to_be() {
        for begin in [
            "-----BEGIN A----",
            "-----BEGIN A",
            "-----BEGIN A -----",
            "-----BEGIN  A-----",
            "-----BEGIN A------",
        ] {
            let text = A.replace("-----BEGIN A-----", begin);
            assert_eq!(scan(&text), [DAMAGED], "{begin}");
            assert_eq!(read(&text, "A"), Err(PemError::Boundary));
            assert_eq!(read(&format!("{text}\n{A}"), "A"), Err(PemError::Boundary));
            assert!(read(&format!("{text}\n{B}"), "B").is_ok());
        }
        // One more letter is another label.
        assert!(read(&format!("{}\n{A}", A.replace(" A-----", " BA----")), "A").is_ok());
    }

    #[test]
    fn selection_counts_before_it_judges() {
        let broken = A.replace("AAAA", "!!!!");
        for (text, expected) in [
            (format!("{A}\n{A}"), PemError::Several),
            (format!("{broken}\n{A}"), PemError::Several),
            (format!("{A}\n{broken}"), PemError::Several),
            (format!("{A}\n{A}\n-----END A-----"), PemError::Several),
            (format!("{A}\n-----END A-----"), PemError::Boundary),
            (broken.clone(), PemError::Base64),
            (B.to_string(), PemError::OtherLabel { found: None }),
            (B.replace("BBBB", "!!!!"), PemError::Base64),
            (String::new(), PemError::NoBlock),
        ] {
            assert_eq!(read(&text, "A"), Err(expected), "{text}");
        }
        // What has another label is passed over, broken or not.
        let mixed = format!("{}\n{A}\n{B}", B.replace("BBBB", "!!!!"));
        assert!(read(&mixed, "A").is_ok());
    }

    /// Whoever wants a key is told about the key that is there and not of what precedes it.
    #[test]
    fn the_error_is_about_the_nearest_kind() {
        let block = |label: &str| A.replace(" A-", &format!(" {label}-")) + "\n";
        let text = block("EC PARAMETERS") + &block("CERTIFICATE") + &block("EC PRIVATE KEY");
        for (label, found) in [
            ("PRIVATE KEY", PemLabel::EcPrivateKey),
            ("TRUSTED CERTIFICATE", PemLabel::Certificate),
            ("DATA", PemLabel::EcParameters),
        ] {
            let found = Some(found);
            assert_eq!(read(&text, label), Err(PemError::OtherLabel { found }));
        }
    }

    #[test]
    fn kinds_of_keys_and_certificates() {
        for (label, certificate, key) in [
            ("CERTIFICATE", true, false),
            ("TRUSTED CERTIFICATE", true, false),
            ("CERTIFICATE REQUEST", false, false),
            ("NOCERTIFICATE", false, false),
            ("PRIVATE KEY", false, true),
            ("SOME PRIVATE KEY", false, true),
            ("PUBLIC KEY", false, false),
        ] {
            let text = A.replace(" A-", &format!(" {label}-"));
            let block = pem_blocks(&text).next().unwrap();
            let kinds = (block.is_certificate(), block.is_private_key());
            assert_eq!(kinds, (certificate, key), "{label}");
            assert_eq!(block.label(), Some(label));
        }
    }

    #[test]
    fn headers_are_told_from_broken_contents() {
        for (body, expected) in [
            (
                "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAAAA",
                PemError::Headers,
            ),
            (": nothing", PemError::Base64),
            ("AAAA\nDEK-Info: nothing", PemError::Base64),
            ("AAA", PemError::Base64),
            ("AAA=AAAA", PemError::Base64),
            ("A===", PemError::Base64),
            // Bits that nothing says anything about.
            ("AB==", PemError::Base64),
        ] {
            assert_eq!(read(&A.replace("AAAA", body), "A"), Err(expected), "{body}");
        }
    }

    #[test]
    fn debug_shows_nothing_of_the_text() {
        for text in [
            A.replace("AAAA", "hunter2"),
            A.replace(" A-", " hunter2-"),
            A.replace(" A-----", " A hunter2"),
        ] {
            let mut blocks = pem_blocks(&text);
            let mut shown = format!("{blocks:?}");
            shown += &format!("{:?} {blocks:?}", blocks.next().unwrap());
            assert!(!shown.contains("hunter2"), "{shown}");
        }
        let key = A.replace(" A-", " PRIVATE KEY-");
        let shown = format!("{:?}", pem_blocks(&key).next().unwrap());
        assert!(shown.contains("PrivateKey"), "{shown}");
    }

    /// Every text made of the pieces of boundaries. What is decoded lies between boundaries of
    /// its own, and whatever label comes out can be written.
    #[test]
    fn whatever_the_pieces_no_block_is_made_up() {
        const PIECES: [&str; 9] = [
            "-----",
            "-",
            "END ",
            "A",
            "\n",
            " ",
            "é",
            "-----BEGIN A-----",
            "-----END A-----",
        ];
        let count = PIECES.len();
        for n in 0..count.pow(5) {
            let mut rest = n;
            let text: String = (0..5)
                .map(|_| {
                    let piece = PIECES[rest % count];
                    rest /= count;
                    piece
                })
                .collect();
            for block in pem_blocks(&text) {
                assert!(block.label().is_none_or(is_label), "{text:?}");
                if block.validate().is_ok() {
                    let label = block.label().unwrap();
                    let whole =
                        format!("-----BEGIN {label}-----{}-----END {label}-----", block.body);
                    assert!(text.contains(&whole), "{text:?}");
                    assert!(block.decode().is_ok());
                }
            }
        }
    }
}
