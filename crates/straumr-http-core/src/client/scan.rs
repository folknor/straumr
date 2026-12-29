//! Obsolete folding is decided once per head and reset with its line scanner.
use super::*;
pub(super) struct ResponseScanner {
    pub(super) scanner: HeadScanner,
    folds: Folds,
}
impl ResponseScanner {
    pub(super) fn new() -> Self {
        Self {
            scanner: HeadScanner::new(),
            folds: Folds::Undecided,
        }
    }
    pub(super) fn reset(&mut self) {
        self.scanner.reset();
        self.folds = Folds::Undecided;
    }
    pub(super) fn advance(
        &mut self,
        buf: &mut Buffer,
        limits: &Limits,
        leniency: ClientLeniency,
    ) -> Result<Scan, PeerError> {
        let start = buf.pin();
        if matches!(self.folds, Folds::Undecided) && !buf.from(start).is_empty() {
            self.folds = if leniency.obs_fold_in_responses {
                Folds::Joined(Unfold::new())
            } else {
                Folds::Refused
            };
        }
        let visible = if let Folds::Joined(unfold) = &mut self.folds {
            let eof = buf.is_eof();
            unfold.run(buf.tail_mut(start), eof)
        } else {
            buf.from(start).len()
        };
        let msg = buf.from(start);
        self.scanner.advance(
            msg.get(..visible).unwrap_or(msg),
            limits,
            HeadKind::Head,
            true,
        )
    }
}
/// The in-place obs-fold rewrite of one response head. It walks the head's
/// line ends once, overall linear however the input is split, and tells the
/// head scanner how much it may see: a line end whose next byte has not
/// arrived is held back, because only that byte says whether the line is
/// folded. The scanner therefore never completes a field line that is about
/// to be continued.
#[derive(Clone, Copy, Debug)]
struct Unfold {
    /// Where the search for the next LF resumes.
    scan: usize,
    /// Start of the line being examined.
    line_start: usize,
    /// The status line has ended (it is never folded).
    past_status: bool,
    /// The blank line that ends the head was seen.
    done: bool,
}

impl Unfold {
    const fn new() -> Self {
        Self {
            scan: 0,
            line_start: 0,
            past_status: false,
            done: false,
        }
    }

    /// Rewrites the folds found in `msg` (the head so far) and returns how
    /// many of its bytes the head scanner may examine.
    fn run(&mut self, msg: &mut [u8], eof: bool) -> usize {
        if self.done {
            return msg.len();
        }
        loop {
            let Some(off) = msg.get(self.scan..).and_then(|rest| find_byte(b'\n', rest)) else {
                self.scan = msg.len();
                return msg.len();
            };
            let lf = self.scan + off;
            if !self.past_status {
                self.past_status = true;
                self.line_start = lf + 1;
                self.scan = lf + 1;
                continue;
            }
            // line_start <= lf: it only ever moves to just past an LF.
            let line = msg.get(self.line_start..lf).unwrap_or(&[]);
            if line.is_empty() || line == b"\r" {
                self.done = true;
                return msg.len();
            }
            let crlf = lf > 0 && msg.get(lf - 1) == Some(&b'\r');
            match msg.get(lf + 1) {
                None if eof => {
                    self.scan = msg.len();
                    return msg.len();
                }
                None => {
                    // Revisit this LF once its next byte arrives.
                    self.scan = lf;
                    return lf;
                }
                Some(&b) if crlf && (b == b' ' || b == b'\t') => {
                    // RFC 9112 section 5.2: replace the fold with SP. The
                    // line goes on, so its start stays where it was.
                    msg[lf - 1] = b' ';
                    msg[lf] = b' ';
                    self.scan = lf + 1;
                }
                Some(_) => {
                    self.line_start = lf + 1;
                    self.scan = lf + 1;
                }
            }
        }
    }
}

/// How folds in the current response head are read, decided once per head so
/// that no head is read half one way and half the other.
#[derive(Clone, Copy, Debug)]
enum Folds {
    /// No byte of the head has been examined yet.
    Undecided,
    /// Left for the head scanner to refuse.
    Refused,
    /// Rewritten to spaces before the head scanner sees them.
    Joined(Unfold),
}
