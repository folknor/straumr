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
    /// Reads the head at the start of the unread input, if all of it is there.
    pub(super) fn read_head<'a>(
        &'a mut self,
        buf: &'a mut Buffer,
        limits: &Limits,
        leniency: ClientLeniency,
    ) -> Result<Option<ScannedHead<'a>>, HttpRule> {
        if matches!(self.folds, Folds::Undecided) && !buf.unread().is_empty() {
            self.folds = if leniency.obs_fold_in_responses {
                Folds::Joined(Unfold::new())
            } else {
                Folds::Refused
            };
        }
        let msg = if let Folds::Joined(unfold) = &mut self.folds {
            let eof = buf.is_eof();
            unfold.run(buf.unread_mut(), eof)
        } else {
            buf.unread()
        };
        self.scanner.read_head(msg, limits)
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

    /// Rewrites the folds found in `msg` (the head so far) and returns the part
    /// of it that the head scanner may examine.
    fn run<'a>(&mut self, msg: &'a mut [u8], eof: bool) -> &'a [u8] {
        if self.done {
            return msg;
        }
        loop {
            let Some(off) = find_byte(b'\n', &msg[self.scan..]) else {
                self.scan = msg.len();
                return msg;
            };
            let lf = self.scan + off;
            if !self.past_status {
                self.past_status = true;
                self.line_start = lf + 1;
                self.scan = lf + 1;
                continue;
            }
            // line_start <= lf: it only ever moves to just past an LF.
            let line = &msg[self.line_start..lf];
            if line.is_empty() || line == b"\r" {
                self.done = true;
                return msg;
            }
            let crlf = lf > 0 && msg.get(lf - 1) == Some(&b'\r');
            match msg.get(lf + 1) {
                None if eof => {
                    self.scan = msg.len();
                    return msg;
                }
                None => {
                    // Revisit this LF once its next byte arrives.
                    self.scan = lf;
                    return &msg[..lf];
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
