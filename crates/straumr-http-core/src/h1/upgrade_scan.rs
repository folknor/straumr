//! Incremental adapter for upgrade handshakes.
use super::scanner::{FieldSink, HeadKind, LineScan, ScanResult};
use crate::{FieldSpan, HttpRule, Limits};

/// Incremental HTTP/1 head parser for protocol upgrades. The caller
/// appends to the same buffer until completion and starts a new parser for
/// the next head. A buffer that is shorter than the last one is another, and is
/// read from its start. Obsolete folding is an error. Empty lines before a request
/// are skipped, as every server here does (RFC 9112 section 2.2); before a
/// response they are an error.
///
/// A head refused for its lines or their size stays refused,
/// also if the next buffer is a shorter one. A complete head stays complete: calling
/// again reads the same head, as the message and for the request method that call
/// names, and never what follows it. So what a complete head says can refuse one call
/// and not the next, and so can an empty line before a response.
///
/// `max_bytes` is what is left of a budget for the head, so it can be any
/// number, and none is refused as such. Less than what has been scanned already
/// refuses the call, and not the head. One line and the fields together may have at
/// most 16 MiB each, whatever is left.
///
/// Like the connection parser, this judges a line when it ends or runs out of room.
/// If the field index cannot grow, the scan resets so the same bytes can be retried.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct UpgradeHeadScan {
    lines: LineScan,
    fields: UpgradeFields,
    /// The length of the buffer the last call had.
    seen: usize,
    /// How the scan ended: the length of the complete head, without the empty
    /// lines before it, or why it was refused.
    outcome: Option<Result<usize, HttpRule>>,
}

impl std::fmt::Debug for UpgradeHeadScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeHeadScan")
            .field("seen", &self.seen)
            .field("fields", &self.fields.len)
            .field("outcome", &self.outcome)
            .finish()
    }
}

// Keep a typical browser opening allocation-free. Larger heads still get
// the entire byte budget, even when split one byte at a time.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct UpgradeFields {
    inline: [FieldSpan; crate::tuning::INLINE_FIELDS],
    len: usize,
    spill: Vec<FieldSpan>,
}

/// A peer error or a local failure to store the field index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UpgradeScanError {
    Peer(HttpRule),
    AllocationFailed,
}

impl From<HttpRule> for UpgradeScanError {
    fn from(error: HttpRule) -> Self {
        Self::Peer(error)
    }
}
impl From<crate::OverLimit> for UpgradeScanError {
    fn from(limit: crate::OverLimit) -> Self {
        Self::Peer(limit.into())
    }
}
impl std::fmt::Display for UpgradeScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Peer(error) => std::fmt::Display::fmt(error, f),
            Self::AllocationFailed => f.write_str("cannot allocate the upgrade field index"),
        }
    }
}
impl std::error::Error for UpgradeScanError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for UpgradeScanError {}

impl FieldSink for UpgradeFields {
    type Error = UpgradeScanError;
    fn put(&mut self, field: FieldSpan) -> Result<(), Self::Error> {
        if let Some(slot) = self.inline.get_mut(self.len) {
            *slot = field;
        } else {
            let additional = self.len + 1 - self.spill.len();
            self.spill
                .try_reserve(additional)
                .or_else(|_| self.spill.try_reserve_exact(additional))
                .map_err(|_| UpgradeScanError::AllocationFailed)?;
            if self.spill.is_empty() {
                self.spill.extend_from_slice(&self.inline);
            }
            self.spill.push(field);
        }
        self.len += 1;
        Ok(())
    }
}

impl UpgradeFields {
    fn fields(&self) -> &[FieldSpan] {
        if self.len <= self.inline.len() {
            &self.inline[..self.len]
        } else {
            &self.spill
        }
    }
}

impl UpgradeHeadScan {
    /// Read a request, retaining field spans and applying ordinary request
    /// framing. The byte budget and the returned length include the empty
    /// lines before the head and the blank line that ends it.
    ///
    /// # Errors
    ///
    /// Returns [UpgradeScanError::AllocationFailed] if the index cannot grow,
    /// otherwise a syntax, framing or limit error as for [`crate::h1::parse_request_head`].
    pub fn request<'a>(
        &'a mut self,
        bytes: &'a [u8],
        max_bytes: usize,
    ) -> Result<crate::h1::Parsed<crate::h1::ParsedRequest<'a>>, UpgradeScanError> {
        let Some((len, limits)) = self.scan(bytes, max_bytes)? else {
            return Ok(crate::h1::Parsed::Partial);
        };
        let end = self.lines.skipped() + len;
        let head = crate::h1::ParsedRequest::interpret(
            self.lines
                .finished(&bytes[self.lines.skipped()..], self.fields.fields()),
            &limits,
        )?;
        Ok(crate::h1::Parsed::Complete { head, len: end })
    }

    /// Read one response, including an informational response. Start a fresh
    /// parser with the remaining budget for the next response.
    ///
    /// # Errors
    ///
    /// Returns [UpgradeScanError::AllocationFailed] if the index cannot grow,
    /// otherwise a syntax, framing or limit error as for [`crate::h1::parse_response_head`].
    pub fn response<'a>(
        &'a mut self,
        bytes: &'a [u8],
        max_bytes: usize,
        method: crate::h1::ResponseContext,
    ) -> Result<crate::h1::Parsed<crate::h1::ParsedResponse<'a>>, UpgradeScanError> {
        self.follow(bytes)?;
        // Said of this reading only: the scan is that of either message, and
        // a request may have the line.
        if bytes[..bytes.len().min(max_bytes)].starts_with(b"\r\n") {
            return Err(HttpRule::InvalidStartLine.into());
        }
        let Some((len, limits)) = self.scan(bytes, max_bytes)? else {
            return Ok(crate::h1::Parsed::Partial);
        };
        let head = crate::h1::ParsedResponse::interpret(
            self.lines.finished(bytes, self.fields.fields()),
            &limits,
            method,
        )?;
        Ok(crate::h1::Parsed::Complete { head, len })
    }

    /// Takes note of the buffer, and starts over if it is not the last one grown.
    fn follow(&mut self, bytes: &[u8]) -> Result<(), HttpRule> {
        if let Some(Err(e)) = self.outcome {
            return Err(e);
        }
        // A shorter replacement cannot even be sliced at the saved offsets.
        // For all other replacements the final pass validates the spans.
        if bytes.len() < self.seen {
            *self = Self::default();
        }
        self.seen = bytes.len();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn scanned(&self) -> usize {
        self.lines.scanned()
    }

    pub(crate) fn scan(
        &mut self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<Option<(usize, Limits)>, UpgradeScanError> {
        self.follow(bytes)?;
        let limits = Limits::head_left(max_bytes);
        if max_bytes < self.lines.skipped() + self.lines.scanned() {
            return Err(limits.over_head().into());
        }
        // Offsets carried between calls are hints for finding the end.
        // Before lending a single span, validate the complete snapshot in
        // this call. Prefix comparison on every fragment would cost quadratic
        // work for a byte-at-a-time sender. The final pass is linear and reuses
        // the inline fields and spill allocation.
        let resumed = self.lines.scanned() != 0 || self.lines.skipped() != 0;
        let mut result = match self.outcome {
            Some(Ok(len)) => Ok(Some(len)),
            _ => self.scan_lines(bytes, &limits),
        };
        if resumed && matches!(result, Ok(Some(_))) {
            self.lines = LineScan::new();
            self.fields.len = 0;
            self.fields.spill.clear();
            result = self.scan_lines(bytes, &limits);
        }
        self.outcome = match result {
            Ok(done) => done.map(Ok),
            Err(UpgradeScanError::Peer(error)) => Some(Err(error)),
            Err(UpgradeScanError::AllocationFailed) => {
                // The line was charged before put failed. Never charge it twice.
                *self = Self::default();
                return Err(UpgradeScanError::AllocationFailed);
            }
        };
        Ok(result?.map(|len| (len, limits)))
    }

    fn scan_lines(
        &mut self,
        bytes: &[u8],
        limits: &Limits,
    ) -> Result<Option<usize>, UpgradeScanError> {
        let rest = &bytes[self.lines.skipped()..];
        let msg = &rest[self.lines.skip_empty_lines(rest, limits)..];
        let head = HeadKind::Head;
        let ScanResult::Done(len) = self.lines.advance(msg, limits, head, &mut self.fields)? else {
            return Ok(None);
        };
        Ok(Some(len))
    }
}
