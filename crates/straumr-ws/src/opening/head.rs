//! The budget of a head, and what is kept of it. HTTP core owns scanning, field spans and framing.

use straumr_http_core::h1::UpgradeScanError;
use straumr_http_core::{HttpRule, LimitKind};

use crate::budget::{Budget, InvalidLimit};
use crate::memory::{AllocationFailed, Allowance, WipedVec};
use crate::opening::{client::ResponseRejected, server::RequestRefusal};
use crate::tuning::{HEAD_MIN, HEAD_MOST};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HeadLimit(usize);
impl HeadLimit {
    pub(super) const fn fixed(bytes: usize) -> Self {
        assert!(bytes >= HEAD_MIN && bytes <= HEAD_MOST);
        Self(bytes)
    }

    pub(super) const fn bytes(self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy)]
pub(super) enum HeadBudget {
    Request,
    Response,
}
impl HeadBudget {
    /// `bytes`, if it can be one of the two for the heads of an opening.
    pub(super) const fn head(self, bytes: usize) -> Result<HeadLimit, InvalidLimit> {
        if bytes < HEAD_MIN || bytes > HEAD_MOST {
            return Err(InvalidLimit {
                budget: match self {
                    Self::Request => Budget::MaxRequestHead,
                    Self::Response => Budget::MaxResponseHead,
                },
                value: bytes as u64,
                min: HEAD_MIN as u64,
                max: HEAD_MOST as u64,
            });
        }
        Ok(HeadLimit(bytes))
    }
}

/// Adds the next bytes to a head, as far as it may reach. What is beyond that is not copied, so
/// neither are the frames or the body that one read has brought along. The scan, which has the
/// same limit, says what it means.
pub(super) fn keep(
    head: &mut WipedVec,
    chunk: &[u8],
    limit: usize,
) -> Result<(), AllocationFailed> {
    let take = chunk.len().min(limit.saturating_sub(head.len()));
    let allowed = Allowance::within(head.len(), take, limit).expect("cut to the limit");
    head.grant(allowed, |capacity, wanted| {
        capacity.saturating_mul(2).clamp(wanted, limit)
    })?
    .add(&chunk[..take]);
    Ok(())
}

/// More bytes than a head may have. The limits of one line are that of the whole
/// head here.
const fn too_large(error: HttpRule) -> bool {
    matches!(
        error.limit(),
        Some(
            LimitKind::HeadBytes
                | LimitKind::StartLine
                | LimitKind::HeaderBytes
                | LimitKind::FieldLine
        )
    )
}

pub(crate) const fn exceeds_budget(error: HttpRule) -> bool {
    too_large(error) || matches!(error.limit(), Some(LimitKind::Headers))
}

pub(crate) fn request_scan(error: UpgradeScanError) -> RequestRefusal {
    match error {
        UpgradeScanError::Peer(rule) => request_error(rule),
        UpgradeScanError::AllocationFailed => RequestRefusal::AllocationFailed,
    }
}
pub(crate) fn response_scan(error: UpgradeScanError) -> ResponseRejected {
    match error {
        UpgradeScanError::Peer(rule) => response_error(rule),
        UpgradeScanError::AllocationFailed => ResponseRejected::AllocationFailed,
    }
}

pub(crate) fn request_error(error: HttpRule) -> RequestRefusal {
    match error {
        HttpRule::MissingHost => RequestRefusal::MissingHost,
        HttpRule::InvalidHost => RequestRefusal::InvalidHost,
        HttpRule::OverLimit(limit) if too_large(error) => RequestRefusal::HeadTooLarge(limit),
        _ => RequestRefusal::HttpHead(error),
    }
}

pub(crate) fn response_error(error: HttpRule) -> ResponseRejected {
    if let HttpRule::OverLimit(limit) = error
        && too_large(error)
    {
        ResponseRejected::HeadTooLarge(limit)
    } else {
        ResponseRejected::HttpHead(error)
    }
}

/// One or more visible ASCII characters (no space, no control).
pub(crate) fn is_visible(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(u8::is_ascii_graphic)
}

#[cfg(test)]
pub(crate) fn test_limit() -> straumr_http_core::OverLimit {
    let mut scanner = straumr_http_core::h1::UpgradeHeadScan::default();
    let UpgradeScanError::Peer(HttpRule::OverLimit(limit)) =
        scanner.request(&[b'a'; 256], 256).unwrap_err()
    else {
        panic!("expected head byte limit")
    };
    limit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_line_and_whole_head_keep_their_distinct_http_statuses() {
        let limits = straumr_http_core::Limits::new()
            .try_with_max_start_line(straumr_http_core::ByteCount(16))
            .unwrap();
        let mut http = straumr_http_core::h1::ServerConn::with_limits(limits);
        let wire = b"GET /too-long HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(http.feed(wire), wire.len());
        let Err(error) = http.poll() else {
            panic!("expected a start line refusal");
        };
        assert_eq!(error.limit(), Some(LimitKind::StartLine));
        let refusal = request_error(error);
        assert!(matches!(refusal, RequestRefusal::HeadTooLarge(_)));
        assert_eq!(refusal.status(), 414);
        assert_eq!(refusal.response().status(), 414);
        assert_eq!(RequestRefusal::HeadTooLarge(test_limit()).status(), 431);
    }
}
