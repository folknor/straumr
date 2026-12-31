//! The operation is part of the reason. A closed stream before admission
//! has a different meaning from one closed during an upload.
use super::*;
use straumr_http_core as core;
#[cfg(feature = "h2")]
use straumr_http_core::h2::conn;

#[derive(Debug)]
#[non_exhaustive]
pub enum WireFailure {
    Request1(core::UsageError),
    BeforeRequest,
    Http1(core::HttpRule),
    #[cfg(feature = "h2")]
    Request2(conn::SendError),
    #[cfg(feature = "h2")]
    Upload2(conn::SendError),
    #[cfg(feature = "h2")]
    Connection2(conn::ConnError),
    #[cfg(feature = "h2")]
    Fields2(conn::Rejection),
    #[cfg(feature = "h2")]
    Reset2(conn::ResetCause),
    Header(core::HeaderMapError),
}
impl WireFailure {
    pub(super) fn kind(&self) -> ErrorKind {
        #[cfg(feature = "h2")]
        use conn::{ConnectionBudget, ResetCause, SendError};
        use core::{HeaderMapError, InvalidState as State, UsageError as Usage};
        match self {
            Self::BeforeRequest
            | Self::Request1(
                Usage::UnexpectedData
                | Usage::InvalidState(State::ConnectionGone | State::ReachedEof),
            ) => ErrorKind::ConnectionClosed,
            Self::Request1(_) => ErrorKind::Invalid,
            Self::Http1(core::HttpRule::UnexpectedEof) => ErrorKind::Truncated,
            Self::Http1(e) => e.limit().map_or(ErrorKind::Protocol, response_limit),
            #[cfg(feature = "h2")]
            Self::Request2(e) => match e {
                SendError::Busy => ErrorKind::PoolFull(PoolLimit::Streams),
                SendError::GoingAway | SendError::Closed => ErrorKind::ConnectionClosed,
                SendError::SectionTooLarge { .. } => ErrorKind::Limit(LimitKind::RequestFieldBytes),
                _ => ErrorKind::Invalid,
            },
            #[cfg(feature = "h2")]
            Self::Upload2(_) => ErrorKind::Transport,
            #[cfg(feature = "h2")]
            Self::Connection2(e) => match e.budget() {
                Some(budget) => ErrorKind::Limit(match budget {
                    ConnectionBudget::BlockBytes { .. } => LimitKind::ResponseHeaderBlock,
                    ConnectionBudget::Continuations { .. } => LimitKind::H2Continuations,
                    ConnectionBudget::Control(_) => LimitKind::H2ControlFrames,
                    ConnectionBudget::UnreadAnswers { .. } => LimitKind::H2UnreadAnswers,
                }),
                None => ErrorKind::Protocol,
            },
            #[cfg(feature = "h2")]
            Self::Fields2(conn::Rejection::OverLimit(over)) => response_limit(over.limit()),
            #[cfg(feature = "h2")]
            Self::Fields2(_) => ErrorKind::Protocol,
            #[cfg(feature = "h2")]
            Self::Reset2(cause) => match *cause {
                ResetCause::Peer(code) => ErrorKind::Reset(code),
                ResetCause::GoAway { code, .. } => ErrorKind::GoAway(code),
                ResetCause::Local(_) => ErrorKind::Protocol,
            },
            Self::Header(HeaderMapError::Value { .. }) => ErrorKind::Protocol,
            Self::Header(_) => ErrorKind::Limit(LimitKind::HeaderMap),
        }
    }
    pub(super) fn cause(&self) -> &(dyn StdError + 'static) {
        match self {
            Self::BeforeRequest => &core::HttpRule::UnexpectedData,
            Self::Request1(e) => e,
            Self::Http1(e) => e,
            Self::Header(e) => e,
            #[cfg(feature = "h2")]
            Self::Request2(e) | Self::Upload2(e) => e,
            #[cfg(feature = "h2")]
            Self::Connection2(e) => e,
            #[cfg(feature = "h2")]
            Self::Fields2(e) => e,
            #[cfg(feature = "h2")]
            Self::Reset2(e) => e,
        }
    }
}
fn response_limit(limit: straumr_http_core::LimitKind) -> ErrorKind {
    use straumr_http_core::LimitKind as Core;
    ErrorKind::Limit(match limit {
        Core::Interim => LimitKind::InterimResponses,
        Core::HeadBytes
        | Core::EmptyCodings
        | Core::HeaderBytes
        | Core::TrailerBytes
        | Core::ChunkExtensionBytes
        | Core::InterimBytes => LimitKind::ResponseHeadBytes,
        Core::Headers | Core::TrailerFields => LimitKind::ResponseFields,
        Core::StartLine | Core::FieldLine | Core::ChunkLine | Core::ChunkDigits => {
            LimitKind::ResponseLine
        }
        Core::HeaderListSize | Core::InterimListSize => LimitKind::ResponseHeaderList,
        // The engines stream response bodies without a total byte limit.
        Core::Body => return ErrorKind::Protocol,
    })
}

impl Error {
    pub(crate) fn wire(reason: WireFailure) -> Self {
        Self::new(Reason::Wire(Arc::new(reason)))
    }
}
