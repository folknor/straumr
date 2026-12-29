//! Both sides of an HTTP/2 connection (RFC 9113 sections 3 to 8), without
//! I/O: [`ServerConn`] and [`ClientConn`].
//!
//! On the server, [`ServerConn::feed`] takes bytes from the socket and [`ServerConn::poll`]
//! turns them into [`Event`]s; answers go in through
//! [`send_headers`](ServerConn::send_headers),
//! [`send_data`](ServerConn::send_data), and
//! [`send_trailers`](ServerConn::send_trailers), and every byte to write
//! comes out of [`output`](ServerConn::output). The connection answers
//! `SETTINGS`, `PING`, and flow control itself.
//!
//! Requests arrive as an [`OwnedRequestHead`]:
//! the same type and accessors an HTTP/1.1 request has, built by writing the
//! HTTP/2 request out as HTTP/1.1 and parsing it with
//! [`parse_request_head`](crate::parse_request_head), so the same
//! strictness applies to both. The section it was built from comes with it, as
//! it does with every other head, for what that rendering loses: see
//! [`ReceivedRequest`].
//!
//! ## Budgets
//!
//! What a peer can make this side do has a budget, and none of them
//! needs a clock: each weighs what the peer costs against the work it asked
//! for, or against what it has yet to read. See [`Config`] for the defaults and
//! what each one costs. The one
//! clock is opt-in: a driver that polls with [`poll_at`](Connection::poll_at)
//! hands over the time, and gets windows that grow with the connection.
//!
//! # Examples
//!
//! ```
//! use straumr_http_core::h2::conn::{Config, Event, ResponsePlan, ServerConn};
//! use straumr_http_core::h2::frame::{self, Frame, StreamId};
//! use straumr_http_core::{HeaderField,h2::hpack::{Encoder}};
//!
//! // What a client sends: the preface, its SETTINGS, and one request.
//! let mut wire = straumr_http_core::H2_PREFACE.to_vec();
//! frame::settings_frame(&[], 16_384, &mut wire)?;
//! let mut block = Vec::new();
//! Encoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL).encode(
//!     [
//!         HeaderField::new(b":method", b"GET"),
//!         HeaderField::new(b":scheme", b"https"),
//!         HeaderField::new(b":authority", b"example.com"),
//!         HeaderField::new(b":path", b"/hello"),
//!     ],
//!     &mut block,
//! ).unwrap();
//! let stream = StreamId::new(1).unwrap();
//! frame::encode(
//!     &Frame::Headers { stream, end_stream: true, end_headers: true, priority: None, fragment: &block, padding: None },
//!     16_384,
//!     &mut wire,
//! )?;
//!
//! let mut conn = ServerConn::new(Config::new());
//! assert_eq!(conn.feed(&wire), wire.len());
//! let mut served = 0;
//! while let Some(event) = conn.poll()? {
//!     if let Event::Request { stream, request, .. } = event {
//!         let request = match request {
//!             Ok(request) => request,
//!             Err(oversized) => {
//!                 conn.send_headers(stream, oversized.error().status().as_status(), &[], true)?;
//!                 continue;
//!             }
//!         };
//!         assert_eq!(request.projection().view().path(), "/hello");
//!         let fields = [HeaderField::new(b"content-type", b"text/plain")];
//!         if conn.send_headers(stream, straumr_http_core::status::OK, &fields, false)? == ResponsePlan::Body {
//!             conn.send_data(stream,straumr_http_core::h2::conn::DataOffer::End(b"hi"))?;
//!         }
//!         served += 1;
//!     }
//! }
//! assert_eq!(served, 1);
//! let out = conn.output().to_vec(); // write this to the socket
//! conn.consume_output(out.len());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod bdp;
mod budget;
mod client;
mod server;
pub use client::{RequestMarks, RequestParts, RequestTarget};
use sealed::Step;
pub use server::{OversizedHead, Protocol, ReceivedRequest, RequestForm, ResponsePlan};
mod buffers;
mod error;
mod event;
mod fields;
mod ordered;
use buffers::{Assembler, Input, OutputQueue};

#[derive(Clone, Copy, Eq, PartialEq)]
enum Identity {
    Excluded,
    Idle,
    Open,
    Reset,
    Forgotten,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct ClientId(u32);
impl ClientId {
    const FIRST: Self = Self(1);
    fn checked(stream: StreamId) -> Self {
        assert!(stream.is_client_initiated());
        Self(stream.value())
    }
    fn wire(self) -> StreamId {
        StreamId::new(self.0).expect("client stream")
    }
    fn next(self) -> Option<Self> {
        StreamId::new(self.0 + 2).map(Self::checked)
    }
}
impl std::borrow::Borrow<u32> for ClientId {
    fn borrow(&self) -> &u32 {
        &self.0
    }
}
mod outgoing;
mod priority;
mod response;
pub use response::ResponseHead;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Instant,
};

use crate::Scheme;
use crate::{
    InvalidLimit, Limits, Method, OverLimit, OwnedRequestHead, PeerError, Setting,
    limits::validate, method::Kind, redact::Hidden, tuning,
};
use budget::{Bound, Ledger, Paid};
pub use error::{
    ConnError, ConnErrorKind, ConnectionBudget, Malformed, PeerGoAway, Rejection, StreamError,
    Violation,
};
pub use event::{Event, ResetCause};
use fields::ResponseFraming;
pub use fields::StatusField;
use ordered::Ordered;
use outgoing::Section;
pub use priority::{PriorityParams, Urgency};

use crate::h2::error::{ErrorCode, FrameError};
use crate::h2::frame::{
    self, Decoded, Frame, FrameHeader, FrameType, MAX_WINDOW, SettingId, SettingValues, StreamId,
};
use crate::{
    HeaderField,
    h2::hpack::{Decoder, Encoder, HeaderList},
};

/// The connection's limits and budgets. Every value has a secure default;
/// each setter documents what the value costs. One whose name begins with `try_`
/// refuses a value outside its [range](Setting::bounds).
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::conn::Config;
///
/// let config = Config::new().try_max_concurrent_streams(50)?.try_stream_window(1 << 20)?;
/// assert_eq!(config.get_max_concurrent_streams(), 50);
/// assert!(config.try_stream_window(1000).is_err());
/// # Ok::<(), straumr_http_core::InvalidLimit>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    max_concurrent_streams: u32,
    client_stream_limit: u32,
    stream_window: u32,
    connection_window: u32,
    max_frame_size: u32,
    header_table_size: u32,
    request_limits: Limits,
    max_header_list_size: Option<u32>,
    max_interim: u16,
    max_header_block: Option<u32>,
    max_continuations: Option<u32>,
    encoder_table_size: u32,
    reset_burst: Option<u32>,
    reset_rate: u32,
    control_burst: Option<u32>,
    control_rate: u32,
    max_unread_answers: Option<u32>,
    max_output: u32,
    growth: WindowGrowth,
    auto_release: bool,
    connect_protocol: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Config {
    /// The defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_concurrent_streams: tuning::STREAMS,
            client_stream_limit: u32::MAX,
            stream_window: tuning::STREAM_WINDOW,
            connection_window: tuning::CONNECTION_WINDOW,
            max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
            header_table_size: frame::INITIAL_HEADER_TABLE_SIZE,
            request_limits: Limits::new(),
            max_header_list_size: None,
            max_interim: crate::Limits::new().max_interim(),
            max_header_block: None,
            max_continuations: None,
            encoder_table_size: frame::INITIAL_HEADER_TABLE_SIZE,
            reset_burst: None,
            reset_rate: tuning::RESETS_PER_RESPONSE,
            control_burst: None,
            control_rate: tuning::CONTROLS_PER_WORK,
            max_unread_answers: None,
            max_output: tuning::OUTPUT,
            growth: WindowGrowth::DEFAULT,
            auto_release: false,
            connect_protocol: false,
        }
    }

    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (default 100). A stream holds its
    /// slot until both sides have ended it, so this also caps the requests
    /// the application holds at once. The peer sees this side's end only once
    /// it reads it, so the slot is held until that frame has left the
    /// [`output`](Connection::output): a client that never reads cannot make
    /// it grow by one response after another. A stream over the cap is reset
    /// with `REFUSED_STREAM`. It costs control credit until the peer acknowledges
    /// the initial SETTINGS and reset credit thereafter.
    ///
    /// This also sizes reset history and the default reset, control and
    /// unread-answer budgets. On clients it only sizes these resources.
    /// Use [Self::client_stream_limit] for local client admission.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_max_concurrent_streams(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::ConcurrentStreams, n as u64) {
            Ok(()) => {
                self.max_concurrent_streams = n;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Limit client requests in flight independently of budget sizing.
    /// The default is unlimited. Zero pauses admission. The peer can
    /// further reduce the effective limit with SETTINGS.
    #[must_use]
    pub const fn client_stream_limit(mut self, limit: u32) -> Self {
        self.client_stream_limit = limit;
        self
    }

    /// The configured stream cap.
    #[must_use]
    pub const fn get_max_concurrent_streams(&self) -> u32 {
        self.max_concurrent_streams
    }

    /// `SETTINGS_INITIAL_WINDOW_SIZE` (default 256 KiB): how much of a request body
    /// the peer may send before the application [releases](ServerConn::release) it. Memory:
    /// what the application buffers, up to this per stream. For
    /// a driver that polls with [`poll_at`](Connection::poll_at) this is the
    /// starting size. A qualifying sample can raise it for existing and future
    /// streams.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_stream_window(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::StreamWindow, n as u64) {
            Ok(()) => {
                self.stream_window = n;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// The connection window (default 1 MiB): the request
    /// body bytes, all streams together, the peer may send before they are
    /// released. With [`poll_at`](Connection::poll_at) this is the starting
    /// size.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_connection_window(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::ConnectionWindow, n as u64) {
            Ok(()) => {
                self.connection_window = n;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// `SETTINGS_MAX_FRAME_SIZE` (default 16,384, the smallest allowed).
    /// The input buffer holds two frames of this size.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_max_frame_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::FrameSize, n as u64) {
            Ok(()) => {
                self.max_frame_size = n;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// `SETTINGS_HEADER_TABLE_SIZE` (default 4096): the HPACK table the
    /// peer may make this side keep, at most what an HPACK integer can say here. Memory up
    /// to three times this.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_header_table_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::HeaderTableSize, n as u64) {
            Ok(()) => {
                self.header_table_size = n;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Server: the limits that one request is held to over HTTP/1.1 as well
    /// (default [`Limits::new`]). They are applied to the request as it reads
    /// there, see [`ReceivedRequest`], so that a client can get the same answer in
    /// both versions: `414` or `431`, for which [`Event::Request`] has an
    /// [`OversizedHead`]. That counts as a reset, and the connection goes on. A
    /// `cookie` that comes as several fields is one line,
    /// and a body without `content-length` brings a `transfer-encoding`.
    /// Trailers are held to those for trailers, as lines too.
    ///
    /// Used of them are those for the start line, the header and trailer
    /// sections, their fields, one field line and the combined head. The size of
    /// a body is for the caller to judge. The limits that HTTP/2 has of its own
    /// come first: [`max_header_list_size`](Self::try_max_header_list_size),
    /// [`max_header_block`](Self::try_max_header_block) and
    /// [`max_continuations`](Self::max_continuations).
    #[must_use]
    pub const fn request_limits(mut self, limits: Limits) -> Self {
        self.request_limits = limits;
        self
    }

    /// `SETTINGS_MAX_HEADER_LIST_SIZE`, in RFC 9113's
    /// terms (each field's name and value plus 32). Each connection
    /// can buffer this much decoded field data plus indexing overhead.
    ///
    /// Until it is set, it is as large as the
    /// [`request_limits`](Self::request_limits) need, some 39 KiB with their
    /// defaults, so that those decide what is too large. Three things can take
    /// a request over this and not over them: more separate cookies than they
    /// allow fields, a long `:protocol`, and a `host` beside `:authority` that is
    /// longer than a field line may be. The last two have no place in the
    /// HTTP/1.1 form, which is what they measure. Set it to have a lower limit in
    /// HTTP/2, or for what a client accepts. No response fits into less than can be
    /// set.
    ///
    /// A request over it is an [`OversizedHead`] to answer with `431`, or with
    /// `414` if its target alone is over the limit for that (and counts as a
    /// reset), and the connection goes on.
    /// On a client it holds for each response head, and for the
    /// informational ones of one request together.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_max_header_list_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::HeaderListSize, n as u64) {
            Ok(()) => {
                self.max_header_list_size = Some(n);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Maximum informational response heads accepted per client stream. One
    /// more, and the stream is reset with `CANCEL` (and counts as a reset).
    #[must_use]
    pub const fn max_interim(mut self, count: u16) -> Self {
        self.max_interim = count;
        self
    }

    /// The bytes one field block may take on the wire, `HEADERS` and every
    /// `CONTINUATION` together (default the larger of 64 KiB and
    /// [`max_header_list_size`](Self::try_max_header_list_size)). Over it, the
    /// connection ends (`ENHANCE_YOUR_CALM`): the bytes are refused before
    /// they are buffered.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_max_header_block(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::HeaderBlock, n as u64) {
            Ok(()) => {
                self.max_header_block = Some(n);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// The `CONTINUATION` frames one field block may take (default 32, and one
    /// more for each full 16 KiB of
    /// [`max_header_block`](Self::try_max_header_block); browsers send none or
    /// one). Counts empty ones, which cost the receiver work and no bytes.
    #[must_use]
    pub const fn max_continuations(mut self, n: u32) -> Self {
        self.max_continuations = Some(n);
        self
    }

    /// The largest HPACK table this side's encoder keeps (default 4096).
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_encoder_table_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::EncoderTableSize, n as u64) {
            Ok(()) => {
                self.encoder_table_size = n;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// The reset budget: how many streams may be reset in a row (`burst`, by
    /// default two for each of the
    /// [`max_concurrent_streams`](Self::try_max_concurrent_streams), and at least
    /// 200), and how many more each completed response allows (`per_response`,
    /// default 4), never to more than `burst`. With one reset more the connection
    /// takes no more streams. Those that are open go on to their end, and then it
    /// is [done](Connection::is_done). [`Event::ResetsSpent`] tells of it.
    ///
    /// One `GOAWAY` with `NO_ERROR` goes into the output. That of a server names the
    /// last stream that was taken. What the client had sent on later ones by then is
    /// not looked at, so that it can send those requests again on another connection.
    /// There is no round
    /// trip in which more streams are still taken, as in a
    /// [`shutdown`](Connection::shutdown): that would go past the budget. So a
    /// request that was on its way, and whose body the client cannot send a second
    /// time, is lost to it.
    ///
    /// A server counts the streams that the client resets before the response
    /// is complete, and both roles count every stream they reset for a fault of
    /// the peer. A request with an [`OversizedHead`] counts as one when it comes,
    /// and not again, whoever resets it. A response is completed once a server
    /// has sent it, other than to such a request, or once a client has received
    /// it. What [`reset`](Connection::reset) gives up is not
    /// counted, nor are the resets a client receives: each costs it a request of
    /// its own.
    ///
    /// This bounds what a client can start by opening streams and resetting them at
    /// once (CVE-2023-44487), or by making the server reset them. It is a policy
    /// and no rule of the protocol. A browser that cancels a navigation now and
    /// then stays far below, but no time gives credit back: a correct client that
    /// cancels one slow request after another gets there in the end. That does not
    /// interrupt what the server has taken from it, and the next requests need a new
    /// connection.
    #[must_use]
    pub const fn reset_budget(mut self, burst: u32, per_response: u32) -> Self {
        self.reset_burst = Some(burst);
        self.reset_rate = per_response;
        self
    }

    /// The control frame budget: how many frames that carry no message may come
    /// in a row (`burst`, by default ten for each of the
    /// [`max_concurrent_streams`](Self::try_max_concurrent_streams), and at least
    /// 1000), and how many more each piece of work allows (`per_work`, default
    /// 10), never to more than `burst`. One frame more ends the connection. Work
    /// is a request, which a server accepted or a client sent, and a `DATA`
    /// frame with at least one byte in it, received or sent.
    ///
    /// These are counted: requests over the stream cap before the first
    /// SETTINGS acknowledgment, `PING`, every `SETTINGS` and `GOAWAY` but the first,
    /// `PRIORITY`, `PRIORITY_UPDATE`, frames of unknown type, `DATA` with
    /// neither bytes nor `END_STREAM`, and frames for streams that are over. An
    /// idle peer that sends a `PING` every ten seconds gets through the default
    /// in more than two hours.
    ///
    /// These are not, because something else bounds them:
    ///
    /// - An acknowledgment of what this side sent.
    /// - Window updates that answer `DATA` this side sent: a bounded allowance per KiB
    ///   begun of a frame. They can come long after the
    ///   last of that `DATA`. Updates beyond that are counted.
    /// - What a peer had sent before it read that this side gave a stream up: as
    ///   much `DATA` as the stream's window still allowed, the field sections it
    ///   still had to come, the end of the stream, and one `RST_STREAM`. This
    ///   needs a record of the stream. The connection keeps a bounded history of recent
    ///   resets that grows with stream concurrency. Without
    ///   one the frame is counted, but `DATA` and `HEADERS` are an error to a
    ///   server.
    /// - `DATA` that was on its way when a server's final `GOAWAY` left its
    ///   stream out, up to the connection window of that moment.
    #[must_use]
    pub const fn control_budget(mut self, burst: u32, per_work: u32) -> Self {
        self.control_burst = Some(burst);
        self.control_rate = per_work;
        self
    }

    /// Answers that may wait in the output unread (by default ten for each of
    /// the [`max_concurrent_streams`](Self::try_max_concurrent_streams), and at
    /// least 1000): `PING` and `SETTINGS` acknowledgments, resets for the peer's
    /// faults, window updates for the `DATA` received, and responses to requests
    /// that the peer has reset, each of them as one. A peer that sends such
    /// frames and never reads would otherwise grow the output without bound. An
    /// answer counts until [`consume_output`](Connection::consume_output) has
    /// passed it. One more ends the connection, at the frame that asks for it.
    /// The window updates that [`release`](Connection::release) and
    /// [`discard`](Connection::discard) write can go over the limit, and count
    /// at the next answer or `DATA`.
    ///
    /// Memory: as long as the connection is open, the output of a server holds
    /// field sections of no more responses than this and `max_concurrent_streams` together. How large they are is up
    /// to the application. The `DATA` in it is bounded by
    /// [`max_output`](Self::try_max_output).
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_max_unread_answers(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::UnreadAnswers, n as u64) {
            Ok(()) => {
                self.max_unread_answers = Some(n);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// What was set, or `per_stream` for each concurrent stream, as if there
    /// were at least [`LEAST_STREAMS`](tuning::LEAST_STREAMS) of them.
    const fn per_stream(&self, set: Option<u32>, per_stream: u32) -> u32 {
        match set {
            Some(n) => n,
            None => at_least(self.max_concurrent_streams, tuning::LEAST_STREAMS)
                .saturating_mul(per_stream),
        }
    }

    const fn reset_burst(&self) -> u32 {
        self.per_stream(self.reset_burst, tuning::RESETS_PER_STREAM)
    }

    const fn control_burst(&self) -> u32 {
        self.per_stream(self.control_burst, tuning::CONTROLS_PER_STREAM)
    }

    const fn unread_limit(&self) -> u32 {
        self.per_stream(self.max_unread_answers, tuning::UNREAD_PER_STREAM)
    }

    /// Effective value of [`stream_window`](Self::try_stream_window).
    #[must_use]
    pub const fn get_stream_window(&self) -> u32 {
        self.stream_window
    }

    /// Effective value of [`connection_window`](Self::try_connection_window).
    #[must_use]
    pub const fn get_connection_window(&self) -> u32 {
        self.connection_window
    }

    /// Effective value of [`max_frame_size`](Self::try_max_frame_size).
    #[must_use]
    pub const fn get_max_frame_size(&self) -> u32 {
        self.max_frame_size
    }

    /// Effective value of [`header_table_size`](Self::try_header_table_size).
    #[must_use]
    pub const fn get_header_table_size(&self) -> u32 {
        self.header_table_size
    }

    /// Effective value of [`request_limits`](Self::request_limits).
    #[must_use]
    pub const fn get_request_limits(&self) -> Limits {
        self.request_limits
    }

    /// Effective value of [`max_header_list_size`](Self::try_max_header_list_size).
    #[must_use]
    pub const fn get_max_header_list_size(&self) -> u32 {
        match self.max_header_list_size {
            Some(size) => size,
            None => self.request_limits.field_list_size(),
        }
    }

    /// Effective value of [`max_interim`](Self::max_interim).
    #[must_use]
    pub const fn get_max_interim(&self) -> u16 {
        self.max_interim
    }

    /// Effective value of [`max_header_block`](Self::try_max_header_block).
    #[must_use]
    pub const fn get_max_header_block(&self) -> u32 {
        match self.max_header_block {
            Some(bytes) => bytes,
            None => at_least(self.get_max_header_list_size(), tuning::LEAST_HEADER_BLOCK),
        }
    }

    /// Effective value of [`max_continuations`](Self::max_continuations).
    #[must_use]
    pub const fn get_max_continuations(&self) -> u32 {
        match self.max_continuations {
            Some(count) => count,
            None => {
                tuning::SPARE_CONTINUATIONS
                    + self.get_max_header_block() / frame::DEFAULT_MAX_FRAME_SIZE
            }
        }
    }

    /// Effective value of [`encoder_table_size`](Self::try_encoder_table_size).
    #[must_use]
    pub const fn get_encoder_table_size(&self) -> u32 {
        self.encoder_table_size
    }

    /// Effective value of [`max_unread_answers`](Self::try_max_unread_answers).
    #[must_use]
    pub const fn get_max_unread_answers(&self) -> u32 {
        self.unread_limit()
    }

    /// Effective value of [`max_output`](Self::try_max_output).
    #[must_use]
    pub const fn get_max_output(&self) -> u32 {
        self.max_output
    }

    /// Effective value of [`auto_release`](Self::auto_release).
    #[must_use]
    pub const fn get_auto_release(&self) -> bool {
        self.auto_release
    }

    /// Effective value of [`connect_protocol`](Self::connect_protocol).
    #[must_use]
    pub const fn get_connect_protocol(&self) -> bool {
        self.connect_protocol
    }

    /// Whether timed polls sample throughput. This never reduces an initial window.
    #[must_use]
    pub const fn window_growth(mut self, growth: WindowGrowth) -> Self {
        self.growth = growth;
        self
    }
    #[must_use]
    pub const fn get_window_growth(&self) -> WindowGrowth {
        self.growth
    }

    /// Effective [`reset_budget`](Self::reset_budget) as (burst, rate).
    #[must_use]
    pub const fn get_reset_budget(&self) -> ResetBudget {
        ResetBudget {
            burst: self.reset_burst(),
            per_response: self.reset_rate,
        }
    }

    /// Effective [`control_budget`](Self::control_budget) as (burst, rate).
    #[must_use]
    pub const fn get_control_budget(&self) -> ControlBudget {
        ControlBudget {
            burst: self.control_burst(),
            per_work: self.control_rate,
        }
    }

    /// Output high-water mark (default 256 KiB, minimum one DATA frame
    /// carrying one byte). DATA must fit including frame headers. A field
    /// section may start below the mark and cross it in one write. Its
    /// decoded size is independently limited to 256 KiB so even the smallest
    /// queue can send a head. Control frames and empty end markers remain
    /// available.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_max_output(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::Output, n as u64) {
            Ok(()) => {
                self.max_output = n;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Releases a request body's bytes as soon as they are handed out in
    /// [`Event::Data`] (default off: the application calls
    /// [`release`](ServerConn::release) once it has dealt with them, which
    /// is what holds back a peer that sends faster than the application
    /// reads).
    #[must_use]
    pub const fn auto_release(mut self, on: bool) -> Self {
        self.auto_release = on;
        self
    }

    /// Extended `CONNECT` (RFC 8441, default off): a server sends
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` and accepts a `CONNECT` with
    /// `:protocol`, such as WebSocket over HTTP/2. Such a request needs
    /// `:scheme`, `:path`, and `:authority`; it is reported as the `GET`
    /// it replaces (RFC 8441 section 5), with the protocol in
    /// [`ServerConn::protocol`], and once its `2xx` head is sent the
    /// stream carries `DATA` both ways until either side ends it. Off, a
    /// `:protocol` is malformed and the stream is reset. A client ignores
    /// it: the setting is the server's to send. Cost: the setting's 6 bytes
    /// in the preface, and the protocol's name kept with its stream.
    #[must_use]
    pub const fn connect_protocol(mut self, on: bool) -> Self {
        self.connect_protocol = on;
        self
    }
}

const fn at_least(n: u32, least: u32) -> u32 {
    if n < least { least } else { n }
}

/// `docs/security.md` gives these numbers too, since whoever judges the limits has
/// to see them. Change both together.
#[cfg(test)]
#[test]
fn published_http2_settings_follow_the_effective_configuration() {
    let c = Config::new();
    let bytes = |n: u64| {
        if n.is_multiple_of(1 << 20) {
            format!("{} MiB", n >> 20)
        } else if n.is_multiple_of(1024) {
            format!("{} KiB", n >> 10)
        } else {
            format!("{n} B")
        }
    };
    assert_eq!(c.get_request_limits(), Limits::new());
    let expected = [
        ("request_limits", "`Limits::new()`".to_owned()),
        (
            "try_max_concurrent_streams",
            c.max_concurrent_streams.to_string(),
        ),
        ("try_stream_window", bytes(c.stream_window as u64)),
        ("try_connection_window", bytes(c.connection_window as u64)),
        ("try_max_frame_size", bytes(c.max_frame_size as u64)),
        ("try_header_table_size", bytes(c.header_table_size as u64)),
        ("try_encoder_table_size", bytes(c.encoder_table_size as u64)),
        (
            "try_max_header_list_size",
            bytes(c.get_max_header_list_size() as u64),
        ),
        (
            "try_max_header_block",
            bytes(c.get_max_header_block() as u64),
        ),
        ("max_continuations", c.get_max_continuations().to_string()),
        ("max_interim", c.max_interim.to_string()),
        (
            "reset_budget",
            format!("{}, {} for each response", c.reset_burst(), c.reset_rate),
        ),
        (
            "control_budget",
            format!(
                "{}, {} for each piece of work",
                c.control_burst(),
                c.control_rate
            ),
        ),
        ("try_max_unread_answers", c.unread_limit().to_string()),
        ("try_max_output", bytes(c.max_output as u64)),
    ];
    let manual = include_str!("../../../../../docs/timeouts-and-errors.md");
    let mut rows = manual
        .lines()
        .skip_while(|line| !line.starts_with("| HTTP/2 setting |"))
        .skip(2)
        .take_while(|line| line.starts_with('|'));
    for (setting, value) in expected {
        let mut columns = rows
            .next()
            .expect(setting)
            .split('|')
            .map(str::trim)
            .skip(1);
        assert_eq!(columns.next().unwrap(), format!("`Config::{setting}`"));
        assert_eq!(columns.next().unwrap(), value, "{setting}");
    }
    assert_eq!(rows.next(), None);
}

#[cfg(test)]
#[test]
fn derived_header_list_limits_round_trip() {
    for limits in [
        Limits::new(),
        Limits::new()
            .try_with_max_trailer_bytes(crate::tuning::HARD_CAP)
            .unwrap(),
        Limits::ceilings(),
    ] {
        let cfg = Config::new().request_limits(limits);
        let size = cfg.get_max_header_list_size();
        assert_eq!(
            cfg.try_max_header_list_size(size)
                .unwrap()
                .get_max_header_list_size(),
            size
        );
    }
}

#[cfg(test)]
#[test]
fn documented_config_defaults() {
    let config = Config::new();
    assert_eq!(config.max_concurrent_streams, 100);
    assert_eq!(config.stream_window, 256 * 1024);
    assert_eq!(config.connection_window, 1024 * 1024);
    assert_eq!(config.max_frame_size, 16_384);
    assert_eq!(config.header_table_size, 4096);
    assert_eq!(config.get_request_limits(), Limits::new());
    assert_eq!(config.get_max_header_list_size(), 39_424);
    assert_eq!(config.max_interim, crate::Limits::new().max_interim());
    assert_eq!(config.get_max_header_block(), 64 * 1024);
    assert_eq!(config.get_max_continuations(), 36);
    for size in [42, 16384, 65536, 100_000, 262144, 1 << 24] {
        let limits = config.try_max_header_list_size(size).unwrap();
        let block = limits.get_max_header_list_size().max(65536);
        assert_eq!(limits.get_max_header_block(), block);
        assert_eq!(limits.get_max_continuations(), 32 + block / 16384);
        let explicit = config
            .try_max_header_block(1)
            .unwrap()
            .max_continuations(0)
            .try_max_header_list_size(size)
            .unwrap();
        assert_eq!(explicit.get_max_header_block(), 1);
        assert_eq!(explicit.get_max_continuations(), 0);
    }
    assert_eq!(config.encoder_table_size, 4096);
    assert_eq!(config.max_output, 256 * 1024);
    assert!(!config.auto_release);
    assert!(!config.connect_protocol);
    assert_eq!(config.reset_rate, 4);
    assert_eq!(config.control_rate, 10);
    for streams in [1, 100, 150] {
        let adjusted = config.try_max_concurrent_streams(streams).unwrap();
        assert_eq!(adjusted.reset_burst(), (2 * streams).max(200));
        assert_eq!(adjusted.control_burst(), (10 * streams).max(1000));
        assert_eq!(adjusted.unread_limit(), (10 * streams).max(1000));
    }
}

/// Nothing is made to fit: a value is taken as it is, or refused with the range.
#[cfg(test)]
#[test]
fn a_setting_is_taken_or_refused_and_never_changed() {
    type Set = fn(Config, u32) -> Result<Config, InvalidLimit>;
    type Get = fn(&Config) -> u32;
    let cases: [(Set, Get, Setting, u32, u32); 10] = [
        (
            Config::try_max_concurrent_streams,
            Config::get_max_concurrent_streams,
            Setting::ConcurrentStreams,
            1,
            u32::MAX,
        ),
        (
            Config::try_stream_window,
            Config::get_stream_window,
            Setting::StreamWindow,
            frame::INITIAL_WINDOW_SIZE,
            MAX_WINDOW,
        ),
        (
            Config::try_connection_window,
            Config::get_connection_window,
            Setting::ConnectionWindow,
            frame::INITIAL_WINDOW_SIZE,
            MAX_WINDOW,
        ),
        (
            Config::try_max_frame_size,
            Config::get_max_frame_size,
            Setting::FrameSize,
            16_384,
            (1 << 24) - 1,
        ),
        (
            Config::try_header_table_size,
            Config::get_header_table_size,
            Setting::HeaderTableSize,
            0,
            268_435_486,
        ),
        (
            Config::try_encoder_table_size,
            Config::get_encoder_table_size,
            Setting::EncoderTableSize,
            0,
            268_435_486,
        ),
        (
            Config::try_max_header_list_size,
            Config::get_max_header_list_size,
            Setting::HeaderListSize,
            u32::try_from(HeaderField::new(b":status", b"200").size()).unwrap(),
            54_526_208,
        ),
        (
            Config::try_max_header_block,
            Config::get_max_header_block,
            Setting::HeaderBlock,
            1,
            if usize::BITS == 32 {
                2_147_483_647 - 16_777_215 - 9
            } else {
                u32::MAX
            },
        ),
        (
            Config::try_max_unread_answers,
            Config::get_max_unread_answers,
            Setting::UnreadAnswers,
            1,
            u32::MAX,
        ),
        (
            Config::try_max_output,
            Config::get_max_output,
            Setting::Output,
            10,
            if usize::BITS == 32 {
                2_147_483_647 - 16_777_215 - 9
            } else {
                u32::MAX
            },
        ),
    ];
    for (set, get, setting, min, max) in cases {
        for n in [min, max] {
            assert_eq!(get(&set(Config::new(), n).unwrap()), n, "{setting}");
        }
        let outside = [min.checked_sub(1), max.checked_add(1)];
        for supplied in outside.into_iter().flatten() {
            let error = set(Config::new(), supplied).unwrap_err();
            let (min, max) = (u64::from(min), u64::from(max));
            assert_eq!((error.setting, error.min, error.max), (setting, min, max));
            assert_eq!(error.supplied, u64::from(supplied));
        }
    }
}

/// Whether a `WINDOW_UPDATE` for `unreleased` bytes goes out: once they are a third
/// of the window, or as much as the peer has `left`. What waits here is missing from
/// what the peer can send in a round trip, so a larger part would make a window
/// that much slower than its size, and leave a sample for the adaptive one (`Bdp`) too
/// little of it to see that it is full. The application can hold on to
/// more than the other two thirds, and the peer, once it has nothing left, sends
/// nothing that would lead to an update later. Even one byte may be the
/// only release before the reader waits for more data. A minimum increment
/// would strand it. Exempting an empty window still gives one update per
/// small read when the peer spends each grant before the next read.
fn credit_is_due(unreleased: u32, window: u32, left: i64) -> bool {
    unreleased > 0 && (unreleased >= window / 3 || i64::from(unreleased) >= left)
}

#[cfg(test)]
#[test]
fn credit_goes_back_at_a_third_of_the_window() {
    assert!(!credit_is_due(33_332, 100_000, 66_668));
    assert!(credit_is_due(33_333, 100_000, 66_667));
    // The peer has no more left than this gives back.
    assert!(!credit_is_due(10, 100_000, 11));
    assert!(credit_is_due(10, 100_000, 10));
    assert!(credit_is_due(1, 100_000, 0));
    assert!(!credit_is_due(0, 100_000, 0));
}

/// What became of a [`ping`](Connection::ping).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Probe {
    /// It is in the output: its ACK can be waited for from now on.
    Queued,
    /// An earlier probe still waits for its ACK. Its deadline stands.
    Outstanding,
    /// The connection is over, so there is nothing left to probe.
    Finished,
}

/// Receive window growth policy for timed polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowGrowth(Option<u32>);
impl WindowGrowth {
    pub const FIXED: Self = Self(None);
    pub const DEFAULT: Self = Self(Some(tuning::WIDEST_WINDOW));
    /// Grow up to this many bytes. Accepts 1 through 16 MiB.
    #[must_use]
    pub const fn adaptive(ceiling: u32) -> Option<Self> {
        if ceiling == 0 || ceiling > tuning::WIDEST_WINDOW {
            None
        } else {
            Some(Self(Some(ceiling)))
        }
    }
}
#[derive(Debug)]
struct Windows {
    stream_window: u32,
    connection_window: u32,
}

/// Reset credits earned per completed response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetBudget {
    pub burst: u32,
    pub per_response: u32,
}
/// Control credits earned per unit of useful work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlBudget {
    pub burst: u32,
    pub per_work: u32,
}

/// Identity of a field block within one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockId(u64);
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OutputEnd(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ResetOrder(u64);

/// What the peer has begun to send and owes the rest of, from
/// [`Connection::receiving`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receiving {
    /// A field block: a request head, a response head or trailers. It has begun
    /// with the type of its `HEADERS` frame, and lasts through every
    /// `CONTINUATION` and whatever is between them.
    Fields {
        /// How many blocks came whole before this one. If it differs from that of
        /// an earlier look, that block has ended and another has begun. Events
        /// alone do not tell: some blocks cause none, such as one on a stream that
        /// this side has reset.
        block: BlockId,
        /// The stream, once the whole frame header is there.
        stream: Option<StreamId>,
    },
    /// A `DATA` frame whose header is there.
    Data {
        /// The stream.
        stream: StreamId,
    },
}

/// The debug data of the `GOAWAY` that comes of [`Event::ResetsSpent`].
const RESETS_SPENT: &str = "too many streams were reset for the responses completed";

/// Application data offered to one HTTP/2 stream.
#[derive(Clone, Copy)]
pub enum DataOffer<'a> {
    More(&'a [u8]),
    End(&'a [u8]),
}
impl std::fmt::Debug for DataOffer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::More(data) => f.debug_tuple("More").field(&data.len()).finish(),
            Self::End(data) => f.debug_tuple("End").field(&data.len()).finish(),
        }
    }
}
/// What was committed by one [`Connection::send_data`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendProgress {
    pub accepted: usize,
    pub ended: bool,
    pub wait_writable: bool,
}

/// A call the connection refused. Nothing was written.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The outgoing field list, including pseudo-fields and HPACK per-field
    /// overhead, exceeds the local section limit.
    SectionTooLarge { limit: usize },
    /// Drain output before attempting another field section. [`Event::Writable`]
    /// signals when the section can be retried.
    OutputFull,
    /// No open stream with this identifier (never opened, reset, or done).
    UnknownStream,
    /// The response head was already sent or is still due, or the stream
    /// is a tunnel, or a client's `CONNECT` that may yet become one, and cannot
    /// carry trailers.
    OutOfOrder,
    /// The local sending side already ended.
    Ended,
    /// A status outside `100..=599`, or `101` (HTTP/2 has no upgrade), or a
    /// `2xx` from [`ResponseHead::send`] to a `CONNECT`, whose tunnel only
    /// [`send_headers`](ServerConn::send_headers) opens, or one below `400` to a
    /// request with an [`OversizedHead`].
    Status,
    /// A field name or value HTTP/2 cannot carry.
    Field(Malformed),
    /// A body on a CONNECT or TRACE request or on a response that has
    /// none (`HEAD`, `204`, `205`, `304`), a 100-continue expectation without
    /// content, or a length mismatch.
    Body,
    /// The offer exceeds the remaining content length.
    LengthExceeded,
    /// The declared length requires more content.
    PrematureEnd,
    /// The connection is closed.
    Closed,
    /// Client: the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` is reached; send
    /// once a stream ends.
    Busy,
    /// Client: the connection is going away (a `GOAWAY` either way) or has
    /// used every stream identifier; open a new one.
    GoingAway,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SectionTooLarge { .. } => "outgoing HTTP/2 field section too large",
            Self::OutputFull => "drain HTTP/2 output before sending another section",
            Self::UnknownStream => "no such open stream",
            Self::OutOfOrder => "message parts out of order",
            Self::Ended => "the sending side already ended",
            Self::Status => "status not allowed in HTTP/2",
            Self::Field(_) => "field not allowed in HTTP/2",
            Self::LengthExceeded => "body exceeds remaining content length",
            Self::PrematureEnd => "body ends before its declared length",
            Self::Body => "body not allowed or of the wrong length",
            Self::Closed => "the connection is closed",
            Self::Busy => "the peer's stream limit is reached",
            Self::GoingAway => "the connection is going away",
        })
    }
}

impl std::error::Error for SendError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Field(rule) => Some(rule),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Stream<S> {
    role: S,
    method: Kind,
    send: Half,
    receive: Half,
    /// Body bytes the peer may still send, and bytes handed out not yet
    /// released.
    recv_window: i64,
    credit: ReceiveCredit,
    unreleased: u32,
    send_window: i64,
    wants_write: bool,
    wants_section: bool,
    /// End offset of the latest local field section or DATA, including 1xx.
    last_output_end: OutputEnd,
}

/// A stream this side reset lately, or the peer's `GOAWAY` left out, whose late
/// frames are ignored.
#[derive(Debug)]
struct Late {
    id: u32,
    /// What was left of its receive window: the most `DATA` that can still
    /// be on its way.
    window: i64,
    /// How many field sections can still be on their way.
    sections: u32,
    /// The peer has ended the stream, so neither can.
    ended: bool,
}

impl Late {
    /// A request refused at its head: the body and the trailers can follow it.
    fn unopened(stream: StreamId, window: u32, end_stream: bool) -> Self {
        Self {
            id: stream.value(),
            window: i64::from(window),
            sections: 1,
            ended: end_stream,
        }
    }
}

#[derive(Default, Debug)]
struct ReceiveCredit {
    held: u32,
    parked: u32,
    parks: bool,
}
struct Released {
    stream: u32,
    connection: u32,
}
impl ReceiveCredit {
    fn receive(&mut self, n: u32) -> u32 {
        if self.parks {
            self.parked += n;
            n
        } else {
            self.held += n;
            0
        }
    }
    fn park(&mut self, on: bool) -> u32 {
        self.parks = on;
        if !on {
            return 0;
        }
        let held = std::mem::take(&mut self.held);
        self.parked += held;
        held
    }
    fn retire(&self) -> u32 {
        self.held
    }
    /// Up to `n` bytes that were handed out and are done with: how many of them
    /// were parked, and how many the connection has yet to get back.
    fn take(&mut self, n: usize) -> Released {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let parked = n.min(self.parked);
        let held = (n - parked).min(self.held);
        self.parked -= parked;
        self.held -= held;
        Released {
            stream: parked + held,
            connection: held,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Half {
    AwaitingHead,
    PendingConnect,
    Content(Option<u64>),
    Tunnel,
    Ended,
}
impl Half {
    fn request(method: Kind, length: Option<u64>) -> Self {
        if method == Kind::Connect {
            Self::PendingConnect
        } else {
            Self::Content(length)
        }
    }
    fn remaining(self) -> Option<u64> {
        match self {
            Self::PendingConnect => Some(0),
            Self::Content(left) => left,
            Self::AwaitingHead | Self::Ended | Self::Tunnel => None,
        }
    }
    fn check(self, n: usize, end: bool) -> Result<(), StreamError> {
        if let Some(left) = self.remaining() {
            if n as u64 > left {
                return Err(StreamError::LengthExceeded);
            }
            if end && n as u64 != left {
                return Err(StreamError::PrematureEnd);
            }
        }
        Ok(())
    }
    fn commit(&mut self, n: usize, end: bool) {
        if end {
            *self = Self::Ended;
        } else if let Self::Content(Some(left)) = self {
            *left -= n as u64;
        }
    }
}
impl<S> Stream<S> {
    fn answered(&self) -> bool {
        self.send != Half::AwaitingHead && self.receive != Half::AwaitingHead
    }
    fn answer(&mut self, framing: ResponseFraming) {
        for half in [&mut self.send, &mut self.receive] {
            if *half == Half::Ended {
                continue;
            }
            if framing == ResponseFraming::Tunnel {
                *half = Half::Tunnel;
            } else if *half == Half::AwaitingHead {
                *half = Half::Content(framing.data_length());
            } else if *half == Half::PendingConnect {
                *half = Half::Content(Some(0));
            }
        }
    }

    fn take_data_waiter(&mut self) -> bool {
        self.send != Half::Ended && self.send_window > 0 && std::mem::take(&mut self.wants_write)
    }

    fn take_writable(&mut self, data: bool) -> bool {
        let body = data && self.take_data_waiter();
        (self.send != Half::Ended && std::mem::take(&mut self.wants_section)) || body
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Preface {
    Magic,
    FirstSettings,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// `GOAWAY` sent. `last` is the highest stream still served, which stays as
    /// it is. Without one the shutdown is announced, and streams are still taken.
    Draining {
        last: Option<u32>,
    },
    Closed,
}

/// A field block being collected across `CONTINUATION` frames.
#[derive(Debug)]
struct Block {
    stream: StreamId,
    end_stream: bool,
    continuations: u32,
}

const SHUTDOWN_PING: [u8; 8] = *b"straum\x00\x01";
const _: () = assert!(tuning::MAX_DEBUG + 8 <= frame::DEFAULT_MAX_FRAME_SIZE as usize);
/// The adaptive window's round-trip sample.
const BDP_PING: [u8; 8] = *b"straum\x00\x02";

/// Positions include queued bytes. Only a probe entirely handed to the
/// transport can be answered. An early ACK spends ordinary control credit.
#[derive(Default, Debug)]
struct Probes {
    normal: Option<([u8; 8], OutputEnd)>,
    shutdown: Option<OutputEnd>,
    adaptive: Option<OutputEnd>,
    acknowledged: OutputEnd,
    sequence: u64,
}

impl Probes {
    fn confirm(&mut self, payload: [u8; 8], consumed: OutputEnd) -> bool {
        let at = if payload == SHUTDOWN_PING {
            self.shutdown.take_if(|end| *end <= consumed)
        } else {
            self.normal
                .take_if(|(sent, end)| *sent == payload && *end <= consumed)
                .map(|(_, end)| end)
        };
        if let Some(at) = at {
            self.acknowledged = self.acknowledged.max(at);
            true
        } else {
            false
        }
    }
}

mod sealed {
    use super::*;

    pub trait Sealed: Sized {
        type StreamState: std::fmt::Debug + Send + Sync;
        /// Whether nothing on the stream contradicts a peer that says it did
        /// nothing with the request. Never for a server, which has the request.
        fn untouched(state: &Self::StreamState) -> bool;
        /// How many field sections the peer can still send on a stream that it
        /// has not ended. `answered` is whether there was a final response head.
        fn sections_due(state: &Self::StreamState, answered: bool, max_interim: u16) -> u32;
        /// Whether the peer has paid for the stream with a reset at its head. Then
        /// no other reset of it is charged, and its response earns no credit for
        /// one: that would pay for the charge, several times over.
        fn charged(state: &Self::StreamState) -> bool;
        fn headers(conn: &mut Connection<Self>, stream: StreamId, end: bool) -> Handled
        where
            Self: Role;
        fn priority_update(conn: &mut Connection<Self>, stream: StreamId, field: &[u8]) -> Handled
        where
            Self: Role;
    }

    /// What one frame produced for the caller at once. Whatever lends a part of
    /// the connection has to be here, and what else there is to tell is queued.
    pub enum Step {
        Nothing,
        Writable(StreamId),
        Data {
            stream: StreamId,
            at: usize,
            len: usize,
            end_stream: bool,
        },
        Trailers(StreamId),
        Request {
            stream: StreamId,
            /// [`ReceivedRequest`] without the list that it lends.
            request: Result<(OwnedRequestHead, Option<Scheme>), OversizedHead>,
            priority: PriorityParams,
            end_stream: bool,
        },
        Response {
            stream: StreamId,
            status: StatusField,
            end_stream: bool,
        },
        Informational {
            stream: StreamId,
            status: StatusField,
        },
    }
}

/// Which side of a connection this is: [`Server`] or [`Client`]. Sealed.
pub trait Role: sealed::Sealed + std::fmt::Debug + Send + Sync + 'static {
    /// Whether this side opened the connection.
    const CLIENT: bool;
}

/// The server side: it accepts streams.
#[derive(Debug)]
pub enum Server {}

/// The client side: it opens streams.
#[derive(Debug)]
pub enum Client {}

impl Role for Server {
    const CLIENT: bool = false;
}

impl Role for Client {
    const CLIENT: bool = true;
}

/// The server side of a connection: see [`Connection`].
pub type ServerConn = Connection<Server>;

/// The client side of a connection: see [`Connection`].
pub type ClientConn = Connection<Client>;

/// One HTTP/2 connection, [`ServerConn`] or [`ClientConn`]. Both sides share
/// the protocol (settings, `PING`, flow control, field blocks, `GOAWAY`) and
/// every budget; the server accepts requests and answers them with
/// [`send_headers`](Connection::send_headers), the client opens them with
/// [`send_request`](Connection::send_request).
///
/// `Debug` shows its state and how much it holds, and nothing of the messages.
pub struct Connection<R: Role> {
    config: Config,
    state: State,
    // Shutdown can begin while the peer is still sending its preface.
    preface: Preface,
    input: Input,
    out: OutputQueue,
    decoder: Decoder,
    encoder: Encoder,
    list: HeaderList,
    assembly: Assembler,
    // An outbound head can interleave with an inbound CONTINUATION chain.
    outbound: Vec<u8>,
    limits: Limits,
    streams: BTreeMap<ClientId, Stream<R::StreamState>>,
    recent_resets: Ordered<Late, ResetOrder>,
    /// Each stream can be reset here only once, so even the last stream ID
    /// cannot exhaust this sequence.
    reset_order: ResetOrder,
    /// Maximum number of recent resets to remember.
    late_cap: usize,
    /// The highest stream that had to make room for another one there.
    forgotten: Option<ClientId>,
    /// Server: the `DATA` that can still be on its way for streams beyond the
    /// final `GOAWAY`: what the connection window was when that went out.
    excluded_window: i64,
    /// Server: these streams still count towards the cap.
    closing: Ordered<(), OutputEnd>,
    last_peer_stream: Option<ClientId>,
    peer: SettingValues,
    settings_unacked: VecDeque<OutputEnd>,
    initial_settings_acked: bool,
    recv_window: i64,
    unreleased: u32,
    send_window: i64,
    ledger: Ledger,
    /// The peer's latest `GOAWAY`.
    peer_goaway: Option<PeerGoAway>,
    probes: Probes,
    events: VecDeque<Queued>,
    /// Shared capacity increased, so streams may have a pending write that
    /// can go on. Checked at delivery, since the caller can use the space or
    /// end a stream between polls.
    check_writable: bool,
    /// A refused request has no stream yet. All retries share the next ID.
    wants_open: bool,
    /// The last stream reported for that. The check starts after it, so that
    /// one that fills the space each time cannot keep the others waiting.
    last_writable: Option<ClientId>,
    error: Option<ConnError>,
    /// `PRIORITY_UPDATE`s for streams not yet opened (at most the stream
    /// cap of them).
    pending_priority: BTreeMap<u32, PriorityParams>,
    /// The client's next stream identifier (odd, from 1).
    next_stream: Option<ClientId>,
    /// The estimate behind the adaptive window, from the first `DATA` whose time
    /// is known.
    bdp: Option<bdp::Bdp>,
    windows: Windows,
}

impl<R: Role> std::fmt::Debug for Connection<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("client", &R::CLIENT)
            .field("state", &self.state)
            .field("streams", &self.streams.len())
            .field("last_peer_stream", &self.last_peer_stream)
            .field("next_stream", &self.next_stream)
            .field(
                "buffered",
                &self.input.bytes.len().saturating_sub(self.input.start),
            )
            .field("output", &self.out.len())
            .field("send_window", &self.send_window)
            .field("recv_window", &self.recv_window)
            .field("peer", &self.peer)
            .field("peer_goaway", &self.peer_goaway)
            .field("error", &self.error)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
enum ResetOutcome {
    Other(ResetCause),
    Refused,
    Excluded {
        code: ErrorCode,
        last_stream: StreamId,
    },
}

/// An event that owns all it reports, so it can wait. One that lends a part
/// of the connection is a [`Step`] instead, and comes before all that its frame
/// has queued.
#[derive(Debug)]
enum Queued {
    ResetsSpent,
    Priority(StreamId, PriorityParams),
    Reset {
        stream: StreamId,
        outcome: ResetOutcome,
    },
    Rejected {
        stream: StreamId,
        reason: Rejection,
    },
    GoAway(ErrorCode),
}

impl Queued {
    fn into_event(self) -> Event<'static> {
        match self {
            Self::ResetsSpent => Event::ResetsSpent,
            Self::Priority(stream, priority) => Event::Priority { stream, priority },
            Self::Reset { stream, outcome } => {
                let (cause, unprocessed) = match outcome {
                    ResetOutcome::Other(cause) => (cause, false),
                    ResetOutcome::Refused => (ResetCause::Peer(ErrorCode::REFUSED_STREAM), true),
                    ResetOutcome::Excluded { code, last_stream } => {
                        (ResetCause::GoAway { code, last_stream }, true)
                    }
                };
                Event::Reset {
                    stream,
                    cause,
                    unprocessed,
                }
            }
            Self::Rejected { stream, reason } => Event::Rejected { stream, reason },
            Self::GoAway(code) => Event::GoAway { code },
        }
    }
}

type Fail = ConnErrorKind;

/// What a frame led to, and that it was paid for.
type Handled = Result<(Step, Paid), Fail>;

impl<R: Role> Connection<R> {
    /// A connection that has accepted a socket (after TLS and ALPN `h2`,
    /// or with prior knowledge). Its `SETTINGS` are already
    /// in [`output`](Self::output): the server preface needs no wait.
    fn with_config(config: Config) -> Self {
        let mut conn = Self {
            config,
            state: State::Open,
            preface: if R::CLIENT {
                Preface::FirstSettings
            } else {
                Preface::Magic
            },
            input: Input::default(),
            out: OutputQueue::default(),
            // Both directions start at 4096. Even an increased limit
            // takes effect only on SETTINGS ACK (RFC 9113 section 4.3.1).
            decoder: Decoder::new(
                crate::h2::hpack::TableSize::new(frame::INITIAL_HEADER_TABLE_SIZE as usize)
                    .expect("valid HPACK table size"),
            ),
            encoder: Encoder::new(
                crate::h2::hpack::TableSize::new(config.encoder_table_size as usize)
                    .expect("valid HPACK table size"),
            ),
            list: HeaderList::new(config.get_max_header_list_size() as usize),
            assembly: Assembler::new(),
            outbound: Vec::new(),
            limits: config
                .request_limits
                .with_max_body(crate::BodyLimit(u64::MAX)),
            streams: BTreeMap::new(),
            recent_resets: Ordered::new(),
            reset_order: ResetOrder(0),
            late_cap: (config.max_concurrent_streams as usize)
                .saturating_mul(tuning::LATE_PER_STREAM)
                .max(tuning::LEAST_LATE),
            forgotten: None,
            excluded_window: 0,
            closing: Ordered::new(),
            last_peer_stream: None,
            peer: SettingValues::default(),
            settings_unacked: VecDeque::new(),
            initial_settings_acked: false,
            recv_window: i64::from(frame::INITIAL_WINDOW_SIZE),
            unreleased: 0,
            send_window: i64::from(frame::INITIAL_WINDOW_SIZE),
            ledger: Ledger::new(&config),
            peer_goaway: None,
            probes: Probes::default(),
            events: VecDeque::new(),
            check_writable: false,
            wants_open: false,
            last_writable: None,
            error: None,
            pending_priority: BTreeMap::new(),
            next_stream: Some(ClientId::FIRST),
            bdp: None,
            windows: Windows {
                stream_window: config.stream_window,
                connection_window: config.connection_window,
            },
        };
        conn.send_preface();
        conn.out.preface();
        conn
    }

    fn send_preface(&mut self) {
        let c = self.config;
        let mut params = Vec::with_capacity(7);
        if R::CLIENT {
            // The client speaks first, and refuses server push.
            self.out.bytes.extend_from_slice(crate::H2_PREFACE);
            params.push((SettingId::ENABLE_PUSH, 0));
        } else {
            params.push((SettingId::MAX_CONCURRENT_STREAMS, c.max_concurrent_streams));
            if c.connect_protocol {
                params.push((SettingId::ENABLE_CONNECT_PROTOCOL, 1));
            }
        }
        params.push((
            SettingId::MAX_HEADER_LIST_SIZE,
            c.get_max_header_list_size(),
        ));
        params.push((SettingId::NO_RFC7540_PRIORITIES, 1));
        if c.stream_window != frame::INITIAL_WINDOW_SIZE {
            params.push((SettingId::INITIAL_WINDOW_SIZE, c.stream_window));
        }
        if c.max_frame_size != frame::DEFAULT_MAX_FRAME_SIZE {
            params.push((SettingId::MAX_FRAME_SIZE, c.max_frame_size));
        }
        if c.header_table_size != frame::INITIAL_HEADER_TABLE_SIZE {
            params.push((SettingId::HEADER_TABLE_SIZE, c.header_table_size));
        }
        // Every value was checked by the setters.
        let result =
            frame::settings_frame(&params, frame::DEFAULT_MAX_FRAME_SIZE, &mut self.out.bytes);
        result.expect("internally constructed HTTP/2 frame must fit");
        self.settings_unacked.push_back(self.written());
        if c.connection_window > frame::INITIAL_WINDOW_SIZE {
            self.write_frame(&Frame::WindowUpdate {
                stream: StreamId::ZERO,
                increment: c.connection_window - frame::INITIAL_WINDOW_SIZE,
            });
            self.recv_window = i64::from(c.connection_window);
        }
    }

    /// Moves both receive windows up to `window`. The peer applies the
    /// stream delta to every open stream once it reads the `SETTINGS`;
    /// counting it here at once only lets this side accept those bytes
    /// early.
    fn grow_window(&mut self, window: u32) {
        let window = window.min(self.config.growth.0.unwrap_or(0));
        if window > self.windows.stream_window {
            let delta = i64::from(window - self.windows.stream_window);
            self.windows.stream_window = window;
            for s in self.streams.values_mut() {
                s.recv_window += delta;
            }
            // The value is within the setter's bounds.
            let result = frame::settings_frame(
                &[(SettingId::INITIAL_WINDOW_SIZE, window)],
                frame::DEFAULT_MAX_FRAME_SIZE,
                &mut self.out.bytes,
            );
            result.expect("internally constructed HTTP/2 frame must fit");
            if R::CLIENT {
                self.out.boundary();
            }
            self.settings_unacked.push_back(self.written());
        }
        if window > self.windows.connection_window {
            let increment = window - self.windows.connection_window;
            self.windows.connection_window = window;
            self.recv_window += i64::from(increment);
            self.write_frame(&Frame::WindowUpdate {
                stream: StreamId::ZERO,
                increment,
            });
        }
    }

    /// Copies what fits of `bytes` into the input buffer; returns the count
    /// taken. The buffer holds two frames of the largest size this side
    /// allows; call [`poll`](Self::poll) to make room.
    pub fn feed(&mut self, bytes: &[u8]) -> usize {
        if self.state == State::Closed {
            return 0;
        }
        self.input.feed(
            bytes,
            crate::tuning::input_capacity(self.config.max_frame_size),
        )
    }

    /// The bytes waiting to be written to the socket.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        self.out.pending()
    }

    /// Marks the first `n` bytes of [`output`](Self::output) as written. Call
    /// it before feeding what the peer sent after it read them. If the output
    /// was full, [`poll`](Self::poll) can have an [`Event::Writable`] now,
    /// without any new input.
    pub fn consume_output(&mut self, n: usize) {
        let full = self.data_room() == 0;
        let consumed = self.out.consume(n, R::CLIENT);
        if full {
            self.check_writable = true;
        }
        // A response can end before its request does, so streams can enter
        // this index in a different order from their ends in the output.
        while self.closing.pop_through(consumed).is_some() {}
    }

    fn written(&self) -> OutputEnd {
        self.out.end()
    }

    fn opening_stream(&self, role: R::StreamState, end_stream: bool) -> Stream<R::StreamState> {
        Stream {
            send: if R::CLIENT && end_stream {
                Half::Ended
            } else {
                Half::AwaitingHead
            },
            receive: if !R::CLIENT && end_stream {
                Half::Ended
            } else {
                Half::AwaitingHead
            },
            role,
            method: Kind::Other,
            recv_window: i64::from(self.windows.stream_window),
            credit: ReceiveCredit::default(),
            unreleased: 0,
            send_window: i64::from(self.peer.initial_window_size),
            wants_write: false,
            wants_section: false,
            last_output_end: OutputEnd(0),
        }
    }

    fn output_room(&self) -> usize {
        (self.config.max_output as usize).saturating_sub(self.out.len())
    }

    fn data_room(&self) -> usize {
        let max_frame = self.peer.max_frame_size as usize;
        // Each complete frame and the last partial one need their own header.
        let room = self.output_room();
        let full = max_frame + frame::HEADER_LEN;
        (room / full) * max_frame + (room % full).saturating_sub(frame::HEADER_LEN)
    }

    fn can_write_data(&self) -> bool {
        self.send_window > 0 && self.data_room() != 0
    }

    fn next_open(&self) -> Result<StreamId, SendError> {
        match self.state {
            State::Closed => Err(SendError::Closed),
            State::Draining { .. } => Err(SendError::GoingAway),
            _ if self.peer_goaway.is_some() => Err(SendError::GoingAway),
            _ => self
                .next_stream
                .map(ClientId::wire)
                .ok_or(SendError::GoingAway),
        }
    }

    fn next_writable(&mut self) -> Option<StreamId> {
        if !self.check_writable {
            return None;
        }
        if self.output_room() == 0 {
            self.check_writable = false;
            return None;
        }
        // Sections need neither a DATA frame header nor flow-control credit.
        let data = self.can_write_data();
        let ready = |(&id, s): (&ClientId, &mut Stream<R::StreamState>)| {
            s.take_writable(data).then_some(id)
        };
        let last = self.last_writable.map_or(0, |id| id.0);
        let mut next = self
            .streams
            .range_mut(last.saturating_add(1)..)
            .find_map(ready);
        // The unopened stream follows every existing one in the rotation.
        if next.is_none()
            && std::mem::take(&mut self.wants_open)
            && let Ok(stream) = self.next_open()
        {
            self.last_writable = None;
            return Some(stream);
        }
        if next.is_none() {
            next = self.streams.range_mut(..=last).find_map(ready);
        }
        // Each stream reported stops waiting, so the check comes to an end.
        self.check_writable = next.is_some();
        self.last_writable = next.or(self.last_writable);
        next.map(ClientId::wire)
    }

    /// Lets go of every buffer that holds nothing and has room for more than
    /// `retained_bytes`, for a connection that is quiet, and of what an index of its
    /// streams leaves behind once it is empty. If there is nothing to let go of, this costs
    /// next to nothing, so call it whenever the connection is about to wait.
    /// The HPACK tables stay: the peer mirrors them.
    /// Empty tree indexes release their roots only at a zero threshold.
    pub fn shrink_idle_above(&mut self, retained_bytes: usize) {
        self.input.release();
        if self.input.start >= self.input.bytes.len() {
            self.input.bytes.clear();
            self.input.start = 0;
        }
        if self.assembly.active.is_none() {
            self.assembly.bytes.clear();
        }
        self.outbound.clear();
        self.list.shrink_above(retained_bytes);
        if self.streams.is_empty() && ordered::release_roots(retained_bytes) {
            self.streams = BTreeMap::new();
        }
        if self.pending_priority.is_empty() && ordered::release_roots(retained_bytes) {
            self.pending_priority = BTreeMap::new();
        }
        if self.events.is_empty()
            && self.events.capacity().saturating_mul(size_of::<Queued>()) > retained_bytes
        {
            self.events.shrink_to_fit();
        }
        self.out.shrink(retained_bytes);
        self.recent_resets.shrink_idle_above(retained_bytes);
        self.closing.shrink_idle_above(retained_bytes);
        self.decoder.shrink_idle_above(retained_bytes);
        for buffer in [
            &mut self.input.bytes,
            &mut self.out.bytes,
            &mut self.assembly.bytes,
            &mut self.outbound,
        ] {
            if buffer.is_empty() && buffer.capacity() > retained_bytes {
                buffer.shrink_to_fit();
            }
        }
    }

    /// Whether the connection is finished: closed, or drained with nothing
    /// left to serve. Call [`poll`](Self::poll) until it has nothing more, since
    /// what became of the last streams can still wait there. Then write out what
    /// [`output`](Self::output) holds, and close the socket. A server first makes
    /// sure that the client has read it, with a [`ping`](Self::ping) and for as long as
    /// it cares to wait: see there.
    #[must_use]
    pub fn is_done(&self) -> bool {
        match self.state {
            State::Closed => true,
            State::Draining { last } => last.is_some() && self.streams.is_empty(),
            _ => self.peer_goaway.is_some() && self.streams.is_empty(),
        }
    }

    /// The peer's latest `GOAWAY`. If the transport ends while streams are open
    /// that it did not leave out, this is all that says why.
    #[must_use]
    pub const fn peer_goaway(&self) -> Option<PeerGoAway> {
        self.peer_goaway
    }

    /// Whether the peer has acknowledged this side's `SETTINGS`. A driver
    /// that wants `SETTINGS_TIMEOUT` closes the connection when this stays
    /// false past its deadline. Neither the straumr HTTP client nor the web
    /// server sets such a deadline. Both leave this optional timeout off.
    #[must_use]
    pub fn settings_acked(&self) -> bool {
        self.settings_unacked.is_empty()
    }

    /// Queue one probe, unless one is outstanding or the connection is over.
    /// A matching ACK discharges this probe exactly once. The peer has read all
    /// that was in the [`output`](Self::output) before it then, which is how a
    /// server that has served its last stream finds out that it can close the
    /// socket: until then the peer may send on, and a system that gets anything
    /// for a closed socket throws away what it still had to deliver. So a server
    /// can probe for as long as it is not closed, also once
    /// [`is_done`](Self::is_done) is true.
    pub fn ping(&mut self) -> Probe {
        if self.state == State::Closed || (R::CLIENT && self.is_done()) {
            return Probe::Finished;
        }
        if self.probes.normal.is_some() {
            return Probe::Outstanding;
        }
        // The top byte stays zero, which none of this connection's other
        // pings has: an ACK always finds the ping it answers.
        self.probes.sequence = (self.probes.sequence + 1) & (u64::MAX >> 8);
        let payload = self.probes.sequence.to_be_bytes();
        self.write_frame(&Frame::Ping {
            ack: false,
            payload,
        });
        self.probes.normal = Some((payload, self.written()));
        Probe::Queued
    }

    /// Whether the outstanding probe still needs its matching ACK.
    pub fn awaiting_ping(&self) -> bool {
        self.probes.normal.is_some()
    }

    /// Where the [`output`](Self::output) ends, counted in all the bytes that ever
    /// were in it. See [`acknowledged`](Self::acknowledged). Only a client that fails
    /// takes some of them back.
    #[must_use]
    pub fn output_end(&self) -> u64 {
        self.written().0
    }

    /// Up to where the peer has read the output, counted as in
    /// [`output_end`](Self::output_end), going by the ACK of each
    /// [`ping`](Self::ping) and that of the `PING` of a
    /// [`shutdown`](Self::shutdown). It never goes back.
    /// Only ACKs received after the driver consumes the entire probe count.
    /// This is the peer's report, assuming an honest peer and a driver that
    /// consumes only output handed to the transport.
    #[must_use]
    pub const fn acknowledged(&self) -> u64 {
        self.probes.acknowledged.0
    }

    /// The number of open streams.
    #[must_use]
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// The next event, or `None` when more input is needed (or nothing is
    /// left to do).
    ///
    /// The receive windows stay as large as they were set. A driver with a clock can
    /// have them grow, with [`poll_at`](Self::poll_at).
    ///
    /// # Errors
    ///
    /// A [`ConnError`] once the connection has failed; a `GOAWAY` is in
    /// the output. Every later call returns the same error.
    pub fn poll(&mut self) -> Result<Option<Event<'_>>, ConnError> {
        self.next_event(None)
    }

    /// As [`poll`](Self::poll), with the time now, by which the stream and
    /// connection windows grow with what arrives in a round trip: a single
    /// stream's throughput is otherwise capped at window / round trip, so
    /// 64 KiB over 100 ms is 640 KiB/s. While body bytes arrive, a `PING`
    /// marks out a round trip. If more than half the smaller window
    /// arrives in it, each window that is smaller than twice those bytes, or than one and
    /// a half times the smaller window if that is more, grows to that, by a new
    /// `SETTINGS_INITIAL_WINDOW_SIZE` and a
    /// connection `WINDOW_UPDATE`, subject to [`Config::window_growth`]. Samples go on as long as
    /// bytes do, further apart once the windows hold still. They do not shrink
    /// again. Memory: what the application leaves unreleased, up to the grown window
    /// per stream.
    ///
    /// Poll like this every time, and soon after [`feed`](Self::feed): the time is
    /// that of the frames which this call reads. Those that a [`poll`](Self::poll)
    /// reads are not measured, and an answer to the `PING` among them ends the
    /// sample without a result.
    ///
    /// # Errors
    ///
    /// As [`poll`](Self::poll).
    pub fn poll_at(&mut self, now: Instant) -> Result<Option<Event<'_>>, ConnError> {
        self.next_event(Some(now))
    }

    fn next_event(&mut self, now: Option<Instant>) -> Result<Option<Event<'_>>, ConnError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        self.input.release();
        loop {
            if let Some(q) = self.events.pop_front() {
                return Ok(Some(q.into_event()));
            }
            if let Some(stream) = self.next_writable() {
                return Ok(Some(Event::Writable { stream }));
            }
            let step = match self.step(now) {
                Ok(Some(step)) => step,
                Ok(None) => return Ok(None),
                Err(kind) => return Err(self.fail(kind, "")),
            };
            // The event of the step itself comes before any that it queued. It
            // can lend the input or the decoded fields, which the caller can
            // change before the next poll. Those in the queue can wait.
            match step {
                Step::Data {
                    stream,
                    at,
                    len,
                    end_stream,
                } => {
                    let data = self.input.bytes.get(at..at + len).unwrap_or_default();
                    return Ok(Some(Event::Data {
                        stream,
                        data,
                        end_stream,
                    }));
                }
                Step::Trailers(stream) => {
                    return Ok(Some(Event::Trailers {
                        stream,
                        fields: &self.list,
                    }));
                }
                Step::Request {
                    stream,
                    request,
                    priority,
                    end_stream,
                } => {
                    let request = request
                        .map(|(head, scheme)| ReceivedRequest::new(head, scheme, &self.list));
                    return Ok(Some(Event::Request {
                        stream,
                        request,
                        priority,
                        end_stream,
                    }));
                }
                Step::Response {
                    stream,
                    status,
                    end_stream,
                } => {
                    return Ok(Some(Event::Response {
                        stream,
                        status,
                        fields: &self.list,
                        end_stream,
                    }));
                }
                Step::Informational { stream, status } => {
                    return Ok(Some(Event::Informational {
                        stream,
                        status,
                        fields: &self.list,
                    }));
                }
                Step::Writable(stream) => return Ok(Some(Event::Writable { stream })),
                Step::Nothing => {}
            }
        }
    }

    /// Ends the connection with `kind`: a `GOAWAY` goes out and every later
    /// call reports the error.
    ///
    /// What a client has in its output is requests, of which nobody will read the
    /// answers. Those that have not begun to go out do not, so their callers can
    /// safely send them elsewhere. A server has answers there that are waited for.
    fn fail(&mut self, kind: ConnErrorKind, debug: &str) -> ConnError {
        let error = ConnError::with_config(
            kind,
            &self.config,
            self.assembly.active.as_ref().map(|b| b.stream),
        );
        if self.state != State::Closed {
            if R::CLIENT {
                self.out.discard_unstarted();
            }
            // Streams that came after the final GOAWAY of a shutdown were left
            // out by it. The peer may have sent them again elsewhere, so no
            // later one takes them back (RFC 9113 section 6.8).
            let last = match self.state {
                State::Draining { last: Some(last) } => last,
                _ => self.last_peer_stream.map_or(0, |id| id.0),
            };
            self.write_frame(&Frame::GoAway {
                last_stream: StreamId::new(last).expect("valid stream ID"),
                code: error.code(),
                debug: debug
                    .as_bytes()
                    .get(..tuning::MAX_DEBUG)
                    .unwrap_or(debug.as_bytes()),
            });
        }
        self.state = State::Closed;
        self.error = Some(error);
        self.streams.clear();
        self.events.clear();
        error
    }

    /// Ends the connection now with `code` (for a driver's timeouts, or
    /// `INTERNAL_ERROR`). A `GOAWAY` goes out; later calls report
    /// [`ConnErrorKind::Closed`]. A client sends nothing else that has not begun to
    /// go out.
    pub fn close(&mut self, code: ErrorCode) {
        self.close_with(code, "");
    }

    /// [`close`](Self::close), with a few words for the peer's log, where the code
    /// alone does not say why. Of a long text only the first 1024 bytes go out.
    pub fn close_with(&mut self, code: ErrorCode, debug: &str) {
        if self.error.is_none() {
            let _ = self.fail(ConnErrorKind::Closed { code }, debug);
        }
    }

    /// Starts a graceful shutdown (RFC 9113 section 6.8): a `GOAWAY` that
    /// still admits every stream, and a `PING`; once the `PING` is
    /// answered, a second `GOAWAY` names the last stream served and later
    /// ones are ignored. [`is_done`](Self::is_done) turns true when the
    /// streams in flight have finished. This does nothing if the connection takes no
    /// more streams already, after [`Event::ResetsSpent`].
    pub fn shutdown(&mut self) {
        if matches!(self.state, State::Closed | State::Draining { .. }) {
            return;
        }
        if R::CLIENT {
            // A client accepts no streams, so one GOAWAY says it all; its own
            // streams finish.
            return self.cut_off("");
        }
        self.write_frame(&Frame::GoAway {
            last_stream: StreamId::MAX,
            code: ErrorCode::NO_ERROR,
            debug: b"",
        });
        self.write_frame(&Frame::Ping {
            ack: false,
            payload: SHUTDOWN_PING,
        });
        self.probes.shutdown = Some(self.written());
        self.state = State::Draining { last: None };
    }

    /// Takes no stream after those there are, for good, and tells the peer which
    /// was the last. Only once.
    fn cut_off(&mut self, debug: &str) {
        let last = if R::CLIENT {
            0
        } else {
            self.last_peer_stream.map_or(0, |id| id.0)
        };
        self.excluded_window = self.recv_window;
        self.state = State::Draining { last: Some(last) };
        self.write_frame(&Frame::GoAway {
            last_stream: StreamId::new(last).expect("valid stream ID"),
            code: ErrorCode::NO_ERROR,
            debug: debug.as_bytes(),
        });
    }

    const fn is_cut_off(&self) -> bool {
        matches!(self.state, State::Draining { last: Some(_) })
    }

    /// A stream that the peer resets, or this side for the peer's fault. The credit
    /// is there for taking more streams, so without any left that is what ends, and
    /// not those that others may wait for. Each of these can be reset once from
    /// then on, and there will be no others.
    fn pay_for_reset(&mut self) -> Paid {
        if !self.is_cut_off() {
            if let Some(paid) = self.ledger.reset() {
                return paid;
            }
            self.cut_off(RESETS_SPENT);
            // Before what became of the stream: whoever hears of that can want to
            // open another one.
            self.events.push_front(Queued::ResetsSpent);
        }
        Paid::by(Bound::Stream)
    }

    /// RFC 9113 section 6.8. Still account for DATA and decode HPACK on
    /// streams beyond the server's final GOAWAY, including their trailers.
    fn excluded(&self, stream: StreamId) -> bool {
        !R::CLIENT
            && matches!(self.state, State::Draining { last: Some(last) } if stream.value() > last)
    }

    fn identity(&self, stream: StreamId) -> Identity {
        let id = stream.value();
        if self.excluded(stream) {
            Identity::Excluded
        } else if !stream.is_client_initiated()
            || if R::CLIENT {
                self.next_stream.is_some_and(|next| id >= next.0)
            } else {
                self.last_peer_stream.is_none_or(|last| id > last.0)
            }
        {
            Identity::Idle
        } else if self.streams.contains_key(&id) {
            Identity::Open
        } else if self.recently_reset(id) {
            Identity::Reset
        } else if R::CLIENT && self.forgotten.is_some_and(|last| id <= last.0) {
            Identity::Forgotten
        } else {
            Identity::Closed
        }
    }

    fn write_frame(&mut self, f: &Frame<'_>) {
        // Every frame written here is well formed and under the peer's
        // maximum (16,384 at least). Dropping a frame would desynchronize state.
        let result = frame::encode(f, self.peer.max_frame_size, &mut self.out.bytes);
        result.expect("internally constructed HTTP/2 frame must fit");
        if R::CLIENT
            && !matches!(
                f,
                Frame::Headers {
                    end_headers: false,
                    ..
                } | Frame::Continuation {
                    end_headers: false,
                    ..
                }
            )
        {
            self.out.boundary();
        }
    }

    /// An answer to the peer (an acknowledgment or a reset), counted
    /// against the unread-answer budget.
    fn answer(&mut self, f: &Frame<'_>) -> Result<(), Fail> {
        self.write_frame(f);
        self.count_answer(self.written())
    }

    /// Resets can charge earlier responses in any order. Each answer ends
    /// at a distinct frame boundary, and may already have left the output.
    fn count_answer(&mut self, at: OutputEnd) -> Result<(), Fail> {
        if at <= self.out.consumed {
            return Ok(());
        }
        let _ = self.out.unread_answers.insert(at);
        self.check_backlog()
    }

    fn check_backlog(&self) -> Result<(), Fail> {
        if self.out.unread_answers.len() > self.config.unread_limit() as usize {
            return Err(ConnErrorKind::OutputBacklog {
                queued: self.out.unread_answers.len(),
                limit: self.config.unread_limit(),
            });
        }
        Ok(())
    }

    /// A window update answers `DATA`, so it counts as well. The application
    /// can release the bytes at any time, so the next `DATA` or the next answer
    /// finds a full budget. A peer that sends only what its windows allow has
    /// read the updates before it gets there.
    fn write_window_update(&mut self, stream: StreamId, increment: u32) {
        self.write_frame(&Frame::WindowUpdate { stream, increment });
        let _ = self.out.unread_answers.insert(self.written());
    }

    /// Remembers a stream this side gave up, for what the peer can still send
    /// before it learns of that.
    fn remember(&mut self, stream: StreamId, s: &Stream<R::StreamState>) {
        let answered = s.answered();
        self.remember_late(Late {
            id: stream.value(),
            window: s.recv_window,
            sections: R::sections_due(&s.role, answered, self.config.max_interim),
            ended: s.receive == Half::Ended,
        });
    }

    fn remember_late(&mut self, late: Late) {
        // A client has as many streams as the server allows, which can be more
        // than its own cap, and can give them all up at once.
        let open = self.streams.len().saturating_add(1);
        // Keep the high-water limit even across idle shrink. Quiet output
        // says nothing about frames in flight. Earlier eviction would charge
        // their control budget or make a server reject them. The limit itself
        // reserves no space and peer resets free records in both indexes.
        self.late_cap = self
            .late_cap
            .max(open.saturating_mul(tuning::LATE_PER_STREAM));
        if self.recent_resets.len() >= self.late_cap
            && let Some(id) = self.recent_resets.pop_through(ResetOrder(u64::MAX))
        {
            self.forgotten = self.forgotten.max(Some(ClientId::checked(
                StreamId::new(id).expect("reset stream"),
            )));
        }
        self.reset_order.0 += 1;
        self.recent_resets.insert(late.id, self.reset_order, late);
    }

    fn recently_reset(&self, id: u32) -> bool {
        self.recent_resets.contains(id)
    }

    /// `DATA` on a stream that is not open. What the peer sent before it read
    /// that this side gave the stream up is not its fault, and a large window
    /// can hold more frames of it than there is credit for.
    fn late_data(&mut self, stream: StreamId, flow: i64, end: bool) -> Result<Paid, Fail> {
        let identity = self.identity(stream);
        if identity == Identity::Excluded {
            if flow > 0 && flow <= self.excluded_window {
                self.excluded_window -= flow;
                return Ok(Paid::by(Bound::Window));
            }
            return self.ledger.control();
        }
        let id = stream.value();
        if let Some(late) = self.recent_resets.get_mut(id) {
            if late.ended || flow > late.window || (flow == 0 && !end) {
                return self.ledger.control();
            }
            late.window -= flow;
            late.ended = end;
            let bound = if flow > 0 {
                Bound::Window
            } else {
                Bound::Stream
            };
            return Ok(Paid::by(bound));
        }
        if identity == Identity::Idle {
            return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                kind: frame::FrameType::DATA,
                stream,
            }));
        }
        if identity == Identity::Forgotten {
            return self.ledger.control();
        }
        Err(ConnErrorKind::StreamClosed { stream })
    }

    /// A field section on a stream that this side gave up.
    fn late_section(&mut self, stream: StreamId, end: bool) -> Result<Paid, Fail> {
        let id = stream.value();
        if let Some(late) = self.recent_resets.get_mut(id)
            && !late.ended
            && late.sections > 0
        {
            late.sections -= 1;
            late.ended = end;
            return Ok(Paid::by(Bound::Stream));
        }
        self.ledger.control()
    }

    /// `RST_STREAM` on a stream that is not open. The peer sends one at most.
    fn late_reset(&mut self, stream: StreamId) -> Result<Paid, Fail> {
        let id = stream.value();
        let late = self.recent_resets.remove(id);
        if let Some(at) = self.closing.remove(id) {
            // The peer gave the stream up without reading its end, which frees
            // the slot. The response still waits in the output, so from here on
            // it counts as an answer, or this would be the way to pile them up.
            self.count_answer(at)?;
        } else if late.is_none() {
            return self.ledger.control();
        }
        Ok(Paid::by(Bound::Stream))
    }

    /// A refusal is evidence only before any response, including interim heads.
    fn peer_outcome(s: &Stream<R::StreamState>, cause: ResetCause) -> ResetOutcome {
        if !s.answered() && R::untouched(&s.role) {
            match cause {
                ResetCause::Peer(ErrorCode::REFUSED_STREAM) => return ResetOutcome::Refused,
                ResetCause::GoAway { code, last_stream } => {
                    return ResetOutcome::Excluded { code, last_stream };
                }
                _ => {}
            }
        }
        ResetOutcome::Other(cause)
    }

    /// What a reset of an open stream costs the peer.
    fn charge_reset(&mut self, stream: StreamId) -> Paid {
        let s = self.streams.get(&stream.value());
        if s.is_some_and(|s| R::charged(&s.role)) {
            return Paid::by(Bound::Stream);
        }
        self.pay_for_reset()
    }

    /// Resets an open stream for the peer's error. `ended` is whether the frame
    /// at fault also ended the stream, so that nothing can follow it.
    fn reset_for_peer(&mut self, stream: StreamId, error: StreamError, ended: bool) -> Handled {
        let code = error.code();
        let rejection_only = if let StreamError::Fields(reason) = error
            && R::CLIENT
        {
            self.events.push_back(Queued::Rejected { stream, reason });
            code == ErrorCode::CANCEL
        } else {
            false
        };
        let paid = self.charge_reset(stream);
        self.answer(&Frame::RstStream { stream, code })?;
        if let Some(mut s) = self.streams.remove(&stream.value()) {
            if ended {
                s.receive = Half::Ended;
            }
            self.remember(stream, &s);
            self.release_connection(s.credit.retire());
            if !rejection_only {
                self.events.push_back(Queued::Reset {
                    stream,
                    outcome: ResetOutcome::Other(ResetCause::Local(error)),
                });
            }
        }
        Ok((Step::Nothing, paid))
    }

    /// Reads and handles one frame; `None` when the input holds no whole
    /// frame.
    fn step(&mut self, now: Option<Instant>) -> Result<Option<Step>, Fail> {
        if self.state == State::Closed {
            return Ok(None);
        }
        if self.preface == Preface::Magic {
            let have = self.input.bytes.get(self.input.start..).unwrap_or_default();
            return match crate::is_h2_preface(have) {
                None => Ok(None),
                Some(false) => Err(ConnErrorKind::Preface),
                Some(true) => {
                    self.input.start += crate::H2_PREFACE.len();
                    self.preface = Preface::FirstSettings;
                    Ok(Some(Step::Nothing))
                }
            };
        }
        // The frame borrows the input while the handler changes the rest of
        // the connection; the handler never touches the input itself.
        let input = std::mem::take(&mut self.input.bytes);
        let result = self.frame_step(&input, now);
        self.input.bytes = input;
        result
    }

    fn frame_step(&mut self, input: &[u8], now: Option<Instant>) -> Result<Option<Step>, Fail> {
        let rest = input.get(self.input.start..).unwrap_or_default();
        let decoded =
            frame::decode(rest, self.config.max_frame_size).map_err(ConnErrorKind::Frame)?;
        if matches!(decoded, Decoded::Incomplete { .. }) {
            return Ok(None);
        }
        let first = self.preface == Preface::FirstSettings;
        if first {
            if !matches!(&decoded,Decoded::Frame{frame:Frame::Settings(s),..} if !s.is_ack()) {
                return Err(ConnErrorKind::Protocol(Violation::SettingsFirst));
            }
            self.preface = Preface::Complete;
        }
        if let Some(b) = &self.assembly.active
            && !matches!(&decoded,Decoded::Frame{frame:Frame::Continuation{stream,..},..} if *stream==b.stream)
        {
            return Err(ConnErrorKind::Protocol(Violation::ContinuationExpected));
        }
        let (handled, len) = match decoded {
            Decoded::Frame { frame, len } => {
                (self.handle(frame, self.input.start, now, first)?, len)
            }
            Decoded::StreamError {
                kind,
                stream,
                error,
                len,
            } => (self.stream_error(kind, stream, error)?, len),
            Decoded::Incomplete { .. } => return Ok(None),
        };
        let (step, _paid) = handled;
        if matches!(step, Step::Data { .. }) {
            self.input.deferred = len;
        } else {
            self.input.start += len;
        }
        Ok(Some(step))
    }

    /// A frame that breaks a rule of its stream only.
    fn stream_error(
        &mut self,
        kind: frame::FrameType,
        stream: StreamId,
        error: FrameError,
    ) -> Handled {
        let identity = self.identity(stream);
        if identity != Identity::Excluded {
            if identity == Identity::Idle {
                // PRIORITY can name an idle stream, but RST_STREAM must
                // not (RFC 9113 section 6.4), so a bad one cannot be
                // answered on its stream.
                return Err(if kind == frame::FrameType::WINDOW_UPDATE {
                    ConnErrorKind::Protocol(Violation::IdleStream { kind, stream })
                } else {
                    ConnErrorKind::Frame(error)
                });
            }
            if identity == Identity::Open {
                return self.reset_for_peer(stream, StreamError::Frame(error), false);
            }
        }
        // Closed: there is nothing left to reset. Such a frame costs no more
        // than any other for a closed stream.
        Ok((Step::Nothing, self.ledger.control()?))
    }

    /// What a frame costs is paid before anything goes out for it.
    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, f: Frame<'_>, at: usize, now: Option<Instant>, first: bool) -> Handled {
        match f {
            Frame::Data {
                stream,
                end_stream,
                data,
                padding,
            } => {
                let flow = i64::from(f.flow_len());
                self.recv_window -= flow;
                if self.recv_window < 0 {
                    return Err(ConnErrorKind::FlowControl);
                }
                self.check_backlog()?;
                let pad = u32::try_from(flow)
                    .unwrap_or(0)
                    .saturating_sub(u32::try_from(data.len()).unwrap_or(u32::MAX));
                let size = u32::try_from(flow).unwrap_or(0);
                let Some(s) = self.streams.get_mut(&stream.value()) else {
                    // Not open: the whole frame goes back to the window.
                    let paid = self.late_data(stream, flow, end_stream)?;
                    self.release_connection(size);
                    return Ok((Step::Nothing, paid));
                };
                // DATA before the final response head is malformed.
                let early = R::CLIENT && !s.answered();
                if s.receive == Half::Ended || early {
                    let error = if s.receive == Half::Ended {
                        StreamError::StreamClosed
                    } else {
                        StreamError::DataBeforeResponse
                    };
                    let handled = self.reset_for_peer(stream, error, end_stream)?;
                    self.release_connection(size);
                    return Ok(handled);
                }
                s.recv_window -= flow;
                if s.recv_window < 0 {
                    return Err(ConnErrorKind::FlowControl);
                }
                if let Err(fault) = s.receive.check(data.len(), end_stream) {
                    let handled = self.reset_for_peer(stream, fault, end_stream)?;
                    self.release_connection(size);
                    return Ok(handled);
                }
                s.receive.commit(data.len(), end_stream);
                let paid = if !data.is_empty() {
                    self.ledger.work()
                } else if end_stream {
                    Paid::by(Bound::Stream)
                } else {
                    self.ledger.control()?
                };
                let data_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let parked = s.credit.receive(data_len);
                // Padding is never handed out, so it goes back at once. Even
                // without any, this frame may have used up what the peer had
                // left, so that it needs the credit released before.
                self.stream_released(stream, pad);
                self.release_connection(pad + parked);
                if data.is_empty() && !end_stream {
                    return Ok((Step::Nothing, paid));
                }
                let window = self
                    .windows
                    .stream_window
                    .min(self.windows.connection_window);
                if self.state == State::Open
                    && self.config.growth.0.is_some_and(|ceiling| window < ceiling)
                    && let Some(now) = now
                    && self
                        .bdp
                        .get_or_insert_with(|| bdp::Bdp::new(window))
                        .data(data.len(), now)
                {
                    self.write_frame(&Frame::Ping {
                        ack: false,
                        payload: BDP_PING,
                    });
                    self.probes.adaptive = Some(self.written());
                }
                let payload_at = at + frame::HEADER_LEN + usize::from(padding.is_some());
                if self.config.auto_release {
                    self.release(stream, data.len());
                }
                if end_stream {
                    self.end_peer(stream);
                }
                let step = Step::Data {
                    stream,
                    at: payload_at,
                    len: data.len(),
                    end_stream,
                };
                Ok((step, paid))
            }
            Frame::Headers {
                stream,
                end_stream,
                end_headers,
                fragment,
                ..
            } => {
                self.assembly.begin(stream, end_stream);
                self.fragment(fragment, end_headers)
            }
            Frame::Continuation {
                end_headers,
                fragment,
                ..
            } => {
                self.assembly
                    .continuation(self.config.get_max_continuations())?;
                self.fragment(fragment, end_headers)
            }
            Frame::PriorityUpdate { prioritized, field } => {
                R::priority_update(self, prioritized, field)
            }
            Frame::Priority { .. } | Frame::Unknown { .. } => {
                Ok((Step::Nothing, self.ledger.control()?))
            }
            Frame::RstStream { stream, code } => {
                let identity = self.identity(stream);
                if identity == Identity::Excluded {
                    return Ok((Step::Nothing, self.ledger.control()?));
                }
                if identity == Identity::Idle {
                    return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                        kind: frame::FrameType::RST_STREAM,
                        stream,
                    }));
                }
                let paid = match self.streams.get(&stream.value()) {
                    None => self.late_reset(stream)?,
                    // A client paid for the stream with a request of its own, and
                    // the server is done with a request that it has answered.
                    Some(s) if R::CLIENT || s.send == Half::Ended => Paid::by(Bound::Stream),
                    Some(_) => self.charge_reset(stream),
                };
                let Some(s) = self.streams.remove(&stream.value()) else {
                    return Ok((Step::Nothing, paid));
                };
                if !R::CLIENT {
                    // Part of the response may still wait in the
                    // output, where no slot stands for it any more.
                    self.count_answer(s.last_output_end)?;
                }
                // Body bytes the application still held go back to
                // the connection window.
                self.release_connection(s.credit.retire());
                self.events.push_back(Queued::Reset {
                    stream,
                    outcome: Self::peer_outcome(&s, ResetCause::Peer(code)),
                });
                Ok((Step::Nothing, paid))
            }
            Frame::Settings(s) => {
                if s.is_ack() {
                    if self
                        .settings_unacked
                        .front()
                        .is_none_or(|end| *end > self.out.consumed)
                    {
                        return Err(ConnErrorKind::Protocol(Violation::UnsolicitedSettingsAck));
                    }
                    self.settings_unacked.pop_front();
                    self.initial_settings_acked = true;
                    self.decoder.set_max_size(
                        crate::h2::hpack::TableSize::new(self.config.header_table_size as usize)
                            .expect("valid HPACK table size"),
                    );
                    return Ok((Step::Nothing, Paid::by(Bound::Once)));
                }
                let paid = if first {
                    Paid::by(Bound::Once)
                } else {
                    self.ledger.control()?
                };
                // A setting may repeat. Preserve intermediate evictions and
                // overflow checks in one pass, then visit each stream once.
                let initial = self.peer.initial_window_size;
                let mut peak = initial;
                let mut low = self.peer.header_table_size;
                for (id, value) in s.iter() {
                    // Value ranges are frame-local. These constraints depend
                    // on the sender and on all earlier settings, in wire order.
                    match id {
                        SettingId::ENABLE_PUSH if R::CLIENT && value == 1 => {
                            return Err(ConnErrorKind::Protocol(Violation::ServerEnabledPush));
                        }
                        SettingId::ENABLE_CONNECT_PROTOCOL
                            if self.peer.enable_connect_protocol && value == 0 =>
                        {
                            return Err(ConnErrorKind::Protocol(Violation::ConnectDisabled));
                        }
                        SettingId::NO_RFC7540_PRIORITIES
                            if !first && self.peer.no_rfc7540_priorities != (value == 1) =>
                        {
                            return Err(ConnErrorKind::Protocol(Violation::PrioritiesChanged));
                        }
                        _ => {}
                    }
                    self.peer.apply_checked(id, value);
                    low = low.min(self.peer.header_table_size);
                    peak = peak.max(self.peer.initial_window_size);
                }
                self.encoder.set_peer_max_size(low as usize);
                self.encoder
                    .set_peer_max_size(self.peer.header_table_size as usize);
                let delta = i64::from(self.peer.initial_window_size) - i64::from(initial);
                if delta != 0 || peak != initial {
                    for st in self.streams.values_mut() {
                        if st.send_window + i64::from(peak - initial) > i64::from(MAX_WINDOW) {
                            return Err(ConnErrorKind::FlowControl);
                        }
                        st.send_window += delta;
                    }
                }
                self.answer(&Frame::Settings(frame::Settings::ack()))?;
                if delta > 0 {
                    self.check_writable = true;
                }
                Ok((Step::Nothing, paid))
            }
            Frame::PushPromise { .. } => Err(ConnErrorKind::Protocol(Violation::PushPromise)),
            Frame::Ping { ack, payload } => {
                if ack {
                    if self.probes.confirm(payload, self.out.consumed) {
                        // The reset budget can have run out in between.
                        if payload == SHUTDOWN_PING && !self.is_cut_off() {
                            self.cut_off("");
                        }
                        return Ok((Step::Nothing, Paid::by(Bound::Once)));
                    }
                    // This ACK proves the peer read everything ahead of the
                    // adaptive PING. We use it only for the window sample and
                    // do not count it toward `acknowledged`. Confirming those
                    // same bytes costs the server at most one extra PING.
                    if payload == BDP_PING
                        && let Some(b) = &mut self.bdp
                        && b.sampling()
                        && self
                            .probes
                            .adaptive
                            .take_if(|end| *end <= self.out.consumed)
                            .is_some()
                    {
                        if let Some(now) = now {
                            if let Some(window) = b.pong(now) {
                                self.grow_window(window);
                            }
                        } else {
                            b.abandon();
                        }
                        return Ok((Step::Nothing, Paid::by(Bound::Once)));
                    }
                    Ok((Step::Nothing, self.ledger.control()?))
                } else {
                    let paid = self.ledger.control()?;
                    self.answer(&Frame::Ping { ack: true, payload })?;
                    Ok((Step::Nothing, paid))
                }
            }
            Frame::GoAway {
                code, last_stream, ..
            } => {
                let paid = match self.peer_goaway {
                    None => {
                        self.events.push_back(Queued::GoAway(code));
                        Paid::by(Bound::Once)
                    }
                    // The requests above the earlier one may have been sent
                    // again already.
                    Some(earlier) if last_stream.value() > earlier.last_stream.value() => {
                        return Err(ConnErrorKind::Protocol(Violation::GoAwayRaised));
                    }
                    Some(_) => self.ledger.control()?,
                };
                self.peer_goaway = Some(PeerGoAway { code, last_stream });
                if R::CLIENT {
                    let left_out: Vec<ClientId> = self
                        .streams
                        .range(last_stream.value().saturating_add(1)..)
                        .map(|(id, _)| *id)
                        .collect();
                    for id in left_out {
                        if let Some(s) = self.streams.remove(&id) {
                            // A server that had begun to answer it may go on.
                            self.remember(id.wire(), &s);
                            self.release_connection(s.credit.retire());
                            self.events.push_back(Queued::Reset {
                                stream: id.wire(),
                                outcome: Self::peer_outcome(
                                    &s,
                                    ResetCause::GoAway { code, last_stream },
                                ),
                            });
                        }
                    }
                }
                Ok((Step::Nothing, paid))
            }
            Frame::WindowUpdate { stream, increment } => {
                let inc = i64::from(increment);
                if stream.is_zero() {
                    if self.send_window + inc > i64::from(MAX_WINDOW) {
                        return Err(ConnErrorKind::FlowControl);
                    }
                    let paid = self.ledger.update()?;
                    self.send_window += inc;
                    self.check_writable = true;
                    return Ok((Step::Nothing, paid));
                }
                let identity = self.identity(stream);
                if identity == Identity::Excluded {
                    // This side never sent anything there.
                    return Ok((Step::Nothing, self.ledger.control()?));
                }
                if identity == Identity::Idle {
                    return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                        kind: frame::FrameType::WINDOW_UPDATE,
                        stream,
                    }));
                }
                let room = self.can_write_data();
                let Some(s) = self.streams.get_mut(&stream.value()) else {
                    // It gives back what was sent before the stream closed. A
                    // stream that closed unused cannot be told from one that
                    // carried that, and the credit is bounded either way.
                    return Ok((Step::Nothing, self.ledger.update()?));
                };
                if s.send_window + inc > i64::from(MAX_WINDOW) {
                    return self.reset_for_peer(stream, StreamError::FlowControl, false);
                }
                let paid = self.ledger.update()?;
                s.send_window += inc;
                if room && s.take_data_waiter() {
                    return Ok((Step::Writable(stream), paid));
                }
                Ok((Step::Nothing, paid))
            }
        }
    }

    fn fragment(&mut self, fragment: &[u8], done: bool) -> Handled {
        let Some(Block {
            stream, end_stream, ..
        }) = self
            .assembly
            .append(fragment, self.config.get_max_header_block(), done)?
        else {
            return Ok((Step::Nothing, Paid::by(Bound::Block)));
        };
        // Decode first, whatever happens to the stream: the HPACK table must
        // stay in step with the peer's.
        self.decoder
            .decode_collect(
                &self.assembly.bytes,
                &mut self.list,
                if !R::CLIENT && !self.streams.contains_key(&stream.value()) {
                    super::request_meta::Summary::request()
                } else {
                    super::request_meta::Summary::empty()
                },
            )
            .map_err(ConnErrorKind::Hpack)?;
        let identity = self.identity(stream);
        // Above the final GOAWAY cutoff even an even ID is harmless: the
        // block has kept HPACK in sync and costs control credit, but cannot
        // open a stream or reach the application. Check parity only for
        // requests we could still process.
        if identity == Identity::Excluded {
            return Ok((Step::Nothing, self.ledger.control()?));
        }
        // RFC 9113 section 8.5 forbids HEADERS on a connected stream.
        // As with any stream error, decode the entire block before resetting.
        // After the peer's END_STREAM they are refused as on any stream.
        if self
            .streams
            .get(&stream.value())
            .is_some_and(|s| s.receive == Half::Tunnel)
        {
            return self.reset_for_peer(
                stream,
                StreamError::Fields(Rejection::Malformed(Malformed::TunnelHeaders)),
                end_stream,
            );
        }
        R::headers(self, stream, end_stream)
    }

    /// The peer ended its side of the stream, and nothing was wrong with it.
    fn end_peer(&mut self, stream: StreamId) {
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.receive = Half::Ended;
        }
        if R::CLIENT {
            self.ledger.completed();
        }
        self.close_if_done(stream);
    }

    fn mark_stream_output(&mut self, stream: StreamId) {
        let at = self.written();
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.last_output_end = at;
        }
    }

    /// This side ended the stream, with the last frame in the output.
    fn end_local(&mut self, stream: StreamId) {
        let mut charged = false;
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.send = Half::Ended;
            charged = R::charged(&s.role);
        }
        if !R::CLIENT && !charged {
            self.ledger.completed();
        }
        self.close_if_done(stream);
    }

    fn close_if_done(&mut self, stream: StreamId) {
        if self
            .streams
            .get(&stream.value())
            .is_some_and(|s| s.receive == Half::Ended && s.send == Half::Ended)
            && let Some(s) = self.streams.remove(&stream.value())
        {
            self.release_connection(s.credit.retire());
            self.hold_slot(stream, s.last_output_end);
        }
    }

    /// The peer counts a stream as open until it reads the frame that ends
    /// it, here at `at`. A client that keeps to the cap never notices that
    /// this side counts it too.
    fn hold_slot(&mut self, stream: StreamId, at: OutputEnd) {
        if !R::CLIENT && at > self.out.consumed {
            self.closing.insert(stream.value(), at, ());
        }
    }

    /// Bytes of the connection's window given back. See [`credit_is_due`].
    fn release_connection(&mut self, n: u32) {
        self.unreleased = self.unreleased.saturating_add(n);
        if credit_is_due(
            self.unreleased,
            self.windows.connection_window,
            self.recv_window,
        ) && self.state != State::Closed
        {
            let inc = std::mem::take(&mut self.unreleased);
            self.recv_window += i64::from(inc);
            self.write_window_update(StreamId::ZERO, inc);
        }
    }

    /// Bytes of a stream's window given back, while the peer is still
    /// sending. See [`credit_is_due`].
    fn stream_released(&mut self, stream: StreamId, n: u32) {
        let window = self.windows.stream_window;
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return;
        };
        s.unreleased = s.unreleased.saturating_add(n);
        if credit_is_due(s.unreleased, window, s.recv_window)
            && s.receive != Half::Ended
            && self.state != State::Closed
        {
            let inc = std::mem::take(&mut s.unreleased);
            s.recv_window += i64::from(inc);
            self.write_window_update(stream, inc);
        }
    }

    /// Gives `n` bytes handed out in [`Event::Data`] back
    /// to the peer's windows: the application has dealt with them. A window
    /// update goes out once a third of a window is released, or as much as the peer
    /// has left of it. More than the stream
    /// holds is capped; a stream that has ended already gave its bytes back.
    pub fn release(&mut self, stream: StreamId, n: usize) {
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return;
        };
        let credit = s.credit.take(n);
        self.stream_released(stream, credit.stream);
        self.release_connection(credit.connection);
    }

    /// Whether the application leaves this stream's body alone for now, such as
    /// that of a request that has yet to get its turn. Then the connection's
    /// window has the bytes back that were handed out for it and are not
    /// released, and those that still come, so that the other streams have
    /// room. The stream gets no more than is left of its own window: that is
    /// what one body can take up then, and nothing bounds all of them together
    /// but the number of streams that this is on for.
    ///
    /// Release the bytes as always once they have been dealt with, also after
    /// this was turned off again.
    pub fn set_parked(&mut self, stream: StreamId, on: bool) {
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return;
        };
        let returned = s.credit.park(on);
        self.release_connection(returned);
    }

    /// Gives `n` bytes handed out in [`Event::Data`] back to the peer's
    /// connection window alone, for an application that has let go of the
    /// body: the other streams have the room, and this one gets no more than
    /// is left of its own. Capped as in [`release`](Self::release).
    pub fn discard(&mut self, stream: StreamId, n: usize) {
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return;
        };
        let credit = s.credit.take(n);
        self.release_connection(credit.connection);
    }

    /// How many body bytes the peer takes now on this stream, by the stream's
    /// own window. Zero once this side has ended or the stream is absent. The
    /// [connection's](Self::connection_send_window) counts as well.
    #[must_use]
    pub fn stream_send_window(&self, stream: StreamId) -> usize {
        let window = self
            .streams
            .get(&stream.value())
            .filter(|s| s.send != Half::Ended)
            .map(|s| s.send_window);
        usize::try_from(window.unwrap_or(0)).unwrap_or(0)
    }

    /// How many body bytes the peer takes now on all streams together. Zero
    /// once the connection is closed.
    #[must_use]
    pub fn connection_send_window(&self) -> usize {
        if self.state == State::Closed {
            return 0;
        }
        usize::try_from(self.send_window).unwrap_or(0)
    }

    /// What the peer has begun to send and owes the rest of, if that is a field
    /// block or `DATA`. No event tells of it, and it can stop anywhere, so a driver
    /// needs this to bound the time for a head, or to know which exchange the last
    /// bytes were progress of. Ask once [`poll`](Self::poll) has nothing more: until
    /// then there can be whole frames ahead of it. Nothing has checked the frame
    /// yet, so its stream need not be one that is open. There is nothing to wait for
    /// once the connection is closed.
    #[must_use]
    pub fn receiving(&self) -> Option<Receiving> {
        if self.state == State::Closed || self.preface == Preface::Magic {
            return None;
        }
        let block = self.assembly.sequence;
        // Whatever frame comes next, the block is that of its first stream.
        if let Some(begun) = &self.assembly.active {
            let stream = Some(begun.stream);
            return Some(Receiving::Fields { block, stream });
        }
        self.input.receiving(block)
    }

    /// Encodes and writes a field section, the one way any goes out.
    /// Returns whether it ended the stream.
    fn write_section(
        &mut self,
        stream: StreamId,
        mut section: Section<'_>,
    ) -> Result<bool, SendError> {
        // One bounded section may cross the high water mark. Control frames
        // use their own budget and never have to wait behind this check.
        let limit = tuning::OUTGOING_SECTION;
        if section.size() > limit {
            return Err(SendError::SectionTooLarge { limit });
        }
        let full = self.output_room() == 0;
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.wants_section = full;
        } else {
            debug_assert!(R::CLIENT && self.next_open() == Ok(stream));
            self.wants_open = full;
        }
        if full {
            return Err(SendError::OutputFull);
        }
        let end_stream = section.end_stream();
        let mut block = std::mem::take(&mut self.outbound);
        block.clear();
        section.encode(&mut self.encoder, &mut block);
        self.write_block(stream, &block, end_stream);
        self.mark_stream_output(stream);
        self.outbound = block;
        Ok(end_stream)
    }

    /// Writes a field block as `HEADERS` and as many `CONTINUATION` frames
    /// as the peer's maximum frame size needs.
    fn write_block(&mut self, stream: StreamId, block: &[u8], end_stream: bool) {
        let max = self.peer.max_frame_size as usize;
        let mut chunks = block.chunks(max.max(1));
        let first = chunks.next().unwrap_or_default();
        let mut rest = chunks.peekable();
        self.write_frame(&Frame::Headers {
            stream,
            end_stream,
            end_headers: rest.peek().is_none(),
            priority: None,
            fragment: first,
            padding: None,
        });
        while let Some(chunk) = rest.next() {
            self.write_frame(&Frame::Continuation {
                stream,
                end_headers: rest.peek().is_none(),
                fragment: chunk,
            });
        }
    }

    /// Sends body or tunnel bytes up to the flow-control windows and
    /// [`Config::try_max_output`]. Returns how many were taken. After a partial
    /// write, [`Event::Writable`] signals when both windows and the output
    /// buffer have room. [`DataOffer::End`] takes effect once every byte is taken.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written.
    pub fn send_data(
        &mut self,
        stream: StreamId,
        offer: DataOffer<'_>,
    ) -> Result<SendProgress, SendError> {
        let (data, end_stream) = match offer {
            DataOffer::More(data) => (data, false),
            DataOffer::End(data) => (data, true),
        };
        if self.state == State::Closed {
            return Err(SendError::Closed);
        }
        let max_frame = self.peer.max_frame_size as usize;
        let payload = self.data_room();
        let conn_window = usize::try_from(self.send_window.max(0)).unwrap_or(0);
        let s = self
            .streams
            .get_mut(&stream.value())
            .ok_or(SendError::UnknownStream)?;
        if !R::CLIENT && !s.answered() {
            return Err(SendError::OutOfOrder);
        }
        if s.send == Half::Ended {
            return Err(SendError::Ended);
        }
        if let Err(fault) = s.send.check(data.len(), end_stream) {
            return Err(match fault {
                StreamError::PrematureEnd => SendError::PrematureEnd,
                _ if s.send == Half::PendingConnect
                    || s.method == Kind::Trace
                    || s.method == Kind::Connect =>
                {
                    SendError::Body
                }
                _ => SendError::LengthExceeded,
            });
        }
        let window = usize::try_from(s.send_window.max(0)).unwrap_or(0);
        let n = data.len().min(window).min(conn_window).min(payload);
        let all = n == data.len();
        let taken = data.get(..n).unwrap_or_default();
        let debit = i64::try_from(n).map_err(|_| SendError::Body)?;
        s.send_window -= debit;
        s.send.commit(n, false);
        if !data.is_empty() {
            s.wants_write = !all;
        }
        let end = all && end_stream;
        self.send_window -= debit;
        if taken.is_empty() {
            if end {
                self.write_frame(&Frame::Data {
                    stream,
                    end_stream: true,
                    data: b"",
                    padding: None,
                });
            }
        } else {
            let mut chunks = taken.chunks(max_frame.max(1)).peekable();
            while let Some(chunk) = chunks.next() {
                let last = chunks.peek().is_none();
                self.ledger.sent(chunk.len());
                self.write_frame(&Frame::Data {
                    stream,
                    end_stream: end && last,
                    data: chunk,
                    padding: None,
                });
            }
        }
        if n > 0 || end {
            self.mark_stream_output(stream);
        }
        if end {
            self.end_local(stream);
        }
        Ok(SendProgress {
            accepted: n,
            ended: end,
            wait_writable: !all,
        })
    }

    /// Ends this side of a stream with trailers. A tunnel can only end
    /// with DATA, and so can a client's `CONNECT` that has no final response:
    /// the one that makes it a tunnel can be on its way. Names are lowercased, and
    /// [`HeaderField::sensitive`] forces never-indexed HPACK encoding.
    /// TRACE request trailers have the same credential restrictions as the head.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written.
    pub fn send_trailers(
        &mut self,
        stream: StreamId,
        fields: &[HeaderField<'_>],
    ) -> Result<(), SendError> {
        if self.state == State::Closed {
            return Err(SendError::Closed);
        }
        let s = self
            .streams
            .get(&stream.value())
            .ok_or(SendError::UnknownStream)?;
        if !R::CLIENT && !s.answered() {
            return Err(SendError::OutOfOrder);
        }
        if s.send == Half::Ended {
            return Err(SendError::Ended);
        }
        if matches!(s.send, Half::PendingConnect | Half::Tunnel) {
            return Err(SendError::OutOfOrder);
        }
        if s.send.check(0, true).is_err() {
            return Err(SendError::PrematureEnd);
        }
        let section = Section::trailers(fields, R::CLIENT && s.method == Kind::Trace)?;
        let _ = self.write_section(stream, section)?;
        self.end_local(stream);
        Ok(())
    }

    /// Resets a stream from this side (the application gave up on it).
    /// Not counted against the peer.
    pub fn reset(&mut self, stream: StreamId, code: ErrorCode) {
        if self.state == State::Closed {
            return;
        }
        if let Some(s) = self.streams.remove(&stream.value()) {
            self.write_frame(&Frame::RstStream { stream, code });
            self.hold_slot(stream, self.written());
            self.remember(stream, &s);
            self.release_connection(s.credit.retire());
        }
    }
}

#[cfg(all(test, feature = "client"))]
#[test]
fn settings_partial_feed() {
    let cfg = Config::new();
    let cap = crate::tuning::input_capacity(cfg.max_frame_size);
    let mut conn = ClientConn::new(cfg);
    assert_eq!(conn.feed(&vec![0; cap - 1]), cap - 1);
    assert_eq!(conn.feed(&[1, 2]), 1);
    assert_eq!(conn.feed(&[3]), 0);
}
