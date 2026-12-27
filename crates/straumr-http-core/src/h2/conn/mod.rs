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
//! use straumr_http_core::h2::hpack::{Encoder, HeaderField};
//!
//! // What a client sends: the preface, its SETTINGS, and one request.
//! let mut wire = straumr_http_core::H2_PREFACE.to_vec();
//! frame::settings_frame(&[], 16_384, &mut wire)?;
//! let mut block = Vec::new();
//! Encoder::new(4096).encode(
//!     [
//!         HeaderField::new(b":method", b"GET"),
//!         HeaderField::new(b":scheme", b"https"),
//!         HeaderField::new(b":authority", b"example.com"),
//!         HeaderField::new(b":path", b"/hello"),
//!     ],
//!     &mut block,
//! );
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
//!         assert_eq!(request.head.view().path(), "/hello");
//!         let fields = [HeaderField::new(b"content-type", b"text/plain")];
//!         if conn.send_headers(stream, straumr_http_core::status::OK, &fields, false)? == ResponsePlan::Body {
//!             conn.send_data(stream, b"hi", true)?;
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
pub use client::{RequestMarks, RequestParts};
use sealed::Step;
pub use server::{OversizedHead, ReceivedRequest, ResponsePlan};
mod error;
mod fields;
mod ordered;
mod outgoing;
mod priority;
mod response;
pub use response::ResponseHead;

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Instant,
};

use crate::{
    FieldSpan, InvalidLimit, Limits, Method, OverLimit, OwnedRequestHead, PeerError, Setting,
    limits::validate, method::Kind, redact::Hidden,
};
use budget::{Bound, Ledger, Paid};
pub use error::{
    ConnError, ConnErrorKind, Malformed, PeerGoAway, Rejection, StreamError, Violation,
};
use fields::ResponseFraming;
pub use fields::{Scheme, StatusField};
use ordered::Ordered;
use outgoing::Section;
pub use priority::PriorityParams;

use crate::h2::error::{ErrorCode, FrameError};
use crate::h2::frame::{
    self, Decoded, Frame, FrameHeader, FrameType, MAX_WINDOW, SettingId, SettingValues, StreamId,
    flags,
};
use crate::h2::hpack::{Decoder, Encoder, HeaderField, HeaderList};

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
            max_concurrent_streams: 100,
            stream_window: 256 * 1024,
            connection_window: 1024 * 1024,
            max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
            header_table_size: frame::INITIAL_HEADER_TABLE_SIZE,
            request_limits: Limits::new(),
            max_header_list_size: None,
            max_interim: crate::Limits::new().max_interim(),
            max_header_block: None,
            max_continuations: None,
            encoder_table_size: frame::INITIAL_HEADER_TABLE_SIZE,
            reset_burst: None,
            reset_rate: 4,
            control_burst: None,
            control_rate: 10,
            max_unread_answers: None,
            max_output: 256 * 1024,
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
    /// with `REFUSED_STREAM` (and counts as a reset).
    ///
    /// The defaults of [`reset_budget`](Self::reset_budget),
    /// [`control_budget`](Self::control_budget) and
    /// [`max_unread_answers`](Self::try_max_unread_answers) grow with it. A client
    /// sends no such setting and is held to that of the server, so there it
    /// serves for those alone: set it to the requests it will have open, if
    /// they are more than 100.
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
    /// These are counted: `PING`, every `SETTINGS` and `GOAWAY` but the first,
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
    /// were at least 100 of them.
    const fn per_stream(&self, set: Option<u32>, per_stream: u32) -> u32 {
        match set {
            Some(n) => n,
            None => at_least(self.max_concurrent_streams, 100).saturating_mul(per_stream),
        }
    }

    const fn reset_burst(&self) -> u32 {
        self.per_stream(self.reset_burst, 2)
    }

    const fn control_burst(&self) -> u32 {
        self.per_stream(self.control_burst, 10)
    }

    const fn unread_limit(&self) -> u32 {
        self.per_stream(self.max_unread_answers, 10)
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
            None => at_least(self.get_max_header_list_size(), 64 * 1024),
        }
    }

    /// Effective value of [`max_continuations`](Self::max_continuations).
    #[must_use]
    pub const fn get_max_continuations(&self) -> u32 {
        match self.max_continuations {
            Some(count) => count,
            None => 32 + self.get_max_header_block() / frame::DEFAULT_MAX_FRAME_SIZE,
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

    /// Effective [`reset_budget`](Self::reset_budget) as (burst, rate).
    #[must_use]
    pub const fn get_reset_budget(&self) -> (u32, u32) {
        (self.reset_burst(), self.reset_rate)
    }

    /// Effective [`control_budget`](Self::control_budget) as (burst, rate).
    #[must_use]
    pub const fn get_control_budget(&self) -> (u32, u32) {
        (self.control_burst(), self.control_rate)
    }

    /// Output budget for [`send_data`](ServerConn::send_data), including
    /// DATA frame headers (default 256 KiB, and no less than a frame
    /// takes that carries one byte). Field sections, control frames and empty end
    /// markers can still go out when the buffer is full.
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
            1 << 24,
        ),
        (
            Config::try_max_header_block,
            Config::get_max_header_block,
            Setting::HeaderBlock,
            1,
            u32::MAX,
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
            u32::MAX,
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

/// Whether a `WINDOW_UPDATE` for `unreleased` bytes goes out: once they are half
/// the window, or as much as the peer has `left`. The application can hold on to
/// more than the other half, and the peer, once it has nothing left, sends
/// nothing that would lead to an update later. Even one byte may be the
/// only release before the reader waits for more data. A minimum increment
/// would strand it. Exempting an empty window still gives one update per
/// small read when the peer spends each grant before the next read.
fn credit_is_due(unreleased: u32, window: u32, left: i64) -> bool {
    unreleased > 0 && (unreleased >= window / 2 || i64::from(unreleased) >= left)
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
        block: u64,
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

/// Why a stream was reset. What it says about the request is apart from that:
/// see `unprocessed` in [`Event::Reset`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetCause {
    /// This connection found the peer at fault and sent [`StreamError::code`].
    Local(StreamError),
    /// The peer sent `RST_STREAM` with this code.
    Peer(ErrorCode),
    /// Client: the peer sent `GOAWAY`, and the stream is above the last one
    /// that it names. This is the `GOAWAY` that left the stream out, which need
    /// not be the first.
    GoAway {
        /// The code of the `GOAWAY`.
        code: ErrorCode,
        /// The highest stream the peer may have acted on.
        last_stream: StreamId,
    },
}

impl std::fmt::Display for ResetCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local(error) => write!(
                f,
                "the stream was reset for the peer's fault ({})",
                error.code()
            ),
            Self::Peer(code) => write!(f, "the peer reset the stream ({code})"),
            Self::GoAway { code, last_stream } => write!(
                f,
                "the peer goes away after stream {} ({code})",
                last_stream.value()
            ),
        }
    }
}

impl std::error::Error for ResetCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Local(error) => Some(error),
            _ => None,
        }
    }
}

/// What [`Connection::poll`] reports. `Debug` shows the length of the data and
/// of every field's value, and not what is in them.
#[non_exhaustive]
pub enum Event<'a> {
    /// The peer has opened a stream with a request head. Whatever is in
    /// `request`, the stream is the caller's to end from here on, with an answer
    /// or with [`Connection::reset`]. The connection does so only for a fault that
    /// follows, and tells of that with [`Event::Reset`].
    Request {
        /// The stream to answer on.
        stream: StreamId,
        /// The request, or what is known of one whose head is over a limit. What
        /// follows on the stream comes as events in both cases.
        request: Result<ReceivedRequest<'a>, OversizedHead>,
        /// The request's priority (RFC 9218): from a `PRIORITY_UPDATE`
        /// that arrived before the request, or else its `priority` field,
        /// or else the defaults, also if not all of the head was kept.
        priority: PriorityParams,
        /// No body follows.
        end_stream: bool,
    },
    /// The peer changed a request's priority (`PRIORITY_UPDATE`, RFC
    /// 9218). The scheduling is the driver's; the connection only reports.
    Priority {
        /// The stream.
        stream: StreamId,
        /// The new priority, complete (omitted members are defaults).
        priority: PriorityParams,
    },
    /// Body or tunnel bytes. Call [`Connection::release`] with their length
    /// once it has been dealt with (unless [`Config::auto_release`] is on).
    Data {
        /// The stream.
        stream: StreamId,
        /// The bytes (borrowed until the next call).
        data: &'a [u8],
        /// The body is complete.
        end_stream: bool,
    },
    /// Request or response trailers. The body is complete.
    ///
    /// Fields that trailers may not hold are dropped
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)), and
    /// the event comes even if there are no others. Keep the rest apart from
    /// the head: only the definition of a field can allow it to be merged.
    Trailers {
        /// The stream.
        stream: StreamId,
        /// The fields.
        fields: &'a HeaderList,
    },
    /// A stream ended before its exchange completed. Stop working on it.
    Reset {
        /// The stream.
        stream: StreamId,
        /// Who ended it, and with which code.
        cause: ResetCause,
        /// Client: the peer promises that it did nothing with the request, by
        /// `REFUSED_STREAM` or a `GOAWAY` that leaves the stream out (RFC 9113
        /// section 8.7), and it sent no response head, not even an interim one,
        /// that would contradict it. It rests on the peer's word. Always false
        /// on a server.
        unprocessed: bool,
    },
    /// A field section that broke a rule or a limit. On a server it is that of
    /// a request, which the connection has reset before any [`Event::Request`].
    /// Nothing is left to be done for it. On a client it is a response head or
    /// trailers, and the request may well have been processed; its
    /// [`Event::Reset`] follows, except where there were too many informational
    /// responses ([`LimitKind::Interim`](crate::LimitKind::Interim)).
    Rejected {
        /// The stream.
        stream: StreamId,
        /// Why.
        reason: Rejection,
    },
    /// A stream that [`send_data`](ServerConn::send_data) could not finish
    /// can be retried after a window update or output drain.
    Writable {
        /// The stream.
        stream: StreamId,
    },
    /// The peer sent its first `GOAWAY`: no more streams can be opened. On a
    /// client, every stream above the one it names gets [`Event::Reset`]. A
    /// later `GOAWAY` can leave out more streams. It has no event of its own.
    /// Its code is in the reset of each of them, and in
    /// [`Connection::peer_goaway`].
    GoAway {
        /// The code it sent.
        code: ErrorCode,
    },
    /// The [reset budget](Config::reset_budget) is used up, so the connection takes
    /// no more streams, on a client none of its own. Those that are open go on, and
    /// after them the connection is [done](Connection::is_done). The `GOAWAY` for the
    /// peer has been put into the output. A server should not close the socket before
    /// that was [acknowledged](Connection::acknowledged).
    ///
    /// It comes once, and not if the same frame has also ended the connection with
    /// a [`ConnError`]. The reset that went over the budget has its own event behind
    /// this one, but a request with an [`OversizedHead`] that did comes before.
    /// Whoever counts what an address does can count this, though it proves no bad
    /// intent.
    ResetsSpent,
    /// Client: a final response head. `fields` holds every field,
    /// `:status` first. `end_stream` means no body follows.
    Response {
        /// The stream.
        stream: StreamId,
        /// The status, to be forwarded as it is: it keeps its mark.
        status: StatusField,
        /// The fields, checked by RFC 9113 section 8.
        fields: &'a HeaderList,
        /// No body follows.
        end_stream: bool,
    },
    /// Client: an informational (`1xx`) response head; the final one follows.
    Informational {
        /// The stream.
        stream: StreamId,
        /// The status, `100` to `199` (never `101`), with its mark.
        status: StatusField,
        /// The fields, `:status` first.
        fields: &'a HeaderList,
    },
}

// Every field is named, so that a new one is decided on here.
impl std::fmt::Debug for Event<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request {
                stream,
                request,
                priority,
                end_stream,
            } => f
                .debug_struct("Request")
                .field("stream", stream)
                .field("request", request)
                .field("priority", priority)
                .field("end_stream", end_stream)
                .finish(),
            Self::Priority { stream, priority } => f
                .debug_struct("Priority")
                .field("stream", stream)
                .field("priority", priority)
                .finish(),
            Self::Data {
                stream,
                data,
                end_stream,
            } => f
                .debug_struct("Data")
                .field("stream", stream)
                .field("data", &Hidden(data))
                .field("end_stream", end_stream)
                .finish(),
            Self::Trailers { stream, fields } => f
                .debug_struct("Trailers")
                .field("stream", stream)
                .field("fields", fields)
                .finish(),
            Self::Reset {
                stream,
                cause,
                unprocessed,
            } => f
                .debug_struct("Reset")
                .field("stream", stream)
                .field("cause", cause)
                .field("unprocessed", unprocessed)
                .finish(),
            Self::Rejected { stream, reason } => f
                .debug_struct("Rejected")
                .field("stream", stream)
                .field("reason", reason)
                .finish(),
            Self::Writable { stream } => {
                f.debug_struct("Writable").field("stream", stream).finish()
            }
            Self::GoAway { code } => f.debug_struct("GoAway").field("code", code).finish(),
            Self::ResetsSpent => f.write_str("ResetsSpent"),
            Self::Response {
                stream,
                status,
                fields,
                end_stream,
            } => f
                .debug_struct("Response")
                .field("stream", stream)
                .field("status", status)
                .field("fields", fields)
                .field("end_stream", end_stream)
                .finish(),
            Self::Informational {
                stream,
                status,
                fields,
            } => f
                .debug_struct("Informational")
                .field("stream", stream)
                .field("status", status)
                .field("fields", fields)
                .finish(),
        }
    }
}

/// A call the connection refused. Nothing was written.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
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
            Self::UnknownStream => "no such open stream",
            Self::OutOfOrder => "message parts out of order",
            Self::Ended => "the sending side already ended",
            Self::Status => "status not allowed in HTTP/2",
            Self::Field(_) => "field not allowed in HTTP/2",
            Self::Body => "body not allowed or of the wrong length",
            Self::Closed => "the connection is closed",
            Self::Busy => "the peer's stream limit is reached",
            Self::GoingAway => "the connection is going away",
        })
    }
}

impl std::error::Error for SendError {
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
    /// The peer sent `END_STREAM`.
    peer_ended: bool,
    /// This side sent `END_STREAM`.
    local_ended: bool,
    /// The request method on the wire.
    method: Kind,
    /// Request DATA limit until a successful CONNECT changes both directions.
    request_length: Option<u64>,
    /// None until the final response head has been sent or received.
    response: Option<ResponseFraming>,
    received: u64,
    sent: u64,
    /// Body bytes the peer may still send, and bytes handed out not yet
    /// released.
    recv_window: i64,
    held: u32,
    /// Bytes that arrive now are parked, and those that were and are still not
    /// released: the connection has them back already.
    parks: bool,
    parked: u32,
    unreleased: u32,
    send_window: i64,
    wants_write: bool,
    /// End offset of the latest local field section or DATA, including 1xx.
    ended_at: u64,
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

impl<S> Stream<S> {
    /// Up to `n` bytes that were handed out and are done with: how many of them
    /// were parked, and how many the connection has yet to get back.
    fn take(&mut self, n: usize) -> (u32, u32) {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let parked = n.min(self.parked);
        let held = (n - parked).min(self.held);
        self.parked -= parked;
        self.held -= held;
        (parked, held)
    }

    fn take_writable(&mut self) -> bool {
        !self.local_ended && self.send_window > 0 && std::mem::take(&mut self.wants_write)
    }

    fn data_length(&self, request: bool) -> Option<u64> {
        if request && self.response != Some(ResponseFraming::Tunnel) {
            self.request_length
        } else {
            self.response.and_then(ResponseFraming::data_length)
        }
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
/// The adaptive window's round-trip sample.
const BDP_PING: [u8; 8] = *b"straum\x00\x02";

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

    /// What one frame produced.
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
    input: Vec<u8>,
    start: usize,
    /// Bytes of the frame behind the last `Data` event, consumed on the
    /// next call.
    pending_consume: usize,
    out: Vec<u8>,
    /// The bytes that have left `out`, over the life of the connection.
    consumed: u64,
    /// Client: what is at the front of `out` and has to go out before a last
    /// `GOAWAY` can: the preface, or the rest of a frame or of a whole field block
    /// that has begun to.
    begun: usize,
    /// Where each answer still in `out` ends, counted like `consumed`.
    unread_answers: BTreeSet<u64>,
    decoder: Decoder,
    encoder: Encoder,
    list: HeaderList,
    block: Vec<u8>,
    // An outbound head can interleave with an inbound CONTINUATION chain.
    outbound: Vec<u8>,
    collecting: Option<Block>,
    synth: Vec<u8>,
    slots: Vec<FieldSpan>,
    limits: Limits,
    streams: BTreeMap<u32, Stream<R::StreamState>>,
    recent_resets: Ordered<Late>,
    /// Each stream can be reset here only once, so even the last stream ID
    /// cannot exhaust this sequence.
    reset_order: u64,
    /// Maximum number of recent resets to remember.
    late_cap: usize,
    /// The highest stream that had to make room for another one there.
    forgotten: u32,
    /// Server: the `DATA` that can still be on its way for streams beyond the
    /// final `GOAWAY`: what the connection window was when that went out.
    excluded_window: i64,
    /// The field blocks received whole, whatever became of them.
    field_blocks: u64,
    /// Server: these streams still count towards the cap.
    closing: Ordered<()>,
    last_peer_stream: u32,
    peer: SettingValues,
    settings_unacked: u32,
    recv_window: i64,
    unreleased: u32,
    send_window: i64,
    ledger: Ledger,
    /// The peer's latest `GOAWAY`.
    peer_goaway: Option<PeerGoAway>,
    /// The payload of the probe that waits for its ACK, and where it ends in all
    /// the bytes ever written.
    probe: Option<([u8; 8], u64)>,
    /// Where the `PING` of the shutdown ends, until it has its ACK.
    shutdown_ping: Option<u64>,
    /// Up to where the ACKs of the peer say that it has read.
    acknowledged: u64,
    /// The reset budget has run out, and no event has told of it.
    resets_spent: bool,
    /// Probes sent so far, each one's payload.
    probes: u64,
    events: VecDeque<Queued>,
    /// Shared capacity increased, so streams may have a pending write that
    /// can go on. Checked at delivery, since the caller can use the space or
    /// end a stream between polls.
    check_writable: bool,
    /// The last stream reported for that. The check starts after it, so that
    /// one that fills the space each time cannot keep the others waiting.
    last_writable: u32,
    error: Option<ConnError>,
    /// `PRIORITY_UPDATE`s for streams not yet opened (at most the stream
    /// cap of them).
    pending_priority: BTreeMap<u32, PriorityParams>,
    /// The client's next stream identifier (odd, from 1).
    next_stream: u32,
    /// The estimate behind the adaptive window, from the first `DATA` whose time
    /// is known.
    bdp: Option<bdp::Bdp>,
}

impl<R: Role> std::fmt::Debug for Connection<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("client", &R::CLIENT)
            .field("state", &self.state)
            .field("streams", &self.streams.len())
            .field("last_peer_stream", &self.last_peer_stream)
            .field("next_stream", &self.next_stream)
            .field("buffered", &self.input.len().saturating_sub(self.start))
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

/// An event that owns all it reports, so it can wait. One that lends a part
/// of the connection is a [`Step`] instead.
#[derive(Debug)]
enum Queued {
    Priority(StreamId, PriorityParams),
    Reset {
        stream: StreamId,
        cause: ResetCause,
        unprocessed: bool,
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
            Self::Priority(stream, priority) => Event::Priority { stream, priority },
            Self::Reset {
                stream,
                cause,
                unprocessed,
            } => Event::Reset {
                stream,
                cause,
                unprocessed,
            },
            Self::Rejected { stream, reason } => Event::Rejected { stream, reason },
            Self::GoAway(code) => Event::GoAway { code },
        }
    }
}

type Fail = ConnErrorKind;

/// The most debug data in a `GOAWAY`, which fits into a frame for any peer.
const MAX_DEBUG: usize = 1024;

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
            input: Vec::new(),
            start: 0,
            pending_consume: 0,
            out: Vec::new(),
            consumed: 0,
            begun: 0,
            unread_answers: BTreeSet::new(),
            // Both directions start at 4096. Even an increased limit
            // takes effect only on SETTINGS ACK (RFC 9113 section 4.3.1).
            decoder: Decoder::new(frame::INITIAL_HEADER_TABLE_SIZE as usize),
            encoder: Encoder::new(config.encoder_table_size as usize),
            list: HeaderList::new(config.get_max_header_list_size() as usize),
            block: Vec::new(),
            outbound: Vec::new(),
            collecting: None,
            synth: Vec::new(),
            slots: Vec::new(),
            limits: config
                .request_limits
                .with_max_body(crate::BodyLimit(u64::MAX)),
            streams: BTreeMap::new(),
            recent_resets: Ordered::new(),
            reset_order: 0,
            late_cap: (config.max_concurrent_streams as usize)
                .saturating_mul(2)
                .max(256),
            forgotten: 0,
            excluded_window: 0,
            field_blocks: 0,
            closing: Ordered::new(),
            last_peer_stream: 0,
            peer: SettingValues::default(),
            settings_unacked: 0,
            recv_window: i64::from(frame::INITIAL_WINDOW_SIZE),
            unreleased: 0,
            send_window: i64::from(frame::INITIAL_WINDOW_SIZE),
            ledger: Ledger::new(&config),
            peer_goaway: None,
            probe: None,
            shutdown_ping: None,
            acknowledged: 0,
            resets_spent: false,
            probes: 0,
            events: VecDeque::new(),
            check_writable: false,
            last_writable: 0,
            error: None,
            pending_priority: BTreeMap::new(),
            next_stream: 1,
            bdp: None,
        };
        conn.send_preface();
        conn.begun = conn.out.len();
        conn
    }

    fn send_preface(&mut self) {
        let c = self.config;
        let mut params = Vec::with_capacity(7);
        if R::CLIENT {
            // The client speaks first, and refuses server push.
            self.out.extend_from_slice(crate::H2_PREFACE);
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
        let result = frame::settings_frame(&params, frame::DEFAULT_MAX_FRAME_SIZE, &mut self.out);
        debug_assert!(result.is_ok(), "{result:?}");
        self.settings_unacked += 1;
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
        let window = window.min(MAX_WINDOW);
        if window > self.config.stream_window {
            let delta = i64::from(window - self.config.stream_window);
            self.config.stream_window = window;
            for s in self.streams.values_mut() {
                s.recv_window += delta;
            }
            // The value is within the setter's bounds.
            let result = frame::settings_frame(
                &[(SettingId::INITIAL_WINDOW_SIZE, window)],
                frame::DEFAULT_MAX_FRAME_SIZE,
                &mut self.out,
            );
            debug_assert!(result.is_ok(), "{result:?}");
            self.settings_unacked += 1;
        }
        if window > self.config.connection_window {
            let increment = window - self.config.connection_window;
            self.config.connection_window = window;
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
        self.apply_consume();
        if self.start > 0 {
            let _ = self.input.drain(..self.start);
            self.start = 0;
        }
        let cap = 2 * (frame::HEADER_LEN + self.config.max_frame_size as usize);
        let room = cap.saturating_sub(self.input.len());
        let n = room.min(bytes.len());
        self.input
            .extend_from_slice(bytes.get(..n).unwrap_or_default());
        n
    }

    /// The bytes waiting to be written to the socket.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        &self.out
    }

    /// Marks the first `n` bytes of [`output`](Self::output) as written. Call
    /// it before feeding what the peer sent after it read them. If the output
    /// was full, [`poll`](Self::poll) can have an [`Event::Writable`] now,
    /// without any new input.
    pub fn consume_output(&mut self, n: usize) {
        let full = !self.has_data_room();
        let n = n.min(self.out.len());
        if R::CLIENT {
            while self.begun < n {
                self.begun = self.unit_end(self.begun);
            }
            self.begun -= n;
        }
        let _ = self.out.drain(..n);
        if full {
            self.check_writable = true;
        }
        self.consumed += n as u64;
        let consumed = self.consumed;
        while self
            .unread_answers
            .first()
            .is_some_and(|&at| at <= consumed)
        {
            let _ = self.unread_answers.pop_first();
        }
        // A response can end before its request does, so streams can enter
        // this index in a different order from their ends in the output.
        while self.closing.pop_through(consumed).is_some() {}
    }

    /// Where the frame at `at` in the output ends, with the rest of its field
    /// block: no other frame may come in between.
    fn unit_end(&self, mut at: usize) -> usize {
        // The output is only ever added to by whole frames.
        while let Some(header) = self.out.get(at..).and_then(FrameHeader::parse) {
            at += frame::HEADER_LEN + header.len as usize;
            let fields = matches!(header.kind, FrameType::HEADERS | FrameType::CONTINUATION);
            if !fields || header.flags & flags::END_HEADERS != 0 {
                return at.min(self.out.len());
            }
        }
        self.out.len()
    }

    /// Where the output ends, in all the bytes ever written.
    fn written(&self) -> u64 {
        self.consumed + self.out.len() as u64
    }

    fn has_data_room(&self) -> bool {
        (self.config.max_output as usize).saturating_sub(self.out.len()) > frame::HEADER_LEN
    }

    fn next_writable(&mut self) -> Option<StreamId> {
        if !self.check_writable {
            return None;
        }
        let ready = |(&id, s): (&u32, &mut Stream<R::StreamState>)| s.take_writable().then_some(id);
        let last = self.last_writable;
        let mut next = None;
        if self.send_window > 0 && self.has_data_room() {
            next = self
                .streams
                .range_mut(last.saturating_add(1)..)
                .find_map(ready);
            if next.is_none() {
                next = self.streams.range_mut(..=last).find_map(ready);
            }
        }
        // Each stream reported stops waiting, so the check comes to an end.
        self.check_writable = next.is_some();
        self.last_writable = next.unwrap_or(last);
        next.map(StreamId::masked)
    }

    /// Lets go of every buffer that holds nothing and has room for more than
    /// `retained_bytes`, for a connection that is quiet. The decoded field
    /// section goes if its limit
    /// ([`max_header_list_size`](Config::try_max_header_list_size)) is over that.
    /// The HPACK tables stay: the peer mirrors them.
    pub fn shrink_idle_above(&mut self, retained_bytes: usize) {
        self.apply_consume();
        if self.start >= self.input.len() {
            self.input.clear();
            self.start = 0;
        }
        if self.collecting.is_none() {
            self.block.clear();
        }
        self.outbound.clear();
        self.synth.clear();
        self.slots.clear();
        if self.slots.capacity() * size_of::<FieldSpan>() > retained_bytes {
            self.slots.shrink_to_fit();
        }
        let section = self.config.get_max_header_list_size() as usize;
        if section > retained_bytes {
            self.list = HeaderList::new(section);
        }
        self.recent_resets.shrink_idle();
        self.closing.shrink_idle();
        self.decoder.shrink_idle_above(retained_bytes);
        for buffer in [
            &mut self.input,
            &mut self.out,
            &mut self.block,
            &mut self.outbound,
            &mut self.synth,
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
    /// false past its deadline.
    #[must_use]
    pub const fn settings_acked(&self) -> bool {
        self.settings_unacked == 0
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
        if self.probe.is_some() {
            return Probe::Outstanding;
        }
        // The top byte stays zero, which none of this connection's other
        // pings has: an ACK always finds the ping it answers.
        self.probes = (self.probes + 1) & (u64::MAX >> 8);
        let payload = self.probes.to_be_bytes();
        self.write_frame(&Frame::Ping {
            ack: false,
            payload,
        });
        self.probe = Some((payload, self.written()));
        Probe::Queued
    }

    /// Whether the outstanding probe still needs its matching ACK.
    pub fn awaiting_ping(&self) -> bool {
        self.probe.is_some()
    }

    /// Where the [`output`](Self::output) ends, counted in all the bytes that ever
    /// were in it. See [`acknowledged`](Self::acknowledged). Only a client that fails
    /// takes some of them back.
    #[must_use]
    pub fn output_end(&self) -> u64 {
        self.written()
    }

    /// Up to where the peer has read the output, counted as in
    /// [`output_end`](Self::output_end), going by the ACK of each
    /// [`ping`](Self::ping) and that of the `PING` of a
    /// [`shutdown`](Self::shutdown). It never goes back.
    #[must_use]
    pub const fn acknowledged(&self) -> u64 {
        self.acknowledged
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
    /// connection windows grow toward the measured
    /// bandwidth-delay product, as hyper does: a single
    /// stream's throughput is otherwise capped at window / round trip, so
    /// 64 KiB over 100 ms is 640 KB/s. While body bytes arrive, a `PING`
    /// measures the round trip; a sample matching or exceeding the
    /// peak bandwidth and reaching 2/3 of the smaller window grows each
    /// window toward twice the sample size, by a new
    /// `SETTINGS_INITIAL_WINDOW_SIZE` and a
    /// connection `WINDOW_UPDATE`, up to 16 MiB. Samples go on as long as
    /// bytes do, further apart once the estimate holds still. Memory: what the
    /// application leaves unreleased, up to the grown window per stream.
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
        self.apply_consume();
        loop {
            // Before what became of the stream: whoever hears of that can want to
            // open another one.
            if std::mem::take(&mut self.resets_spent) {
                return Ok(Some(Event::ResetsSpent));
            }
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
            // A step that lends a part of the connection returns it now. It
            // is the only event there is: the queue was empty before the
            // step, and such a step queues nothing.
            debug_assert!(matches!(step, Step::Nothing) || self.events.is_empty());
            match step {
                Step::Data {
                    stream,
                    at,
                    len,
                    end_stream,
                } => {
                    let data = self.input.get(at..at + len).unwrap_or_default();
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
                    let request = request.map(|(head, scheme)| ReceivedRequest {
                        head,
                        fields: &self.list,
                        scheme,
                    });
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

    fn apply_consume(&mut self) {
        self.start += std::mem::take(&mut self.pending_consume);
    }

    /// Ends the connection with `kind`: a `GOAWAY` goes out and every later
    /// call reports the error.
    ///
    /// What a client has in its output is requests, of which nobody will read the
    /// answers. Those that have not begun to go out do not, so their callers can
    /// safely send them elsewhere. A server has answers there that are waited for.
    fn fail(&mut self, kind: ConnErrorKind, debug: &str) -> ConnError {
        let error = ConnError::new(kind);
        if self.state != State::Closed {
            if R::CLIENT {
                self.out.truncate(self.begun);
            }
            // Streams that came after the final GOAWAY of a shutdown were left
            // out by it. The peer may have sent them again elsewhere, so no
            // later one takes them back (RFC 9113 section 6.8).
            let last = match self.state {
                State::Draining { last: Some(last) } => last,
                _ => self.last_peer_stream,
            };
            self.write_frame(&Frame::GoAway {
                last_stream: StreamId::masked(last),
                code: error.code(),
                debug: debug
                    .as_bytes()
                    .get(..MAX_DEBUG)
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
        self.shutdown_ping = Some(self.written());
        self.state = State::Draining { last: None };
    }

    /// Takes no stream after those there are, for good, and tells the peer which
    /// was the last. Only once.
    fn cut_off(&mut self, debug: &str) {
        let last = if R::CLIENT { 0 } else { self.last_peer_stream };
        self.excluded_window = self.recv_window;
        self.state = State::Draining { last: Some(last) };
        self.write_frame(&Frame::GoAway {
            last_stream: StreamId::masked(last),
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
            self.resets_spent = true;
        }
        Paid::by(Bound::Stream)
    }

    /// RFC 9113 section 6.8. Still account for DATA and decode HPACK on
    /// streams beyond the server's final GOAWAY, including their trailers.
    fn excluded(&self, stream: StreamId) -> bool {
        !R::CLIENT
            && matches!(self.state, State::Draining { last: Some(last) } if stream.value() > last)
    }

    /// Whether `id` names a stream that was never opened. Only a server could
    /// open an even one, by a push, and here none does: the client refuses
    /// it, and this server never pushes.
    fn is_idle(&self, id: u32) -> bool {
        id.is_multiple_of(2)
            || if R::CLIENT {
                id >= self.next_stream
            } else {
                id > self.last_peer_stream
            }
    }

    fn write_frame(&mut self, f: &Frame<'_>) {
        // Every frame written here is well formed and under the peer's
        // maximum (16,384 at least). Dropping a frame would desynchronize state.
        let result = frame::encode(f, self.peer.max_frame_size, &mut self.out);
        debug_assert!(result.is_ok(), "{result:?}");
    }

    /// An answer to the peer (an acknowledgment or a reset), counted
    /// against the unread-answer budget.
    fn answer(&mut self, f: &Frame<'_>) -> Result<(), Fail> {
        self.write_frame(f);
        self.count_answer(self.written())
    }

    /// Resets can charge earlier responses in any order. Each answer ends
    /// at a distinct frame boundary, and may already have left the output.
    fn count_answer(&mut self, at: u64) -> Result<(), Fail> {
        if at <= self.consumed {
            return Ok(());
        }
        let _ = self.unread_answers.insert(at);
        self.check_backlog()
    }

    fn check_backlog(&self) -> Result<(), Fail> {
        if self.unread_answers.len() > self.config.unread_limit() as usize {
            return Err(ConnErrorKind::OutputBacklog);
        }
        Ok(())
    }

    /// A window update answers `DATA`, so it counts as well. The application
    /// can release the bytes at any time, so the next `DATA` or the next answer
    /// finds a full budget. A peer that sends only what its windows allow has
    /// read the updates before it gets there.
    fn write_window_update(&mut self, stream: StreamId, increment: u32) {
        self.write_frame(&Frame::WindowUpdate { stream, increment });
        let _ = self.unread_answers.insert(self.written());
    }

    /// Remembers a stream this side gave up, for what the peer can still send
    /// before it learns of that.
    fn remember(&mut self, stream: StreamId, s: &Stream<R::StreamState>) {
        let answered = s.response.is_some();
        self.remember_late(Late {
            id: stream.value(),
            window: s.recv_window,
            sections: R::sections_due(&s.role, answered, self.config.max_interim),
            ended: s.peer_ended,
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
        self.late_cap = self.late_cap.max(open.saturating_mul(2));
        if self.recent_resets.len() >= self.late_cap
            && let Some(id) = self.recent_resets.pop_through(u64::MAX)
        {
            self.forgotten = self.forgotten.max(id);
        }
        self.reset_order += 1;
        self.recent_resets.insert(late.id, self.reset_order, late);
    }

    /// Client: whether this side may have reset stream `id`, which is closed,
    /// and forgotten that. It can open and give up any number of streams while
    /// the server's frames for them are on their way.
    fn maybe_forgotten(&self, id: u32) -> bool {
        R::CLIENT && id <= self.forgotten
    }

    fn recently_reset(&self, id: u32) -> bool {
        self.recent_resets.contains(id)
    }

    /// `DATA` on a stream that is not open. What the peer sent before it read
    /// that this side gave the stream up is not its fault, and a large window
    /// can hold more frames of it than there is credit for.
    fn late_data(&mut self, stream: StreamId, flow: i64, end: bool) -> Result<Paid, Fail> {
        if self.excluded(stream) {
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
        if self.is_idle(id) {
            return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                kind: frame::FrameType::DATA,
                stream,
            }));
        }
        if self.maybe_forgotten(id) {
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
        self.give_up(stream, error.code(), Some(error), ended)
    }

    /// Without a `cause` there is no event: the rejection had its own.
    fn give_up(
        &mut self,
        stream: StreamId,
        code: ErrorCode,
        cause: Option<StreamError>,
        ended: bool,
    ) -> Handled {
        let paid = self.charge_reset(stream);
        self.answer(&Frame::RstStream { stream, code })?;
        if let Some(mut s) = self.streams.remove(&stream.value()) {
            s.peer_ended |= ended;
            self.remember(stream, &s);
            self.release_connection(s.held);
            if let Some(error) = cause {
                self.events.push_back(Queued::Reset {
                    stream,
                    cause: ResetCause::Local(error),
                    unprocessed: false,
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
            let have = self.input.get(self.start..).unwrap_or_default();
            return match crate::is_h2_preface(have) {
                None => Ok(None),
                Some(false) => Err(ConnErrorKind::Preface),
                Some(true) => {
                    self.start += crate::H2_PREFACE.len();
                    self.preface = Preface::FirstSettings;
                    Ok(Some(Step::Nothing))
                }
            };
        }
        // The frame borrows the input while the handler changes the rest of
        // the connection; the handler never touches the input itself.
        let input = std::mem::take(&mut self.input);
        let result = self.frame_step(&input, now);
        self.input = input;
        result
    }

    fn frame_step(&mut self, input: &[u8], now: Option<Instant>) -> Result<Option<Step>, Fail> {
        let rest = input.get(self.start..).unwrap_or_default();
        let (frame, len) = match frame::decode(rest, self.config.max_frame_size) {
            Ok(Decoded::Incomplete { .. }) => return Ok(None),
            Ok(Decoded::Frame { frame, len }) => (frame, len),
            Ok(Decoded::StreamError { stream, error, len }) => {
                if self.preface == Preface::FirstSettings {
                    return Err(ConnErrorKind::Protocol(Violation::SettingsFirst));
                }
                if self.collecting.is_some() {
                    return Err(ConnErrorKind::Protocol(Violation::ContinuationExpected));
                }
                self.start += len;
                let (step, _paid) = self.stream_error(stream, error)?;
                return Ok(Some(step));
            }
            Err(e) => return Err(ConnErrorKind::Frame(e)),
        };
        let at = self.start;
        let (step, _paid) = self.handle(frame, at, now)?;
        if matches!(step, Step::Data { .. }) {
            self.pending_consume = len;
        } else {
            self.start += len;
        }
        Ok(Some(step))
    }

    /// A frame that breaks a rule of its stream only.
    fn stream_error(&mut self, stream: StreamId, error: FrameError) -> Handled {
        if !self.excluded(stream) {
            if self.is_idle(stream.value()) {
                // PRIORITY can name an idle stream, but RST_STREAM must
                // not (RFC 9113 section 6.4), so a bad one cannot be
                // answered on its stream.
                return Err(if error == FrameError::ZeroIncrement {
                    ConnErrorKind::Protocol(Violation::IdleStream {
                        kind: frame::FrameType::WINDOW_UPDATE,
                        stream,
                    })
                } else {
                    ConnErrorKind::Frame(error)
                });
            }
            if self.streams.contains_key(&stream.value()) {
                return self.reset_for_peer(stream, StreamError::Frame(error), false);
            }
        }
        // Closed: there is nothing left to reset. Such a frame costs no more
        // than any other for a closed stream.
        Ok((Step::Nothing, self.ledger.control()?))
    }

    /// What a frame costs is paid before anything goes out for it.
    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, f: Frame<'_>, at: usize, now: Option<Instant>) -> Handled {
        let first = self.preface == Preface::FirstSettings;
        if first {
            match f {
                Frame::Settings(s) if !s.is_ack() => self.preface = Preface::Complete,
                _ => return Err(ConnErrorKind::Protocol(Violation::SettingsFirst)),
            }
        }
        if let Some(b) = &self.collecting {
            match f {
                Frame::Continuation { stream, .. } if stream == b.stream => {}
                _ => return Err(ConnErrorKind::Protocol(Violation::ContinuationExpected)),
            }
        }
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
                let early = R::CLIENT && s.response.is_none();
                if s.peer_ended || early {
                    let error = if s.peer_ended {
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
                s.received += data.len() as u64;
                s.peer_ended = end_stream;
                let length_ok = match s.data_length(!R::CLIENT) {
                    Some(cl) => s.received <= cl && (!end_stream || s.received == cl),
                    None => true,
                };
                if !length_ok {
                    let handled =
                        self.reset_for_peer(stream, StreamError::BodyLength, end_stream)?;
                    self.release_connection(size);
                    return Ok(handled);
                }
                let paid = if !data.is_empty() {
                    self.ledger.work()
                } else if end_stream {
                    Paid::by(Bound::Stream)
                } else {
                    self.ledger.control()?
                };
                let data_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let parked = if s.parks {
                    s.parked = s.parked.saturating_add(data_len);
                    data_len
                } else {
                    s.held = s.held.saturating_add(data_len);
                    0
                };
                // Padding is never handed out, so it goes back at once. Even
                // without any, this frame may have used up what the peer had
                // left, so that it needs the credit released before.
                self.stream_released(stream, pad);
                self.release_connection(pad + parked);
                if data.is_empty() && !end_stream {
                    return Ok((Step::Nothing, paid));
                }
                let window = self.config.stream_window.min(self.config.connection_window);
                if self.state == State::Open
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
                self.block.clear();
                self.append_block(fragment)?;
                if end_headers {
                    self.field_block(stream, end_stream)
                } else {
                    self.collecting = Some(Block {
                        stream,
                        end_stream,
                        continuations: 0,
                    });
                    Ok((Step::Nothing, Paid::by(Bound::Block)))
                }
            }
            Frame::Continuation {
                end_headers,
                fragment,
                ..
            } => {
                let Some(b) = self.collecting.as_mut() else {
                    return Err(ConnErrorKind::Protocol(Violation::UnexpectedContinuation));
                };
                if b.continuations >= self.config.get_max_continuations() {
                    return Err(ConnErrorKind::ContinuationFlood);
                }
                b.continuations += 1;
                let (stream, end_stream) = (b.stream, b.end_stream);
                self.append_block(fragment)?;
                if end_headers {
                    self.collecting = None;
                    self.field_block(stream, end_stream)
                } else {
                    Ok((Step::Nothing, Paid::by(Bound::Block)))
                }
            }
            Frame::PriorityUpdate { prioritized, field } => {
                R::priority_update(self, prioritized, field)
            }
            Frame::Priority { .. } | Frame::Unknown { .. } => {
                Ok((Step::Nothing, self.ledger.control()?))
            }
            Frame::RstStream { stream, code } => {
                if self.excluded(stream) {
                    return Ok((Step::Nothing, self.ledger.control()?));
                }
                if self.is_idle(stream.value()) {
                    return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                        kind: frame::FrameType::RST_STREAM,
                        stream,
                    }));
                }
                let paid = match self.streams.get(&stream.value()) {
                    None => self.late_reset(stream)?,
                    // A client paid for the stream with a request of its own, and
                    // the server is done with a request that it has answered.
                    Some(s) if R::CLIENT || s.local_ended => Paid::by(Bound::Stream),
                    Some(_) => self.charge_reset(stream),
                };
                let Some(s) = self.streams.remove(&stream.value()) else {
                    return Ok((Step::Nothing, paid));
                };
                if !R::CLIENT {
                    // Part of the response may still wait in the
                    // output, where no slot stands for it any more.
                    self.count_answer(s.ended_at)?;
                }
                // Body bytes the application still held go back to
                // the connection window.
                self.release_connection(s.held);
                self.events.push_back(Queued::Reset {
                    stream,
                    cause: ResetCause::Peer(code),
                    unprocessed: code == ErrorCode::REFUSED_STREAM
                        && s.response.is_none()
                        && R::untouched(&s.role),
                });
                Ok((Step::Nothing, paid))
            }
            Frame::Settings(s) => {
                if s.is_ack() {
                    if self.settings_unacked == 0 {
                        return Err(ConnErrorKind::Protocol(Violation::UnsolicitedSettingsAck));
                    }
                    self.settings_unacked -= 1;
                    self.decoder
                        .set_max_size(self.config.header_table_size as usize);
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
                    self.peer.set(id, value);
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
                    if let Some((_, at)) = self.probe.take_if(|(sent, _)| *sent == payload) {
                        self.acknowledged = self.acknowledged.max(at);
                        return Ok((Step::Nothing, Paid::by(Bound::Once)));
                    }
                    // Our own sample's answer, at most one per one sent.
                    if payload == BDP_PING
                        && let Some(b) = &mut self.bdp
                        && b.sampling()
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
                    if payload == SHUTDOWN_PING
                        && let Some(at) = self.shutdown_ping.take()
                    {
                        self.acknowledged = self.acknowledged.max(at);
                        // The reset budget can have run out in between.
                        if !self.is_cut_off() {
                            self.cut_off("");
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
                    let left_out: Vec<u32> = self
                        .streams
                        .range(last_stream.value().saturating_add(1)..)
                        .map(|(id, _)| *id)
                        .collect();
                    for id in left_out {
                        if let Some(s) = self.streams.remove(&id) {
                            // A server that had begun to answer it may go on.
                            self.remember(StreamId::masked(id), &s);
                            self.release_connection(s.held);
                            self.events.push_back(Queued::Reset {
                                stream: StreamId::masked(id),
                                cause: ResetCause::GoAway { code, last_stream },
                                unprocessed: s.response.is_none() && R::untouched(&s.role),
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
                if self.excluded(stream) {
                    // This side never sent anything there.
                    return Ok((Step::Nothing, self.ledger.control()?));
                }
                if self.is_idle(stream.value()) {
                    return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                        kind: frame::FrameType::WINDOW_UPDATE,
                        stream,
                    }));
                }
                let room = self.has_data_room();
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
                if room && self.send_window > 0 && s.take_writable() {
                    return Ok((Step::Writable(stream), paid));
                }
                Ok((Step::Nothing, paid))
            }
        }
    }

    fn append_block(&mut self, fragment: &[u8]) -> Result<(), Fail> {
        if self.block.len() + fragment.len() > self.config.get_max_header_block() as usize {
            return Err(ConnErrorKind::HeaderBlockTooLarge);
        }
        self.block.extend_from_slice(fragment);
        Ok(())
    }

    /// A complete field block: a new request, or trailers.
    fn field_block(&mut self, stream: StreamId, end_stream: bool) -> Handled {
        self.field_blocks = self.field_blocks.wrapping_add(1);
        // Decode first, whatever happens to the stream: the HPACK table must
        // stay in step with the peer's.
        self.list
            .set_budget(self.config.get_max_header_list_size() as usize);
        let block = std::mem::take(&mut self.block);
        let decoded = self.decoder.decode(&block, &mut self.list);
        self.block = block;
        decoded.map_err(ConnErrorKind::Hpack)?;
        if self.excluded(stream) {
            return Ok((Step::Nothing, self.ledger.control()?));
        }
        // RFC 9113 section 8.5 forbids HEADERS on a connected stream.
        // As with any stream error, decode the entire block before resetting.
        // After the peer's END_STREAM they are refused as on any stream.
        if self
            .streams
            .get(&stream.value())
            .is_some_and(|s| !s.peer_ended && s.response == Some(ResponseFraming::Tunnel))
        {
            if R::CLIENT {
                self.events.push_back(Queued::Rejected {
                    stream,
                    reason: Rejection::Malformed(Malformed::TunnelHeaders),
                });
            }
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
            s.peer_ended = true;
        }
        if R::CLIENT {
            self.ledger.completed();
        }
        self.close_if_done(stream);
    }

    fn mark_stream_output(&mut self, stream: StreamId) {
        let at = self.written();
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.ended_at = at;
        }
    }

    /// This side ended the stream, with the last frame in the output.
    fn end_local(&mut self, stream: StreamId) {
        let mut charged = false;
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.local_ended = true;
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
            .is_some_and(|s| s.peer_ended && s.local_ended)
            && let Some(s) = self.streams.remove(&stream.value())
        {
            self.release_connection(s.held);
            self.hold_slot(stream, s.ended_at);
        }
    }

    /// The peer counts a stream as open until it reads the frame that ends
    /// it, here at `at`. A client that keeps to the cap never notices that
    /// this side counts it too.
    fn hold_slot(&mut self, stream: StreamId, at: u64) {
        if !R::CLIENT && at > self.consumed {
            self.closing.insert(stream.value(), at, ());
        }
    }

    /// Bytes of the connection's window given back. See [`credit_is_due`].
    fn release_connection(&mut self, n: u32) {
        self.unreleased = self.unreleased.saturating_add(n);
        if credit_is_due(
            self.unreleased,
            self.config.connection_window,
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
        let window = self.config.stream_window;
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return;
        };
        s.unreleased = s.unreleased.saturating_add(n);
        if credit_is_due(s.unreleased, window, s.recv_window)
            && !s.peer_ended
            && self.state != State::Closed
        {
            let inc = std::mem::take(&mut s.unreleased);
            s.recv_window += i64::from(inc);
            self.write_window_update(stream, inc);
        }
    }

    /// Gives `n` bytes handed out in [`Event::Data`] back
    /// to the peer's windows: the application has dealt with them. A window
    /// update goes out once half a window is released, or as much as the peer
    /// has left of it. More than the stream
    /// holds is capped; a stream that has ended already gave its bytes back.
    pub fn release(&mut self, stream: StreamId, n: usize) {
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return;
        };
        let (parked, held) = s.take(n);
        self.stream_released(stream, parked + held);
        self.release_connection(held);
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
        s.parks = on;
        if on {
            let held = std::mem::take(&mut s.held);
            s.parked += held;
            self.release_connection(held);
        }
    }

    /// Gives `n` bytes handed out in [`Event::Data`] back to the peer's
    /// connection window alone, for an application that has let go of the
    /// body: the other streams have the room, and this one gets no more than
    /// is left of its own. Capped as in [`release`](Self::release).
    pub fn discard(&mut self, stream: StreamId, n: usize) {
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return;
        };
        let (_, held) = s.take(n);
        self.release_connection(held);
    }

    /// How many body bytes the peer takes now on this stream, by the stream's
    /// own window. Zero once this side has ended or the stream is absent. The
    /// [connection's](Self::connection_send_window) counts as well.
    #[must_use]
    pub fn stream_send_window(&self, stream: StreamId) -> usize {
        let window = self
            .streams
            .get(&stream.value())
            .filter(|s| !s.local_ended)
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
        let block = self.field_blocks;
        // Whatever frame comes next, the block is that of its first stream.
        if let Some(begun) = &self.collecting {
            let stream = Some(begun.stream);
            return Some(Receiving::Fields { block, stream });
        }
        let input = self.input.get(self.start + self.pending_consume..)?;
        let stream = FrameHeader::parse(input).map(|header| header.stream);
        let kind = *input.get(FrameHeader::TYPE_OFFSET)?;
        if kind == FrameType::HEADERS.value() {
            Some(Receiving::Fields { block, stream })
        } else if kind == FrameType::DATA.value() {
            stream.map(|stream| Receiving::Data { stream })
        } else {
            None
        }
    }

    /// Encodes and writes a field section, the one way any goes out.
    /// Returns whether it ended the stream.
    fn write_section(&mut self, stream: StreamId, section: Section<'_>) -> bool {
        let end_stream = section.end_stream();
        let mut block = std::mem::take(&mut self.outbound);
        block.clear();
        section.encode(&mut self.encoder, &mut block);
        self.write_block(stream, &block, end_stream);
        self.mark_stream_output(stream);
        self.outbound = block;
        end_stream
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
    /// buffer have room. `end_stream` takes effect once every byte is taken.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written.
    pub fn send_data(
        &mut self,
        stream: StreamId,
        data: &[u8],
        end_stream: bool,
    ) -> Result<usize, SendError> {
        if self.state == State::Closed {
            return Err(SendError::Closed);
        }
        let max_frame = self.peer.max_frame_size as usize;
        // Each complete frame and the last partial one need their own header.
        let room = (self.config.max_output as usize).saturating_sub(self.out.len());
        let full = max_frame + frame::HEADER_LEN;
        let payload = (room / full) * max_frame + (room % full).saturating_sub(frame::HEADER_LEN);
        let conn_window = usize::try_from(self.send_window.max(0)).unwrap_or(0);
        let s = self
            .streams
            .get_mut(&stream.value())
            .ok_or(SendError::UnknownStream)?;
        if !R::CLIENT && s.response.is_none() {
            return Err(SendError::OutOfOrder);
        }
        if s.local_ended {
            return Err(SendError::Ended);
        }
        if let Some(len) = s.data_length(R::CLIENT) {
            let total = s.sent + data.len() as u64;
            if total > len || (end_stream && total != len) {
                return Err(SendError::Body);
            }
        }
        let window = usize::try_from(s.send_window.max(0)).unwrap_or(0);
        let n = data.len().min(window).min(conn_window).min(payload);
        let all = n == data.len();
        let taken = data.get(..n).unwrap_or_default();
        let debit = i64::try_from(n).map_err(|_| SendError::Body)?;
        s.send_window -= debit;
        s.sent += n as u64;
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
        Ok(n)
    }

    /// Ends this side of a stream with trailers. A tunnel can only end
    /// with DATA, and so can a client's `CONNECT` that has no final response:
    /// the one that makes it a tunnel can be on its way. Names are lowercased, and
    /// [`HeaderField::sensitive`] forces never-indexed HPACK encoding.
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
        if !R::CLIENT && s.response.is_none() {
            return Err(SendError::OutOfOrder);
        }
        if s.local_ended {
            return Err(SendError::Ended);
        }
        let pending = R::CLIENT && s.method == Kind::Connect && s.response.is_none();
        if pending || s.response == Some(ResponseFraming::Tunnel) {
            return Err(SendError::OutOfOrder);
        }
        if s.data_length(R::CLIENT).is_some_and(|len| len != s.sent) {
            return Err(SendError::Body);
        }
        let section = Section::trailers(fields)?;
        let _ = self.write_section(stream, section);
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
            self.release_connection(s.held);
        }
    }
}
