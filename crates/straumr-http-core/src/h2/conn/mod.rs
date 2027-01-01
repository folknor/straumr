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
//! A [`ReceivedRequest`] carries an [`OwnedRequestHead`] sharing the
//! decoded storage, plus scheme, protocol and the original indexing marks.
//! Both versions expose [`crate::RequestMessage`] and [`crate::ResponseMessage`].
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
//! use straumr_http_core::h2::conn::{AfterHeaders, Config, DataOffer, Event, ResponsePlan, ServerConn};
//! use straumr_http_core::h2::frame::{self, Frame, StreamId};
//! use straumr_http_core::{HeaderField,h2::hpack::{Encoder}};
//!
//! // What a client sends: the preface, its SETTINGS, and one request.
//! let mut wire = straumr_http_core::H2_PREFACE.to_vec();
//! frame::settings_frame(&[], 16_384, &mut wire)?;
//! let mut block = Vec::new();
//! Encoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL).encode(
//!     &[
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
//!     if let Event::Request { reply_to, request, .. } = event {
//!         let stream = reply_to.stream();
//!         let request = match request {
//!             Ok(request) => request,
//!             Err(oversized) => {
//!                 conn.send_headers(stream, oversized.over().status().as_status(), &[], AfterHeaders::End)?;
//!                 continue;
//!             }
//!         };
//!         assert_eq!(request.head().view().path(), "/hello");
//!         let fields = [HeaderField::new(b"content-type", b"text/plain")];
//!         if conn.send_headers(stream, straumr_http_core::status::OK, &fields, AfterHeaders::More)? == ResponsePlan::Body {
//!             conn.send_data(stream, DataOffer::End(b"hi"))?;
//!         }
//!         served += 1;
//!     }
//! }
//! assert_eq!(served, 1);
//! let out = conn.output().to_vec(); // write this to the socket
//! conn.consume_output(out.len())?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod bdp;
mod budget;
mod client;
mod server;
pub use client::{RequestMarks, RequestParts, RequestTarget};
use event::Step;
mod exchange;
mod receive;
mod send;
use exchange::{Body, Direction, Stream, if_over, open_stream};
pub use server::{OversizedHead, Protocol, ReceivedRequest, RequestForm, ResponsePlan};
mod buffers;
mod output;
pub use output::RequestOutput;
mod error;
mod event;
mod fields;
mod forward_http1;
mod ordered;
use buffers::{Assembler, Input, OutputQueue};

mod retired;
use retired::OnStream;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct ClientId(StreamId);
impl ClientId {
    const FIRST: Self = Self(StreamId::new(1).unwrap());
    fn checked(stream: StreamId) -> Self {
        assert!(stream.is_client_initiated());
        Self(stream)
    }
    /// None for an ID that no stream here can have. A peer can send any.
    fn new(stream: StreamId) -> Option<Self> {
        stream.is_client_initiated().then_some(Self(stream))
    }
    fn wire(self) -> StreamId {
        self.0
    }
    fn next(self) -> Option<Self> {
        StreamId::new(self.0.value() + 2).map(Self::checked)
    }
}
impl std::borrow::Borrow<StreamId> for ClientId {
    fn borrow(&self) -> &StreamId {
        &self.0
    }
}
mod outgoing;
mod priority;
mod response;
pub use response::ReplyHead;
/// A stream and the method it actually received, including extended CONNECT.
/// Only an oversized request can have an unknown method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyTo {
    stream: StreamId,
    method: Option<Kind>,
}
impl ReplyTo {
    #[must_use]
    pub const fn stream(self) -> StreamId {
        self.stream
    }
}

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{
    frame::{FrameSize, Parameter, WindowSize},
    hpack::TableSize,
};
use crate::Scheme;
use crate::{
    HttpRule, InvalidLimit, Limits, Method, OverLimit, OwnedRequestHead, Setting, method::Kind,
    redact::Hidden,
};
use budget::{Bound, Ledger, Paid};
pub use error::{
    ConnError, ConnErrorKind, ConnectionBudget, Malformed, PeerGoAway, Rejection, StreamError,
    Violation,
};
pub use event::{Event, ResetCause};
use fields::ResponseFraming;
pub use fields::StatusField;
#[cfg(test)]
use frame::{MAX_WINDOW, SettingId};
use ordered::Ordered;
use outgoing::Section;
pub use priority::{PriorityParams, Urgency};

use crate::h2::error::{ErrorCode, FrameError};
use crate::h2::frame::{
    self, Decoded, FlowTarget, Frame, FrameHeader, FrameType, Increment, SettingValues, StreamId,
};
use crate::h2::tuning;
use crate::{
    HeaderField,
    h2::hpack::{CompleteSection, Decoder, Encoder, HeaderList},
};

mod config;
pub use config::{ClientConfig, ClientOptions, Config, ServerConfig, ServerOptions};
mod window;
use window::{ReceiveWindow, SendWindow};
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
// Local settings have no single activation point. The decoded list budget
// applies from construction, the decoder table limit changes on SETTINGS
// acknowledgement, and adaptive receive windows can grow again thereafter.
// SettingValues describes the peer, not any one of these local states.
struct Windows {
    stream_window: WindowSize,
    connection_window: WindowSize,
}

impl Windows {
    fn minimum(&self) -> u32 {
        self.stream_window.min(self.connection_window).value()
    }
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

/// A byte position in one connection's output. Compare only positions
/// obtained from the same connection. The default is before its first byte.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutputEnd(u64);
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
pub enum SendProgress {
    /// This many bytes were accepted. Wait for [`Event::Writable`] to offer the rest.
    Partial(usize),
    /// All bytes were accepted. The sender can offer more.
    Taken(usize),
    /// All bytes were accepted and the sender ended the stream.
    Ended(usize),
}
impl SendProgress {
    #[must_use]
    pub const fn accepted(self) -> usize {
        match self {
            Self::Partial(n) | Self::Taken(n) | Self::Ended(n) => n,
        }
    }
}
/// Whether the sender will continue after this field section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterHeaders {
    More,
    End,
}
/// A call the connection refused. Nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// The outgoing field list, including pseudo-fields and HPACK per-field
    /// overhead, exceeds the local section limit.
    SectionTooLarge {
        limit: usize,
    },
    /// Drain output before attempting another field section. [`Event::Writable`]
    /// signals when the section can be retried.
    OutputFull,
    /// No open stream with this identifier (never opened, reset, or done).
    UnknownStream,
    ResponseDue,
    AlreadyAnswered,
    TunnelTrailers,
    /// The local sending side already ended.
    Ended,
    Upgrade,
    InterimEnd,
    WrongRequest,
    RefusalRequired,
    /// Invalid pseudo-field or combination of controls.
    Control(Malformed),
    /// Index among regular fields in the caller's section.
    Field(crate::FieldPosition, Malformed),
    BodyForbidden,
    ContinueNeedsBody,
    UnknownMethodBody,
    /// The offer exceeds the remaining content length.
    LengthExceeded,
    /// The declared length requires more content.
    PrematureEnd,
    /// [`end_exchange`](ServerConn::end_exchange) before the end of the response.
    Unfinished,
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
            Self::ResponseDue => "response headers are still due",
            Self::AlreadyAnswered => "a final response has already been sent",
            Self::TunnelTrailers => "a tunnel cannot carry trailers",
            Self::Ended => "the sending side already ended",
            Self::Upgrade => "HTTP/2 forbids status 101",
            Self::InterimEnd => "an informational response cannot end the stream",
            Self::WrongRequest => "the response was prepared for another request",
            Self::RefusalRequired => "an oversized request requires an error status",
            Self::Field(at, _) => {
                return write!(f, "{:?} field {} was refused", at.section, at.index);
            }
            Self::Control(_) => "invalid HTTP/2 control fields",
            Self::LengthExceeded => "body exceeds remaining content length",
            Self::PrematureEnd => "body ends before its declared length",
            Self::Unfinished => "the response has not ended",
            Self::BodyForbidden => "this method or status forbids a body",
            Self::ContinueNeedsBody => "100 Continue requires a body",
            Self::UnknownMethodBody => "cannot send content for an unknown request method",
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Field(_, rule) | Self::Control(rule) => Some(rule),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for SendError {}

/// What limits the next nonempty DATA frame. Connection credit takes
/// precedence so a shared stall cannot expire a single stream's timer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendState {
    /// Bytes that fit now, up to the remaining declared length.
    Ready(usize),
    /// No nonempty DATA is legal with the current framing. An empty
    /// end marker can still be sent. A successful CONNECT opens a tunnel.
    NoContent,
    StreamBlocked,
    ConnectionBlocked,
    OutputFull,
    ResponseDue,
    Ended,
}

/// A stream this side reset lately, or the peer's `GOAWAY` left out, whose late
/// frames are ignored.
#[derive(Debug)]
struct Late {
    id: ClientId,
    /// What was left of its receive window: the most `DATA` that can still
    /// be on its way.
    window: ReceiveWindow,
    /// How many field sections can still be on their way.
    sections: u32,
    /// The peer has ended the stream, so neither can.
    ended: bool,
}

impl Late {
    /// A request refused at its head: the body and the trailers can follow it.
    fn unopened(stream: StreamId, window: WindowSize, end_stream: bool) -> Self {
        Self {
            id: ClientId::checked(stream),
            window: ReceiveWindow::new(window),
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
#[derive(Default)]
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
enum Preface<M> {
    Magic(M),
    FirstSettings,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// Final GOAWAY. The last peer stream is frozen.
    Draining,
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

#[derive(Debug, Default)]
struct ProbeSequence(u64);

/// Positions include queued bytes. Only a probe entirely handed to the
/// transport can be answered. An early ACK spends ordinary control credit.
#[derive(Default, Debug)]
struct Probes {
    normal: Option<([u8; 8], OutputEnd)>,
    acknowledged: OutputEnd,
    sequence: ProbeSequence,
}

impl Probes {
    fn confirm(&mut self, payload: [u8; 8], consumed: OutputEnd) -> bool {
        if let Some((_, at)) = self
            .normal
            .take_if(|(sent, end)| *sent == payload && *end <= consumed)
        {
            self.acknowledged = self.acknowledged.max(at);
            return true;
        }
        false
    }
}

mod sealed {
    use super::*;

    pub(super) trait Sealed: Sized {
        type Writes: output::Writes;
        const LOCAL: Direction;
        type Magic: Copy + Eq + Send + Sync;
        const PREFACE: Preface<Self::Magic>;
        fn settings_ack(&mut self) {}
        const MAGIC: &'static [u8];
        fn initial() -> Self;
        fn parameters(config: &Config<Self::Options>, params: &mut Vec<Parameter>);
        fn limits(limits: Limits) -> Limits;
        fn idle(&self, id: StreamId) -> bool;
        fn last_peer(&self) -> Option<StreamId> {
            None
        }
        fn forgotten(&self, _: StreamId) -> bool {
            false
        }
        fn forget(&mut self, _: ClientId) {}
        fn cutoff(&mut self, _: ReceiveWindow) {}
        fn excluded(&self, _: State, _: StreamId) -> bool {
            false
        }
        fn excluded_data(&mut self, _: u32) -> bool {
            false
        }
        fn hold(&mut self, _: StreamId, _: OutputEnd) {}
        fn release_slot(&mut self, _: StreamId) -> Option<OutputEnd> {
            None
        }
        fn consume(&mut self, _: OutputEnd) {}
        fn shrink(&mut self, _: usize) {}
        fn retry_open(_: &mut Connection<Self>) -> Option<StreamId>
        where
            Self: Role,
        {
            None
        }
        fn announcing(&self) -> bool {
            false
        }
        fn shutdown_ack(&mut self, _: OutputEnd) -> Option<OutputEnd> {
            None
        }
        fn shutdown(conn: &mut Connection<Self>)
        where
            Self: Role;
        fn can_probe(conn: &Connection<Self>) -> bool
        where
            Self: Role;
        fn left_out(_: &mut Connection<Self>, _: ErrorCode, _: Option<StreamId>)
        where
            Self: Role,
        {
        }
        fn mark(
            &mut self,
            state: &mut Self::StreamState,
            out: &mut Self::Writes,
            at: OutputEnd,
            end: bool,
        );
        fn unpaid_response(_: &Self::StreamState) -> Option<OutputEnd> {
            None
        }
        fn promised(&mut self, _: OutputEnd) {}
        /// The reset behind a response is owed as the response is, and under its
        /// timeout.
        fn end_behind(&mut self, _: &Self::StreamState, _: OutputEnd) {}
        fn collect(open: bool) -> crate::h2::request_meta::Summary;
        fn over_body(_: &mut Self::StreamState, _: usize) -> bool {
            false
        }
        fn accepts_push() -> bool;

        type Options: config::Options;
        type StreamState: std::fmt::Debug + Send + Sync;
        /// Whether nothing on the stream contradicts a peer that says it did
        /// nothing with the request. Never for a server, which has the request.
        fn untouched(state: &Self::StreamState) -> bool;
        /// TRACE or CONNECT has no request content.
        fn forbids_request_content(state: &Self::StreamState) -> bool;
        fn pending_connect(_: &Self::StreamState) -> bool {
            false
        }
        /// Sending trailers on a TRACE request also forbids credentials.
        fn sending_trace(state: &Self::StreamState) -> bool;
        /// How many field sections the peer can still send on a stream that it
        /// has not ended. `answered` is whether there was a final response head.
        fn sections_due(state: &Self::StreamState, answered: bool, options: &Self::Options) -> u32;
        /// Whether the peer has paid for the stream with a reset at its head. Then
        /// no other reset of it is charged, and its response earns no credit for
        /// one: that would pay for the charge, several times over.
        fn charged(state: &Self::StreamState) -> bool;
        fn headers(
            conn: &mut Connection<Self>,
            overflow: crate::h2::request_meta::Summary,
            stream: StreamId,
            end: bool,
        ) -> Handled
        where
            Self: Role;
        fn priority_update(conn: &mut Connection<Self>, stream: StreamId, field: &[u8]) -> Handled
        where
            Self: Role;
    }
}

/// Which side of a connection this is: [`Server`] or [`Client`]. Sealed.
#[allow(private_bounds)]
pub trait Role: sealed::Sealed + std::fmt::Debug + Send + Sync + 'static {}
/// Accepts requests and holds response slots through the last write.
pub struct Server {
    initial_settings_acked: bool,
    closing: Ordered<(), OutputEnd>,
    last_peer_stream: Option<ClientId>,
    excluded_window: ReceiveWindow,
    pending_priority: BTreeMap<ClientId, PriorityParams>,
    reserved: Vec<StreamId>,
    replies: output::Replies,
    shutdown: Option<OutputEnd>,
}
/// Opens requests and retains the high water mark of evicted resets.
#[derive(Debug)]
pub struct Client {
    forgotten: Option<ClientId>,
    next_stream: Option<ClientId>,
    wants_open: bool,
}
impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("last_peer_stream", &self.last_peer_stream)
            .field("closing", &self.closing.len())
            .finish_non_exhaustive()
    }
}
impl Role for Server {}
impl Role for Client {}

/// The server side of a connection: see [`Connection`]. The module says of which
/// version. [`crate::h1::ServerConn`] is the same thing for HTTP/1.1.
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
    config: Config<R::Options>,
    state: State,
    // Shutdown can begin while the peer is still sending its preface.
    preface: Preface<R::Magic>,
    input: Input,
    out: OutputQueue<R::Writes>,
    decoder: Decoder,
    list: HeaderList,
    assembly: Assembler,
    limits: Limits,
    streams: BTreeMap<ClientId, Stream<R>>,
    recent_resets: Ordered<Late, ResetOrder>,
    /// Each stream can be reset here only once, so even the last stream ID
    /// cannot exhaust this sequence.
    reset_order: ResetOrder,
    /// Maximum number of recent resets to remember.
    late_cap: usize,
    side: R,
    peer: SettingValues,
    settings_unacked: VecDeque<OutputEnd>,
    recv_window: ReceiveWindow,
    send_window: SendWindow,
    ledger: Ledger,
    /// The peer's latest `GOAWAY`.
    peer_goaway: Option<PeerGoAway>,
    probes: Probes,
    events: VecDeque<Step>,
    /// Shared capacity increased, so streams may have a pending write that
    /// can go on. Checked at delivery, since the caller can use the space or
    /// end a stream between polls.
    check_writable: bool,
    /// The last stream reported for that. The check starts after it, so that
    /// one that fills the space each time cannot keep the others waiting.
    last_writable: Option<ClientId>,
    error: Option<ConnError>,
    /// The estimate behind the adaptive window, from the first `DATA` whose time
    /// is known.
    bdp: Option<bdp::Bdp>,
    windows: Windows,
}

impl<R: Role> std::fmt::Debug for Connection<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("role", &self.side)
            .field("state", &self.state)
            .field("streams", &self.streams.len())
            .field("buffered", &self.input.pending().len())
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

/// Why a stream ended. Only [`Self::Refused`] and [`Self::Excluded`]
/// establish that the request went unprocessed. A server always gets
/// [`Self::Other`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetOutcome {
    /// Includes a refusal or exclusion after any response, even a 1xx.
    Other(ResetCause),
    /// REFUSED_STREAM before any response.
    Refused,
    /// A GOAWAY left out the stream before any response.
    Excluded {
        code: ErrorCode,
        last_stream: Option<StreamId>,
    },
}

impl ResetOutcome {
    #[must_use]
    pub const fn cause(self) -> ResetCause {
        match self {
            Self::Other(cause) => cause,
            Self::Refused => ResetCause::Peer(ErrorCode::REFUSED_STREAM),
            Self::Excluded { code, last_stream } => ResetCause::GoAway { code, last_stream },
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
    fn with_config(config: Config<R::Options>) -> Self {
        let mut conn = Self {
            config,
            state: State::Open,
            preface: R::PREFACE,
            input: Input::default(),
            out: OutputQueue::new(config.max_output, config.encoder_table_size),
            // Both directions start at 4096. Even an increased limit
            // takes effect only on SETTINGS ACK (RFC 9113 section 4.3.1).
            decoder: Decoder::new(TableSize::INITIAL),
            list: HeaderList::new(config.get_max_header_list_size() as usize),
            assembly: Assembler::new(),
            limits: R::limits(config.message_limits),
            streams: BTreeMap::new(),
            recent_resets: Ordered::new(),
            reset_order: ResetOrder(0),
            late_cap: (config.expected_streams() as usize)
                .saturating_mul(tuning::LATE_PER_STREAM)
                .max(tuning::LEAST_LATE),
            side: R::initial(),
            peer: SettingValues::default(),
            settings_unacked: VecDeque::new(),
            recv_window: ReceiveWindow::new(config.connection_window),
            send_window: SendWindow::new(WindowSize::new(frame::INITIAL_WINDOW_SIZE).unwrap()),
            ledger: Ledger::new(&config),
            peer_goaway: None,
            probes: Probes::default(),
            events: VecDeque::new(),
            check_writable: false,
            last_writable: None,
            error: None,
            bdp: None,
            windows: Windows {
                stream_window: config.stream_window,
                connection_window: config.connection_window,
            },
        };
        conn.send_preface();
        conn
    }

    fn send_preface(&mut self) {
        let c = self.config;
        let mut params = Vec::with_capacity(7);
        R::parameters(&c, &mut params);
        params.push(Parameter::MaxHeaderListSize(c.get_max_header_list_size()));
        params.push(Parameter::NoRfc7540Priorities(true));
        if c.get_stream_window() != frame::INITIAL_WINDOW_SIZE {
            params.push(Parameter::InitialWindowSize(c.stream_window));
        }
        if c.get_max_frame_size() != frame::DEFAULT_MAX_FRAME_SIZE {
            params.push(Parameter::MaxFrameSize(c.max_frame_size));
        }
        if c.get_header_table_size() != frame::INITIAL_HEADER_TABLE_SIZE {
            params.push(Parameter::HeaderTableSize(c.get_header_table_size()));
        }
        let settings_end = self.out.preface::<R>(&params, c.connection_window);
        self.settings_unacked.push_back(settings_end);
    }

    /// Moves both receive windows up to `window`. The peer applies the
    /// stream delta to every open stream once it reads the `SETTINGS`;
    /// counting it here at once only lets this side accept those bytes
    /// early.
    fn grow_window(&mut self, window: u32) {
        let window = WindowSize::new(window).expect("bounded growth");
        if window > self.windows.stream_window {
            let delta = Increment::new(window.value() - self.windows.stream_window.value())
                .expect("growth");
            self.windows.stream_window = window;
            for s in self.streams.values_mut() {
                s.recv_window.grow(delta);
            }
            self.out.settings(&[Parameter::InitialWindowSize(window)]);
            self.settings_unacked.push_back(self.written());
        }
        if window > self.windows.connection_window {
            let increment = Increment::new(window.value() - self.windows.connection_window.value())
                .expect("growth");
            self.windows.connection_window = window;
            self.recv_window.grow(increment);
            self.write_frame(&Frame::WindowUpdate {
                stream: FlowTarget::Connection,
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
            crate::h2::tuning::input_capacity(self.config.get_max_frame_size()),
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
    ///
    /// # Errors
    ///
    /// The output is not that long. Nothing has changed then. What the transport
    /// really took is not known any more, so the connection is of no use.
    pub fn consume_output(&mut self, n: usize) -> Result<(), straumr_base::BadCount> {
        let full = self.data_room() == 0;
        let consumed = self.out.consume(n)?;
        if full {
            self.check_writable = true;
        }
        // A response can end before its request does, so streams can enter
        // this index in a different order from their ends in the output.
        self.side.consume(consumed);
        Ok(())
    }

    fn written(&self) -> OutputEnd {
        self.out.end()
    }

    /// No new field section can start. A section may cross the threshold.
    pub fn output_full(&self) -> bool {
        self.out.room() == 0
    }
    /// Whether a write still moves a pending probe towards the socket.
    pub fn ping_waits_for_write(&self) -> bool {
        self.pending_ping().is_some_and(|end| self.consumed() < end)
    }
    /// Flow and output capacity for nonempty DATA. A final empty frame
    /// and field sections need no flow credit.
    pub fn send_state(&self, stream: StreamId) -> SendState {
        self.streams.get(&stream).map_or(SendState::Ended, |s| {
            s.capacity(self.send_window.available(), self.data_room())
        })
    }
    fn data_room(&self) -> usize {
        self.out.data_room(self.peer.max_frame_size)
    }

    fn next_writable(&mut self) -> Option<StreamId> {
        if !self.check_writable {
            return None;
        }
        if self.output_full() {
            self.check_writable = false;
            return None;
        }
        // Sections need neither a DATA frame header nor flow-control credit.
        let connection = self.send_window.available();
        let room = self.data_room();
        let ready =
            |(&id, s): (&ClientId, &mut Stream<R>)| s.take_writable(connection, room).then_some(id);
        use std::ops::Bound::{Excluded, Unbounded};
        let start = self.last_writable.map_or(Unbounded, Excluded);
        let mut next = self.streams.range_mut((start, Unbounded)).find_map(ready);
        // The unopened stream follows every existing one in the rotation.
        if next.is_none()
            && let Some(stream) = R::retry_open(self)
        {
            self.last_writable = None;
            return Some(stream);
        }
        if next.is_none()
            && let Some(last) = self.last_writable
        {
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
        self.input.shrink(retained_bytes);
        if self.assembly.active.is_none() {
            self.assembly.bytes.clear();
        }
        self.list.shrink_above(retained_bytes);
        if self.streams.is_empty() && ordered::release_roots(retained_bytes) {
            self.streams = BTreeMap::new();
        }
        if self.events.is_empty()
            && self.events.capacity().saturating_mul(size_of::<Step>()) > retained_bytes
        {
            self.events.shrink_to_fit();
        }
        self.out.shrink(retained_bytes);
        self.recent_resets.shrink_idle_above(retained_bytes);
        self.side.shrink(retained_bytes);
        self.decoder.shrink_idle_above(retained_bytes);
        let block = &mut self.assembly.bytes;
        if block.is_empty() && block.capacity() > retained_bytes {
            block.shrink_to_fit();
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
            State::Open if self.side.announcing() => false,
            State::Draining => self.streams.is_empty(),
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
    /// socket, by [`replies_confirmed`](ServerConn::replies_confirmed): until then the peer may send on, and a system that gets anything
    /// for a closed socket throws away what it still had to deliver. So a server
    /// can probe for as long as it is not closed, also once
    /// [`is_done`](Self::is_done) is true.
    pub fn ping(&mut self) -> Probe {
        if self.state == State::Closed || !R::can_probe(self) {
            return Probe::Finished;
        }
        if self.probes.normal.is_some() {
            return Probe::Outstanding;
        }
        // The top byte stays zero, which none of this connection's other
        // pings has: an ACK always finds the ping it answers.
        self.probes.sequence.0 = (self.probes.sequence.0 + 1) & (u64::MAX >> 8);
        let payload = self.probes.sequence.0.to_be_bytes();
        self.write_frame(&Frame::Ping {
            ack: false,
            payload,
        });
        self.probes.normal = Some((payload, self.written()));
        Probe::Queued
    }

    /// The end of the outstanding probe. Until consumption reaches this
    /// position a write still makes progress toward sending it.
    #[must_use]
    pub fn pending_ping(&self) -> Option<OutputEnd> {
        self.probes.normal.map(|(_, end)| end)
    }
    /// Where the [`output`](Self::output) ends, counted in all the bytes that ever
    /// were in it. See [`acknowledged`](Self::acknowledged). Only a client that fails
    /// takes some of them back.
    #[must_use]
    pub fn output_end(&self) -> OutputEnd {
        self.written()
    }

    /// The end of the output consumed by the transport.
    #[must_use]
    pub const fn consumed(&self) -> OutputEnd {
        self.out.consumed
    }
    /// Up to where the peer has read the output, counted as in
    /// [`output_end`](Self::output_end), going by the ACK of each
    /// [`ping`](Self::ping) and that of the `PING` of a
    /// [`shutdown`](Self::shutdown). It never goes back.
    /// Only ACKs received after the driver consumes the entire probe count.
    /// This is the peer's report, assuming an honest peer and a driver that
    /// consumes only output handed to the transport.
    #[must_use]
    pub const fn acknowledged(&self) -> OutputEnd {
        self.probes.acknowledged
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
    pub fn poll_at(
        &mut self,
        now: straumr_base::time::Reading,
    ) -> Result<Option<Event<'_>>, ConnError> {
        self.next_event(Some(now))
    }

    fn next_event(
        &mut self,
        now: Option<straumr_base::time::Reading>,
    ) -> Result<Option<Event<'_>>, ConnError> {
        if let Some(e) = self.error {
            return Err(e);
        }
        loop {
            let step = if let Some(step) = self.events.pop_front() {
                step
            } else if let Some(stream) = self.next_writable() {
                Step::Writable(stream)
            } else {
                match self.step(now) {
                    Ok(Some(step)) => step,
                    Ok(None) => return Ok(None),
                    Err(kind) => return Err(self.fail(kind, "")),
                }
            };
            if matches!(step, Step::ResetsSpent) {
                self.side.promised(self.written());
            }
            if !matches!(step, Step::Nothing) {
                return Ok(Some(step.lend(self)));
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
        let error = ConnError::new(kind);
        if self.state != State::Closed {
            self.out.discard_unstarted();
            // Streams that came after the final GOAWAY of a shutdown were left
            // out by it. The peer may have sent them again elsewhere, so no
            // later one takes them back (RFC 9113 section 6.8).
            // The server stops advancing last_peer at cutoff.
            let last = self.side.last_peer();
            self.write_frame(&Frame::GoAway {
                last_stream: last,
                code: error.code(),
                debug: &debug.as_bytes()[..debug.len().min(tuning::MAX_DEBUG)],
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
        if self.state != State::Open || self.side.announcing() {
            return;
        }
        R::shutdown(self);
    }

    /// Takes no stream after those there are, for good, and tells the peer which
    /// was the last. Only once.
    fn cut_off(&mut self, debug: &str) {
        let last = self.side.last_peer();
        self.side.cutoff(self.recv_window);
        self.state = State::Draining;
        self.write_frame(&Frame::GoAway {
            last_stream: last,
            code: ErrorCode::NO_ERROR,
            debug: debug.as_bytes(),
        });
    }

    const fn is_cut_off(&self) -> bool {
        matches!(self.state, State::Draining)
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
            self.events.push_back(Step::ResetsSpent);
        }
        Paid::by(Bound::Stream)
    }

    fn write_frame(&mut self, f: &Frame<'_>) {
        self.out.write_frame(f, self.peer.max_frame_size);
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
            return Err(ConnErrorKind::Budget(ConnectionBudget::UnreadAnswers {
                queued: self.out.unread_answers.len(),
                limit: self.config.unread_limit(),
            }));
        }
        Ok(())
    }

    /// A window update answers `DATA`, so it counts as well. The application
    /// can release the bytes at any time, so the next `DATA` or the next answer
    /// finds a full budget. A peer that sends only what its windows allow has
    /// read the updates before it gets there.
    fn write_window_update(&mut self, stream: FlowTarget, increment: Increment) {
        self.write_frame(&Frame::WindowUpdate { stream, increment });
        let _ = self.out.unread_answers.insert(self.written());
    }

    /// A refusal is evidence only before any response, including interim heads.
    fn peer_outcome(s: &Stream<R>, cause: ResetCause) -> ResetOutcome {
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

    /// Resets a stream, which is no longer among the open ones, for the peer's
    /// error. `ended` is whether the frame at fault also ended the stream, so that
    /// nothing can follow it. `unread` is what the connection has yet to get back for
    /// that frame, with what the application still holds.
    ///
    /// The charge comes first. Without credit it ends the connection for later
    /// streams, with the connection window as it is by then, so nothing may be
    /// given back before that.
    fn reset_for_peer(
        &mut self,
        stream: StreamId,
        s: &Stream<R>,
        error: StreamError,
        ended: bool,
        unread: u32,
    ) -> Handled {
        let paid = if R::charged(&s.role) {
            Paid::by(Bound::Stream)
        } else {
            self.pay_for_reset()
        };
        let code = error.code();
        self.answer(&Frame::RstStream { stream, code })?;
        self.remember(stream, s, ended);
        self.release_connection(unread + s.credit.retire());
        self.events.push_back(Step::Reset {
            stream,
            outcome: ResetOutcome::Other(ResetCause::Local(error)),
        });
        Ok((Step::Nothing, paid))
    }

    fn release_connection(&mut self, n: u32) {
        if self.state != State::Closed
            && let Some(inc) = self.recv_window.release(n, self.windows.connection_window)
        {
            self.write_window_update(FlowTarget::Connection, inc);
        }
    }
    /// Tells the peer how much more it can send on the stream.
    fn widen(&mut self, stream: StreamId, update: Option<Increment>) {
        if let Some(increment) = update {
            self.write_window_update(FlowTarget::Stream(stream), increment);
        }
    }
    /// Gives `n` bytes handed out in [`Event::Data`] back
    /// to the peer's windows: the application has dealt with them. A window
    /// update goes out once a third of a window is released, or as much as the peer
    /// has left of it. More than the stream
    /// holds is capped; a stream that has ended already gave its bytes back.
    pub fn release(&mut self, stream: StreamId, n: usize) {
        let Some(s) = self.streams.get_mut(&stream) else {
            return;
        };
        let credit = s.credit.take(n);
        let update = s.release(credit.stream, self.windows.stream_window);
        self.widen(stream, update);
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
        let Some(s) = self.streams.get_mut(&stream) else {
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
        let Some(s) = self.streams.get_mut(&stream) else {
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
            .get(&stream)
            .filter(|s| s.sending() != Some(Body::Ended))
            .map(|s| s.send_window.available());
        window.unwrap_or(0)
    }

    /// How many body bytes the peer takes now on all streams together. Zero
    /// once the connection is closed.
    #[must_use]
    pub fn connection_send_window(&self) -> usize {
        if self.state == State::Closed {
            return 0;
        }
        self.send_window.available()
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
        if self.state == State::Closed || matches!(self.preface, Preface::Magic(_)) {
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
}

#[cfg(test)]
#[cfg(test)]
mod tests;

#[test]
fn settings_partial_feed() {
    let cfg = Config::new();
    let cap = crate::h2::tuning::input_capacity(cfg.get_max_frame_size());
    let mut conn = ClientConn::new(cfg);
    assert_eq!(conn.feed(&vec![0; cap - 1]), cap - 1);
    assert_eq!(conn.feed(&[1, 2]), 1);
    assert_eq!(conn.feed(&[3]), 0);
}
