//! Transport settings and the options specific to either endpoint.
use super::*;

pub trait Options: Copy + std::fmt::Debug + Send + Sync + 'static {
    const DEFAULT: Self;
    const STREAM_LIMIT: Option<u32>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerOptions {
    pub(super) connect_protocol: bool,
}
impl Options for ServerOptions {
    const STREAM_LIMIT: Option<u32> = Some(tuning::STREAMS);
    const DEFAULT: Self = Self {
        connect_protocol: false,
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientOptions {
    pub(super) max_interim: u16,
}
impl Options for ClientOptions {
    const STREAM_LIMIT: Option<u32> = None;
    const DEFAULT: Self = Self {
        max_interim: Limits::new().max_interim(),
    };
}
pub type ClientConfig = Config<ClientOptions>;
pub type ServerConfig = Config<ServerOptions>;
impl ClientConfig {
    /// Maximum informational response heads accepted per client stream. One
    /// more, and the stream is reset with `CANCEL` (and counts as a reset).
    #[must_use]
    pub const fn max_interim(mut self, count: u16) -> Self {
        self.options.max_interim = count;
        self
    }

    /// Effective value of [`max_interim`](Self::max_interim).
    #[must_use]
    pub const fn get_max_interim(&self) -> u16 {
        self.options.max_interim
    }
}
impl ServerConfig {
    /// Effective value of [`connect_protocol`](Self::connect_protocol).
    #[must_use]
    pub const fn get_connect_protocol(&self) -> bool {
        self.options.connect_protocol
    }

    /// Extended `CONNECT` (RFC 8441, default off): a server sends
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` and accepts a `CONNECT` with
    /// `:protocol`, such as WebSocket over HTTP/2. Such a request needs
    /// `:scheme`, `:path`, and `:authority`. It retains its CONNECT method
    /// and the protocol in [`RequestForm::ExtendedConnect`]. Once the server
    /// sends a successful response the stream carries DATA in both directions.
    /// With the setting off a `:protocol` is malformed and the stream is reset.
    #[must_use]
    pub const fn connect_protocol(mut self, on: bool) -> Self {
        self.options.connect_protocol = on;
        self
    }
}
/// The connection's limits and budgets. Every value has a secure default;
/// each setter documents what the value costs. One whose name begins with `try_`
/// refuses a value outside its [range](Setting::bounds).
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::conn::ServerConfig;
///
/// let config = ServerConfig::new().try_max_concurrent_streams(50)?.try_stream_window(1 << 20)?;
/// assert_eq!(config.get_max_concurrent_streams(), 50);
/// assert!(config.try_stream_window(1000).is_err());
/// # Ok::<(), straumr_http_core::InvalidLimit>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config<P: Options = ServerOptions> {
    pub(super) options: P,
    max_concurrent_streams: Option<u32>,
    pub(super) stream_window: WindowSize,
    pub(super) connection_window: WindowSize,
    pub(super) max_frame_size: FrameSize,
    pub(super) header_table_size: TableSize,
    pub(super) message_limits: Limits,
    pub(super) max_header_list_size: Option<u32>,
    pub(super) max_header_block: Option<u32>,
    pub(super) max_continuations: Option<u32>,
    pub(super) encoder_table_size: TableSize,
    pub(super) reset_burst: Option<u32>,
    pub(super) reset_rate: u32,
    pub(super) control_burst: Option<u32>,
    pub(super) control_rate: u32,
    pub(super) max_unread_answers: Option<u32>,
    pub(super) max_output: u32,
    pub(super) growth: WindowGrowth,
    pub(super) auto_release: bool,
}

impl<P: Options> Default for Config<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P: Options> Config<P> {
    /// The defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_concurrent_streams: None,
            options: P::DEFAULT,
            stream_window: WindowSize::new(tuning::STREAM_WINDOW).unwrap(),
            connection_window: WindowSize::new(tuning::CONNECTION_WINDOW).unwrap(),
            max_frame_size: FrameSize::INITIAL,
            header_table_size: TableSize::INITIAL,
            message_limits: Limits::new(),
            max_header_list_size: None,
            max_header_block: None,
            max_continuations: None,
            encoder_table_size: TableSize::INITIAL,
            reset_burst: None,
            reset_rate: tuning::RESETS_PER_RESPONSE,
            control_burst: None,
            control_rate: tuning::CONTROLS_PER_WORK,
            max_unread_answers: None,
            max_output: tuning::OUTPUT,
            growth: WindowGrowth::DEFAULT,
            auto_release: false,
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
    /// unread-answer budgets. On clients this sets the local admission
    /// limit, further reduced by peer SETTINGS. Until set the client
    /// permits as many as the peer allows and sizes budgets for 100.
    ///
    /// See [`Setting::bounds`] for the supported range.
    pub const fn try_max_concurrent_streams(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match validate(Setting::ConcurrentStreams, n as u64) {
            Ok(()) => {
                self.max_concurrent_streams = Some(n);
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) const fn expected_streams(&self) -> u32 {
        match self.max_concurrent_streams {
            Some(n) => n,
            None => tuning::STREAMS,
        }
    }

    /// The configured stream cap.
    #[must_use]
    pub const fn get_max_concurrent_streams(&self) -> u32 {
        match self.max_concurrent_streams {
            Some(n) => n,
            None => match P::STREAM_LIMIT {
                Some(n) => n,
                None => u32::MAX,
            },
        }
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
                self.stream_window = WindowSize::new(n).unwrap();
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
                self.connection_window = WindowSize::new(n).unwrap();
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
                self.max_frame_size = FrameSize::new(n).unwrap();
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
                self.header_table_size = TableSize::new(n as usize).unwrap();
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Incoming message budgets. An oversized request gives the caller an
    /// [`OversizedHead`] for 413, 414 or 431 and spends one reset.
    /// A split cookie costs one combined value. An open body of unknown
    /// length reserves one framing field. Neither changes the fields seen
    /// by the application.
    ///
    /// The limits cover the start line, header and trailer sections, their
    /// fields, one field line and the combined head. A server checks the
    /// request body limit on both the declared length and DATA.
    /// HTTP/2 applies its own limits first, including [`max_header_list_size`](Self::try_max_header_list_size),
    /// [`max_header_block`](Self::try_max_header_block) and
    /// [`max_continuations`](Self::max_continuations). A client applies the section limits to responses and trailers without the request field line cap
    /// and also has [`max_interim`](ClientConfig::max_interim).
    #[must_use]
    pub const fn message_limits(mut self, limits: Limits) -> Self {
        self.message_limits = limits;
        self
    }

    /// `SETTINGS_MAX_HEADER_LIST_SIZE`, in RFC 9113's
    /// terms (each field's name and value plus 32). Each connection
    /// can buffer this much decoded field data plus indexing overhead.
    ///
    /// Until it is set, it is as large as the
    /// [`message_limits`](Self::message_limits) need, some 39 KiB with their
    /// defaults, so that those decide what is too large. Three things can take
    /// a request over this and not over them: more separate cookies than they
    /// allow fields, a long `:protocol`, and a `host` beside `:authority` that is
    /// longer than a field line may be. Those are separate wire costs. Set it to have a lower limit in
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
                self.encoder_table_size = TableSize::new(n as usize).unwrap();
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
    pub(super) const fn per_stream(&self, set: Option<u32>, per_stream: u32) -> u32 {
        match set {
            Some(n) => n,
            None => {
                at_least(self.expected_streams(), tuning::LEAST_STREAMS).saturating_mul(per_stream)
            }
        }
    }

    pub(super) const fn reset_burst(&self) -> u32 {
        self.per_stream(self.reset_burst, tuning::RESETS_PER_STREAM)
    }

    pub(super) const fn control_burst(&self) -> u32 {
        self.per_stream(self.control_burst, tuning::CONTROLS_PER_STREAM)
    }

    pub(super) const fn unread_limit(&self) -> u32 {
        self.per_stream(self.max_unread_answers, tuning::UNREAD_PER_STREAM)
    }

    /// Effective value of [`stream_window`](Self::try_stream_window).
    #[must_use]
    pub const fn get_stream_window(&self) -> u32 {
        self.stream_window.value()
    }

    /// Effective value of [`connection_window`](Self::try_connection_window).
    #[must_use]
    pub const fn get_connection_window(&self) -> u32 {
        self.connection_window.value()
    }

    /// Effective value of [`max_frame_size`](Self::try_max_frame_size).
    #[must_use]
    pub const fn get_max_frame_size(&self) -> u32 {
        self.max_frame_size.value()
    }

    /// Effective value of [`header_table_size`](Self::try_header_table_size).
    #[must_use]
    pub const fn get_header_table_size(&self) -> u32 {
        self.header_table_size.value()
    }

    /// Effective value of [`message_limits`](Self::message_limits).
    #[must_use]
    pub const fn get_message_limits(&self) -> Limits {
        self.message_limits
    }

    /// Effective value of [`max_header_list_size`](Self::try_max_header_list_size).
    #[must_use]
    pub const fn get_max_header_list_size(&self) -> u32 {
        match self.max_header_list_size {
            Some(size) => size,
            None => self.message_limits.field_list_size(),
        }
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
        self.encoder_table_size.value()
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
}

const fn at_least(n: u32, least: u32) -> u32 {
    if n < least { least } else { n }
}

/// `docs/security.md` gives these numbers too, since whoever judges the limits has
/// to see them. Change both together.
#[cfg(test)]
#[test]
fn published_http2_settings_follow_the_effective_configuration() {
    let c = ServerConfig::new();
    let bytes = |n: u64| {
        if n.is_multiple_of(1 << 20) {
            format!("{} MiB", n >> 20)
        } else if n.is_multiple_of(1024) {
            format!("{} KiB", n >> 10)
        } else {
            format!("{n} B")
        }
    };
    assert_eq!(c.get_message_limits(), Limits::new());
    let expected = [
        ("message_limits", "`Limits::new()`".to_owned()),
        (
            "try_max_concurrent_streams",
            c.get_max_concurrent_streams().to_string(),
        ),
        ("try_stream_window", bytes(c.get_stream_window() as u64)),
        (
            "try_connection_window",
            bytes(c.get_connection_window() as u64),
        ),
        ("try_max_frame_size", bytes(c.get_max_frame_size() as u64)),
        (
            "try_header_table_size",
            bytes(c.get_header_table_size() as u64),
        ),
        (
            "try_encoder_table_size",
            bytes(c.get_encoder_table_size() as u64),
        ),
        (
            "try_max_header_list_size",
            bytes(c.get_max_header_list_size() as u64),
        ),
        (
            "try_max_header_block",
            bytes(c.get_max_header_block() as u64),
        ),
        ("max_continuations", c.get_max_continuations().to_string()),
        (
            "max_interim",
            ClientConfig::new().get_max_interim().to_string(),
        ),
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
        let owner = if setting == "max_interim" {
            "ClientConfig"
        } else {
            "Config"
        };
        assert_eq!(columns.next().unwrap(), format!("`{owner}::{setting}`"));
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
        let cfg = ServerConfig::new().message_limits(limits);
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
fn server_message_limits_preserve_the_client_interim_cap() {
    let limits = Limits::new().with_max_interim(7);
    let config = ClientConfig::new().max_interim(1).message_limits(limits);
    assert_eq!(config.get_max_interim(), 1);
    assert_eq!(config.get_message_limits(), limits);
}

#[cfg(test)]
#[test]
fn documented_config_defaults() {
    let config = ServerConfig::new();
    assert_eq!(config.get_max_concurrent_streams(), 100);
    assert_eq!(config.stream_window.value(), 256 * 1024);
    assert_eq!(config.connection_window.value(), 1024 * 1024);
    assert_eq!(config.max_frame_size.value(), 16_384);
    assert_eq!(config.header_table_size.value(), 4096);
    assert_eq!(config.get_message_limits(), Limits::new());
    assert_eq!(config.get_max_header_list_size(), 39_424);
    assert_eq!(
        ClientConfig::new().get_max_interim(),
        crate::Limits::new().max_interim()
    );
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
    assert_eq!(config.encoder_table_size.value(), 4096);
    assert_eq!(config.max_output, 256 * 1024);
    assert!(!config.auto_release);
    assert!(!config.get_connect_protocol());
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
            assert_eq!(get(&set(ServerConfig::new(), n).unwrap()), n, "{setting}");
        }
        let outside = [min.checked_sub(1), max.checked_add(1)];
        for supplied in outside.into_iter().flatten() {
            let error = set(ServerConfig::new(), supplied).unwrap_err();
            let (min, max) = (u64::from(min), u64::from(max));
            assert_eq!((error.setting, error.min, error.max), (setting, min, max));
            assert_eq!(error.supplied, u64::from(supplied));
        }
    }
}
