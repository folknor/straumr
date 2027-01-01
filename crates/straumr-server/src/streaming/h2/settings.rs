use super::*;
/// How the server speaks HTTP/2: to the clients of a TLS listener that ask for
/// it, on TLS 1.3 alone, and with [`prior_knowledge`](Self::prior_knowledge) to
/// others. The same application serves both versions. What is different:
///
/// - A request says its scheme, which need not be that of this connection:
///   see [`Request::http2_scheme`](crate::web::Request::http2_scheme).
/// - A connection carries many requests at a time, as many as
///   [`max_concurrent_streams`](Self::try_max_concurrent_streams). Work that goes on although its client has
///   cancelled it counts too: that of a request which
///   [`on_disconnect`](Config::on_disconnect) lets go on, and synchronous code,
///   which cannot be interrupted. A task of your own counts from when it calls
///   such code, so there can be more for a while. On Tokio listeners each request
///   has a task of its own. Synchronous handlers and body sources get a thread of their own on every
///   server, under [`App::max_workers`](crate::web::App::max_workers): the connection has at most one.
/// - A handler can go on reading the request body after it has answered, for as
///   long as the reply is being sent. The connection's window is shared by all its
///   requests, so whoever keeps a body without reading it holds up the others.
///   Drop it instead. One that waits for its place in a
///   [`Handler::limited`](crate::web::Handler::limited) does not.
/// - There are no upgrades. A 101, and a 2xx to `CONNECT`, gives a 500 with
///   [`HandoffRefused`](crate::HandoffRefused).
/// - [`Response::close`](crate::Response::close) and an error that would end an
///   HTTP/1.1 connection end the one request.
///
/// The head of a request is presented as one of HTTP/1.1, whose version it has as
/// well, with the authority as its `host`.
#[derive(Clone, Copy, Debug)]
pub struct Http2 {
    pub(super) engine: crate::h2::conn::Config,
    /// Also speak HTTP/2 with a client that begins with that, without having
    /// asked. This is for connections in cleartext, those of `Opening::cleartext` among them.
    /// Where there was a TLS handshake, whoever made it, that decides.
    ///
    /// Off by default. To turn it on is to vouch for whoever is at the other end,
    /// a proxy for one: HTTP/2 asks more of a TLS connection than HTTP/1.1 does,
    /// and nobody checks that here.
    pub prior_knowledge: bool,
}

/// What the engine starts from: the server releases upload bytes itself, does not
/// offer extended CONNECT and bounds queued output.
pub(super) const ENGINE: crate::h2::conn::Config = {
    let config = crate::h2::conn::Config::new()
        .auto_release(false)
        .connect_protocol(false)
        .window_growth(crate::h2::conn::WindowGrowth::FIXED);
    match config.try_max_output(OUTPUT) {
        Ok(config) => config,
        Err(_) => panic!("a usable output limit"),
    }
};

impl Default for Http2 {
    fn default() -> Self {
        Self {
            engine: ENGINE,
            prior_knowledge: false,
        }
    }
}

impl Http2 {
    /// Set [prior knowledge](Self::prior_knowledge) on cleartext connections.
    #[must_use]
    pub const fn with_prior_knowledge(mut self, on: bool) -> Self {
        self.prior_knowledge = on;
        self
    }

    /// The engine settings used with the given [request limits](crate::ExchangeConfig::limits).
    /// The server releases upload bytes itself, does not offer extended
    /// CONNECT and bounds queued output.
    /// The engine computes dependent defaults after all settings are applied.
    pub const fn limits(&self, message_limits: crate::Limits) -> crate::h2::conn::Config {
        self.engine.message_limits(message_limits)
    }

    /// Let the [`stream_window`](Self::try_stream_window) and
    /// [`connection_window`](Self::try_connection_window) of a connection grow with what
    /// it can carry, up to 16 MiB (default off). They are where it starts then. See
    /// [`Connection::poll_at`](crate::h2::conn::Connection::poll_at) for how, and
    /// for the memory that an upload can take up.
    #[must_use]
    pub const fn adaptive_window(mut self, on: bool) -> Self {
        use crate::h2::conn::WindowGrowth;
        self.engine = self.engine.window_growth(if on {
            WindowGrowth::DEFAULT
        } else {
            WindowGrowth::FIXED
        });
        self
    }

    /// Set [`max_concurrent_streams`](crate::h2::conn::Config::try_max_concurrent_streams).
    pub const fn try_max_concurrent_streams(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_concurrent_streams(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`stream_window`](crate::h2::conn::Config::try_stream_window).
    pub const fn try_stream_window(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_stream_window(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`connection_window`](crate::h2::conn::Config::try_connection_window).
    pub const fn try_connection_window(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_connection_window(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_frame_size`](crate::h2::conn::Config::try_max_frame_size).
    pub const fn try_max_frame_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_frame_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`header_table_size`](crate::h2::conn::Config::try_header_table_size).
    pub const fn try_header_table_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_header_table_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_header_list_size`](crate::h2::conn::Config::try_max_header_list_size).
    pub const fn try_max_header_list_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_header_list_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_header_block`](crate::h2::conn::Config::try_max_header_block).
    pub const fn try_max_header_block(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_header_block(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_continuations`](crate::h2::conn::Config::max_continuations).
    #[must_use]
    pub const fn max_continuations(mut self, n: u32) -> Self {
        self.engine = self.engine.max_continuations(n);
        self
    }

    /// Set [`encoder_table_size`](crate::h2::conn::Config::try_encoder_table_size).
    pub const fn try_encoder_table_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_encoder_table_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`reset_budget`](crate::h2::conn::Config::reset_budget).
    /// This fixes the burst even across later changes to the stream limit.
    #[must_use]
    pub const fn reset_budget(mut self, budget: crate::h2::conn::ResetBudget) -> Self {
        self.engine = self.engine.reset_budget(budget.burst, budget.per_response);
        self
    }

    /// Set [`control_budget`](crate::h2::conn::Config::control_budget).
    #[must_use]
    pub const fn control_budget(mut self, budget: crate::h2::conn::ControlBudget) -> Self {
        self.engine = self.engine.control_budget(budget.burst, budget.per_work);
        self
    }

    /// Set [`max_unread_answers`](crate::h2::conn::Config::try_max_unread_answers).
    pub const fn try_max_unread_answers(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_unread_answers(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }
}
