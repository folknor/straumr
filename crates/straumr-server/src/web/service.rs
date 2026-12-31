//! Adapt the routing application to the streaming server.
use super::{App, Reply};
use crate::{
    InvalidSetting,
    streaming::{Service, request::Delivery, sync::Leave},
};
impl Service for App {
    fn check_blocking(&self) -> Result<(), InvalidSetting> {
        #[cfg(feature = "tokio")]
        if self.has_deadline {
            return Err(InvalidSetting::RequestTimeoutWithoutTokio);
        }
        Ok(())
    }

    fn dispatch(
        &self,
        request: Delivery,
        leave: Leave,
    ) -> std::pin::Pin<Box<dyn Future<Output = Reply> + Send + '_>> {
        Box::pin(self.serve(super::Request::delivered(request), leave))
    }
    fn decorate(&self, reply: Reply) -> Reply {
        self.decorate(reply)
    }
}

#[cfg(feature = "tokio")]
use {
    crate::{Deadline, streaming::runtime::within},
    std::{io, sync::Arc},
};
#[cfg(feature = "tokio")]
impl App {
    /// Add a deadline for inner middleware, upload and handler work. Register
    /// after logging to let the logger observe a 503 on expiry, which
    /// [`Reply::timed_out`](super::Reply::timed_out) tells from any other. A
    /// returned response stream or upgraded session has its own lifetime. The
    /// filters around an answer to a failed upload run within the budget.
    ///
    /// It goes by the clock of the driver, or that of [`super::ContextInfo::clocks`] in a request made
    /// in the process.
    /// Both `web::blocking::Server` and `web::serve_connection` reject this
    /// app before serving, even for a zero budget: there the thread that would hear of
    /// the end of the time may be the one that waits for the upload, or runs a handler.
    /// If this layer is reached by a nested call on either blocking driver,
    /// or by [`App::call_blocking`], it returns a 500 with
    /// [`crate::InvalidSetting::RequestTimeoutWithoutTokio`] in [`super::Reply::error`].
    /// Futures must yield. An interim Continue write has its own write deadline
    /// and can delay the timeout response. A running sync handler keeps its
    /// slot until it returns.
    pub fn request_timeout(&mut self, budget: straumr_base::time::Timeout) {
        self.has_deadline = true;
        self.layer(move |req, next| async move {
            if next.blocking {
                return io::Error::from(crate::InvalidSetting::RequestTimeoutWithoutTokio).into();
            }
            let clock = Arc::clone(&next.clock);
            let deadline = Deadline::after(straumr_base::time::now(clock.as_ref()), budget);
            let connection = next.offload.whose.connection();
            let stream = next.offload.whose.stream;
            if !deadline
                .passed(straumr_base::time::now(clock.as_ref()))
                .unwrap_or(true)
                && let Some(reply) = within(&clock, deadline, next.run(req)).await
                && !deadline
                    .passed(straumr_base::time::now(clock.as_ref()))
                    .unwrap_or(true)
            {
                return reply;
            }
            // diagnostics only: the layer answers for it, and `Reply::timed_out` tells the others.
            straumr_diagnostics::report!(crate::telemetry::Event::ServerRequestTimeout {
                stream,
                connection
            });
            super::Reply::late()
        });
    }
}

use crate::{
    ConnectionError,
    streaming::{Config, drive::memory},
};
impl App {
    /// Exercise the entire HTTP path in memory. Use only with finite replies:
    /// no source is silent for too long here, and none gets a heartbeat.
    /// With `Http2::prior_knowledge` this is HTTP/2 if the input begins with it.
    /// The replies have to fit into the windows that the input opens, since
    /// nothing comes after it.
    /// Await it in a Tokio runtime if the handlers need one: workers find it
    /// as they do under [`call`](Self::call). They are [`super::Threads::shared`], unless a layer
    /// gives the request others with [`super::Request::set_threads`].
    pub async fn exchange(&self, input: &[u8], config: Config) -> Result<Vec<u8>, ConnectionError> {
        self.exchange_bounded(input, config, usize::MAX).await
    }
    /// Collect at most `limit` wire bytes across all replies, including framing.
    /// The first write beyond that budget ends the exchange with FileTooLarge.
    pub async fn exchange_bounded(
        &self,
        input: &[u8],
        config: Config,
        limit: usize,
    ) -> Result<Vec<u8>, ConnectionError> {
        memory::bounded(self, input, config, limit).await
    }
    /// Deliver wire output as it is produced. Writes run on the polling thread
    /// and should return promptly. The caller owns flushing and any partial output.
    pub async fn exchange_into(
        &self,
        input: &[u8],
        config: Config,
        sink: &mut (impl std::io::Write + Send),
    ) -> Result<(), ConnectionError> {
        memory::exchange(self, input, config, sink).await
    }
}

impl Reply {
    pub(super) fn cors(self) -> Self {
        self.map_head(super::cors::permissive_origin)
    }
    #[cfg(feature = "compression")]
    pub(super) fn vary(self) -> Self {
        self.map_head(super::coding::vary)
    }
    #[cfg(feature = "json")]
    pub fn json(
        status: crate::FinalStatus,
        value: &impl serde::Serialize,
    ) -> serde_json::Result<Self> {
        Ok(crate::Response::new(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(value)?)
            .into())
    }
}
