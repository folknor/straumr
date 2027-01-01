//! The time that an application gives its requests.
use super::App;
use crate::{Deadline, streaming::runtime::within};
use std::{io, sync::Arc};

impl App {
    /// Add a deadline for inner middleware, upload and handler work. Register
    /// after logging to let the logger observe a 503 on expiry, which
    /// [`Reply::timed_out`](crate::web::Reply::timed_out) tells from any other. A
    /// returned response stream or upgraded session has its own lifetime. The
    /// filters around an answer to a failed upload run within the budget.
    ///
    /// It goes by the clock of the driver, or that of [`crate::web::ContextInfo::clocks`] in a request made
    /// in the process.
    /// Both `web::blocking::Server` and `web::serve_connection` reject this
    /// app before serving, even for a zero budget: there the thread that would hear of
    /// the end of the time may be the one that waits for the upload, or runs a handler.
    /// If this layer is reached by a nested call on either blocking driver,
    /// or by [`App::call_blocking`], it returns a 500 with
    /// [`crate::InvalidSetting::RequestTimeoutWithoutTokio`] in [`crate::web::Reply::error`].
    /// Futures must yield. An interim Continue write has its own write deadline
    /// and can delay the timeout response. A running sync handler keeps its
    /// slot until it returns.
    pub fn request_timeout(&mut self, budget: straumr_base::time::Timeout) {
        self.routes.has_deadline = true;
        self.routes.layer(move |req, next| async move {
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
            crate::web::Reply::late()
        });
    }
}
