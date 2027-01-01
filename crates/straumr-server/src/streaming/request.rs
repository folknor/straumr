//! A request as it crosses from the driver into dispatch.
use super::{Body, Config, Threads, Whose};
use crate::{OwnedRequestHead, streaming::upload::UploadState};
use std::sync::Arc;
#[cfg(any(feature = "h2", test))]
use std::sync::atomic::AtomicUsize;

#[cfg_attr(not(any(test, feature = "h2")), derive(Clone, Copy))]
pub(super) enum Mode {
    Sequential,
    #[cfg(any(feature = "h2", test))]
    Duplex(Arc<AtomicUsize>),
}

pub(super) struct Connection<'a> {
    pub info: &'a ContextInfo,
    pub threads: &'a Threads,
    pub cfg: &'a Config,
}

impl Connection<'_> {
    pub fn start(
        &self,
        framing: impl Into<straumr_http_core::BodySize>,
        mode: Mode,
        owner: &Whose,
    ) -> (Arc<UploadState>, Whose) {
        let clock = self.cfg.transport.clocks.clock();
        let total = self.cfg.budget(self.cfg.upload_total);
        let (state, busy) = match mode {
            Mode::Sequential => (UploadState::wire(framing, total, clock), None),
            #[cfg(any(feature = "h2", test))]
            Mode::Duplex(busy) => (UploadState::duplex(framing, total, clock), Some(busy)),
        };
        let state = Arc::new(state);
        let whose = Whose {
            busy,
            reports: Some(Arc::clone(&state.reports)),
            events: owner.events.clone(),
            ..self.info.whose()
        };
        (state, whose)
    }
    pub fn prepare(
        &self,
        head: OwnedRequestHead,
        whose: &Whose,
        scheme: Option<straumr_http_core::Scheme>,
        blocking: bool,
    ) -> Pending {
        Pending {
            head,
            info: self.info.clone(),
            threads: self.threads.clone(),
            unknown_expectations: self.cfg.exchange.unknown_expectations,
            context: DispatchContext {
                scheme,
                blocking,
                stream: whose.stream,
                events: whose.events.clone(),
                busy: whose.busy.clone(),
                reports: whose.reports.clone(),
            },
        }
    }
}

/// The driver supplies the feed only after borrowing or splitting its transport.
pub(crate) struct Pending {
    pub head: OwnedRequestHead,
    pub threads: Threads,
    pub(crate) info: ContextInfo,
    pub(crate) unknown_expectations: crate::UnknownExpectations,
    pub(crate) context: DispatchContext,
}
impl Pending {
    pub(super) fn attach(self, body: Body) -> Delivery {
        Delivery {
            body: body.described(&self.head.view()),
            pending: self,
        }
    }
}
pub(crate) struct Delivery {
    pub(crate) pending: Pending,
    pub(crate) body: Body,
}

#[derive(Clone, Default)]
pub struct ContextInfo {
    /// What handler deadlines and [`wait_stop`](Self::wait_stop) go by. A serving
    /// driver replaces it with `Config::transport.clocks` before dispatch, so there set
    /// the clocks of the transport. In a request made in the process, which no driver
    /// touches, what is set here counts.
    // Public for that request, and since a private field would keep callers from
    // `ContextInfo { stop, ..ContextInfo::default() }`, which a driver of a stream of
    // one's own begins with.
    pub clocks: crate::Clocks,
    /// Use the listener to select a proxy trust policy. If servers sharing an
    /// application have different policies, give them disjoint listener ranges.
    pub connection: crate::ConnectionInfo,
    /// The stop of the server. Every one of them sets it, and async code awaits
    /// [`stopped`](crate::StopToken::stopped) on each. For a connection that you drive yourself
    /// give it the token of a [`StopSource`](crate::StopSource) of yours, which then ends the
    /// connection as well. The default is that nothing stops it.
    pub stop: crate::StopToken,
    /// What the TLS handshake of this server has settled. A serving driver replaces it with what
    /// the stream came with: that of a listener, of `web::runtime::Opening::accept_tls` or of a
    /// `tls::Stream`. What is set here counts only in a request made in the process.
    ///
    /// `None` is no word for cleartext. It also stands for TLS that somebody else has ended, before
    /// the server or in a hook.
    #[cfg(feature = "tls")]
    pub tls: Option<Arc<crate::tls::Info>>,
}
impl ContextInfo {
    pub(crate) fn whose(&self) -> Whose {
        Whose {
            info: self.connection,
            ..Whose::default()
        }
    }
    /// Have synchronous code sleep for `timeout`, or less when the server stops. Whether it
    /// does. This is [`StopToken::wait`](crate::StopToken::wait) by the [`clocks`](Self::clocks)
    /// here.
    pub fn wait_stop(&self, timeout: impl Into<straumr_base::time::Timeout>) -> bool {
        self.stop.wait(timeout, &self.clocks)
    }
}
/// What the driver supplies beyond the public connection context. Keeping
/// this on the request preserves it when a layer calls another app.
#[derive(Default)]
pub(crate) struct DispatchContext {
    pub(crate) scheme: Option<straumr_http_core::Scheme>,
    pub(crate) blocking: bool,
    pub(crate) stream: Option<crate::StreamId>,
    events: crate::events::WeakSink,
    busy: Option<Arc<std::sync::atomic::AtomicUsize>>,
    reports: Option<Arc<crate::reports::Reports>>,
}
pub(crate) fn uncoded_token() -> &'static str {
    straumr_http_core::ContentCoding::Identity.token()
}

impl DispatchContext {
    pub(crate) fn whose(&self, info: &ContextInfo) -> Whose {
        Whose {
            stream: self.stream,
            events: self.events.clone(),
            busy: self.busy.clone(),
            reports: self.reports.clone(),
            ..info.whose()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::Request;

    #[test]
    fn both_drivers_attach_the_exchange_even_without_content() {
        let info = ContextInfo {
            connection: crate::test_key(19, 3).info(crate::Peer::InProcess),
            ..Default::default()
        };
        let connection = Connection {
            info: &info,
            threads: &Threads::shared(),
            cfg: &Config::default(),
        };
        for stream in [None, crate::StreamId::new(1), crate::StreamId::new(3)] {
            let mode = stream.map_or(Mode::Sequential, |_| Mode::Duplex(Arc::default()));
            let (state, mut whose) =
                connection.start(crate::BodyFraming::None, mode, &Whose::default());
            whose.stream = stream;
            let head = Request::build(crate::Method::GET, "/")
                .header("host", "a")
                .body("")
                .unwrap()
                .into_head();
            let req = Request::delivered(
                connection
                    .prepare(head, &whose, None, false)
                    .attach(Body::empty(Arc::clone(&state))),
            );
            assert_eq!(
                (req.info().connection.id, req.info().connection.listener),
                (Some(crate::test_id(19)), crate::ListenerId(3))
            );
            assert_eq!(req.stream_id(), stream);
            assert_eq!(req.whose().stream, stream);
            assert!(Arc::ptr_eq(&req.content().state, &state));
            assert!(Arc::ptr_eq(&req.whose().reports.unwrap(), &state.reports));
            assert!(req.content().is_empty());
            assert!(
                futures_lite::future::block_on(req.body().collect(crate::BodyLimit(0)))
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
