//! One login turn for each HTTP request on a forwarding connection.
use super::{Admitted, Forward, Forwarded};
use crate::{
    ConnectError, ConnectStep, Error, ProxyConnector, Target, TimeLimit,
    http::{connector_error, http_error},
    route::Way,
};
use std::{
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    task::{Context, Poll},
};
use straumr_diagnostics::{Event, report};
use straumr_http::{
    Dispatch, Error as HttpError, ForwardExchange, ForwardProxy, ForwardRequest, OriginHost,
    PreparedForward,
};
use straumr_time::Cutoff;
use straumr_time::Deadline;
/// What a forwarded request is reported with.
#[derive(Clone)]
pub(crate) struct Call {
    pub(crate) routes: ProxyConnector,
    pub(crate) target: Target,
    pub(crate) way: Way,
    pub(crate) refusals: bool,
}
impl Call {
    fn report<T>(&self, result: crate::Result<T>) -> Result<T, ConnectError> {
        let result = result.map_err(|e| self.way.clone().failed(e));
        self.routes.report(&self.target, result)
    }

    fn ended(&self) -> HttpError {
        http_error(
            self.way
                .clone()
                .failed(Error::Misuse(crate::Misuse::NotReady)),
        )
    }
}
/// A proxy that forwards, for as long as the connection.
pub(crate) struct Forwarding {
    pub(crate) login: Forward,
    pub(crate) taken: Arc<AtomicBool>,
    /// With the target that the connection was opened for.
    pub(crate) call: Call,
}
/// The same for one request that has not begun.
struct Ready {
    turn: Turn,
    /// That of the client for the request to connect.
    limit: Deadline,
    pub(crate) call: Call,
}
enum Turn {
    Waits(Pin<Box<dyn Future<Output = crate::Result<Admitted>> + Send>>),
    Over(crate::Result<Box<Admitted>>),
}
struct Prepared {
    login: Option<Forwarded>,
    pub(crate) call: Call,
}
impl ForwardProxy for Forwarding {
    fn request(&mut self, origin: &OriginHost, deadline: &Cutoff) -> Box<dyn ForwardRequest> {
        let mut call = self.call.clone();
        let turn = match Target::from_url(origin.url()) {
            Ok(target) => {
                call.target = target;
                let turn = self.login.clone();
                let turn = turn.admit(call.way.place, call.routes.clone(), Arc::clone(&self.taken));
                let (end, limit) = call.routes.within(deadline);
                Turn::Waits(Box::pin(in_turn(turn, end, limit)))
            }
            Err(error) => Turn::Over(Err(error)),
        };
        Box::new(Ready {
            turn,
            limit: deadline.end(),
            call,
        })
    }
}
/// If there is nothing to wait for it is not too late for it. A turn that had to be waited for
/// has to come in time.
async fn in_turn(
    turn: impl Future<Output = crate::Result<Admitted>>,
    end: Cutoff,
    limit: TimeLimit,
) -> crate::Result<Admitted> {
    let mut turn = std::pin::pin!(turn);
    if let Some(admitted) = futures_lite::future::poll_once(turn.as_mut()).await {
        return admitted;
    }
    let late = Error::Timeout {
        step: ConnectStep::Login,
        limit,
        shared_out: false,
    };
    end.race(turn, late).await
}
impl ForwardRequest for Ready {
    /// It has the turn with the password from when this is ready.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Turn::Waits(turn) = &mut self.turn {
            let admitted = std::task::ready!(turn.as_mut().poll(cx));
            self.turn = Turn::Over(admitted.map(Box::new));
        }
        Poll::Ready(())
    }
    fn authorize(
        self: Box<Self>,
        method: &http::Method,
        uri: &str,
    ) -> straumr_http::Result<PreparedForward> {
        let Self { turn, limit, call } = *self;
        let admitted = match turn {
            Turn::Over(admitted) => admitted,
            Turn::Waits(_) => Err(Error::Misuse(crate::Misuse::NotReady)),
        };
        // On a new connection it would have been a failure to connect if it had been found
        // before the dial. It is the same for one that is used again.
        let admitted = call.report(admitted);
        let login = admitted.map_err(|e| connector_error(e, limit))?;
        let authorized = login.authorize(method, uri, call.routes.entropy.as_ref());
        let (header, login) = call.report(authorized).map_err(http_error)?;
        Ok(PreparedForward {
            header,
            exchange: Box::new(Prepared {
                login: Some(login),
                call,
            }),
        })
    }
}
impl ForwardExchange for Prepared {
    fn before_write(&mut self) -> straumr_http::Result<()> {
        let call = &self.call;
        let login = self.login.as_mut().ok_or_else(|| call.ended())?;
        if let Err(error) = login.before_write() {
            // End the turn before the observer can ask for the same login.
            drop(self.login.take());
            return call.report(Err(error)).map_err(http_error);
        }
        Ok(())
    }
    fn response(
        self: Box<Self>,
        status: straumr_http_core::Status,
        challenges: &[&[u8]],
        asked: Dispatch,
    ) -> straumr_http::Result<()> {
        let Self { login, call } = *self;
        let login = login.ok_or_else(|| call.ended())?;
        // The turn is over before the observer is called.
        let assessment = login.response(status, challenges, asked);
        if status == straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED {
            report!(Event::ProxyForward407 {
                route: call.way.place,
                dispatch: assessment.dispatch,
            });
        }
        match call.report(assessment.result) {
            Err(_)
                if call.refusals
                    && status == straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED =>
            {
                Ok(())
            }
            verdict => verdict.map_err(http_error),
        }
    }
}
