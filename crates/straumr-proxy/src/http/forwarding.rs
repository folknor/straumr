//! One login turn for each HTTP request on a forwarding connection.
use super::errors::{connector_error, unstaged_error};
use crate::auth::Unsent;
use crate::connector::{Forward, ProxyConnector, Way};
use crate::error::{ConnectError, HandshakeError as Error, RouteStep, TimeLimit};
use crate::logins::{Admitted, Assessment, Forwarded, Writing};
use crate::target::Target;
use crate::telemetry::Event;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_base::time::Cutoff;
use straumr_base::time::Deadline;
use straumr_diagnostics::report;
use straumr_dial::{
    BeforeWrite, ConnectError as ConnectionError, Dispatch, ForwardExchange, ForwardProxy,
    ForwardRequest, OriginHost, PreparedForward, UnsentHead,
};
/// What a forwarded request is reported with.
#[derive(Clone)]
pub(super) struct Call {
    pub(super) routes: ProxyConnector,
    pub(super) target: Target,
    pub(super) way: Way,
    pub(super) refusals: bool,
}
impl Call {
    fn report<T>(
        &self,
        result: std::result::Result<T, impl Into<crate::error::RouteError>>,
    ) -> Result<T, ConnectError> {
        let result = result.map_err(|e| self.way.clone().failed(e));
        self.routes.report(&self.target, result)
    }

    fn ended(&self) -> ConnectionError {
        unstaged_error(
            self.way
                .clone()
                .failed(Error::Misuse(crate::error::Misuse::NotReady)),
        )
    }
}
/// A proxy that forwards, for as long as the connection.
pub(super) struct Forwarding {
    pub(super) login: Forward,
    /// Of the stream.
    pub(super) writing: Arc<Writing>,
    /// With the target that the connection was opened for.
    pub(super) call: Call,
}
/// The same for one request that has not begun.
struct Ready {
    turn: Turn,
    /// That of the client for the request to connect.
    limit: Deadline,
    pub(super) call: Call,
}
enum Turn {
    Used,
    /// No request target exists for the observer. The connection's original
    /// target may belong to a different request and must never stand in for it.
    InvalidTarget(crate::error::LookupError),
    Waits(Pin<Box<dyn Future<Output = crate::error::RouteResult<Admitted>> + Send>>),
    Over(crate::error::RouteResult<Box<Admitted>>),
}
struct Prepared {
    login: Option<Forwarded>,
    pub(super) call: Call,
}
impl ForwardProxy for Forwarding {
    fn request(&mut self, origin: &OriginHost, deadline: &Cutoff) -> Box<dyn ForwardRequest> {
        let mut call = self.call.clone();
        let turn = match Target::for_path(origin.route_path()) {
            Ok(target) => {
                call.target = target;
                let turn = self.login.clone();
                let turn = turn.admit(
                    call.way.place,
                    call.routes.clone(),
                    Arc::clone(&self.writing),
                );
                let (end, limit) = call.routes.within(deadline);
                Turn::Waits(Box::pin(in_turn(turn, end, limit)))
            }
            Err(error) => Turn::InvalidTarget(error),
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
    turn: impl Future<Output = crate::error::HandshakeResult<Admitted>>,
    end: Cutoff,
    limit: TimeLimit,
) -> crate::error::RouteResult<Admitted> {
    let mut turn = std::pin::pin!(turn);
    if let Some(admitted) = futures_lite::future::poll_once(turn.as_mut()).await {
        return admitted.map_err(Into::into);
    }
    let late = crate::error::RouteError::Timeout {
        step: RouteStep::Login,
        limit,
        waiting: None,
    };
    end.race(async { turn.await.map_err(Into::into) }, late)
        .await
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
        &mut self,
        method: &http::Method,
        uri: &str,
    ) -> straumr_dial::ConnectResult<PreparedForward> {
        let turn = std::mem::replace(&mut self.turn, Turn::Used);
        let limit = self.limit;
        let call = self.call.clone();
        let admitted = match turn {
            Turn::InvalidTarget(error) => {
                return Err(connector_error(ConnectError::lookup(error), limit));
            }
            Turn::Over(admitted) => admitted,
            Turn::Used | Turn::Waits(_) => {
                Err(Error::Misuse(crate::error::Misuse::NotReady).into())
            }
        };
        // On a new connection it would have been a failure to connect if it had been found
        // before the dial. It is the same for one that is used again.
        let admitted = call.report(admitted);
        let login = admitted.map_err(|e| connector_error(e, limit))?;
        let authorized = login.authorize(method, uri, call.routes.config.entropy.as_ref());
        let (header, login) = call.report(authorized).map_err(unstaged_error)?;
        Ok(PreparedForward {
            header,
            exchange: straumr_base::panics::Contained::new(Box::new(Prepared {
                login: Some(login),
                call,
            })),
        })
    }
}
impl Prepared {
    fn approve(
        &mut self,
        unsent: Option<Unsent<'_>>,
    ) -> straumr_dial::ConnectResult<Option<http::HeaderValue>> {
        let call = &self.call;
        let login = self.login.as_mut().ok_or_else(|| call.ended())?;
        let approved = login.before_write(unsent, call.routes.config.entropy.as_ref());
        if approved.is_err() {
            // End the turn before the observer can ask for the same login.
            drop(self.login.take());
        }
        call.report(approved).map_err(unstaged_error)
    }
}
impl ForwardExchange for Prepared {
    fn before_first_write(
        &mut self,
        head: UnsentHead<'_>,
    ) -> straumr_dial::ConnectResult<BeforeWrite> {
        let unsent = Unsent::forwarded(head.method, head.uri);
        let header = self.approve(Some(unsent))?;
        Ok(header.map_or(BeforeWrite::Go, BeforeWrite::Replace))
    }
    fn before_write(&mut self) -> straumr_dial::ConnectResult<()> {
        self.approve(None).map(drop)
    }
    fn response(
        &mut self,
        status: straumr_http_core::Status,
        challenges: &[&[u8]],
        asked: Dispatch,
    ) -> straumr_dial::ConnectResult<()> {
        let call = &self.call;
        let login = self.login.take();
        let login = login.ok_or_else(|| call.ended())?;
        // The turn is over before the observer is called.
        let Assessment::Challenged { dispatch, error } = login.response(status, challenges, asked)
        else {
            return Ok(());
        };
        report!(Event::ProxyForward407 {
            route: call.way.place,
            dispatch
        });
        let result = call.report(Err(error));
        if call.refusals {
            Ok(())
        } else {
            result.map_err(unstaged_error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invalid_request_target_is_never_reported_against_the_connection() {
        use straumr_dial::{Connector, DialContext, Driver, HttpProtocol, RouteRequirement};

        let routes = ProxyConnector::new(crate::Resolver::direct())
            .on_failure(|_, _| panic!("no target to report"));
        let connector = crate::HttpConnector::new(routes.clone()).forward_http();
        let proxy = crate::Proxy::parse("http://p.test").unwrap();
        let way = Way {
            route: crate::RouteTaken::Proxy(proxy.address().clone()),
            place: crate::logins::test_route(),
            others: Arc::default(),
        };
        let mut forwarding = Forwarding {
            login: Forward::Anonymous,
            writing: Arc::default(),
            call: Call {
                routes,
                target: Target::parse("http://first.test/").unwrap(),
                way,
                refusals: false,
            },
        };
        // HTTP admits this authority, but the first label is too long for DNS.
        let url = format!("http://{}.test/", "a".repeat(64));
        let origin = OriginHost::from_url(url.parse().unwrap()).unwrap();
        let clock = straumr_test_support::HandClock::new();
        let deadline = Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off);
        let fresh = futures_lite::future::block_on(connector.connect(straumr_dial::Target {
            origin: origin.clone(),
            address: None,
            preferred_protocol: HttpProtocol::Http1,
            context: DialContext::new(Default::default()),
            driver: Driver::Blocking,
            deadline: deadline.clone(),
            requirement: RouteRequirement::Any,
        }));
        let mut request = forwarding.request(&origin, &deadline);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(request.poll_ready(&mut cx).is_ready());
        let reused = request.authorize(&http::Method::GET, &url);
        for error in [fresh.err().unwrap(), reused.err().unwrap()] {
            assert_eq!(error.kind(), straumr_dial::ErrorKind::Invalid);
            let source = std::error::Error::source(&error).unwrap();
            let failure = source.downcast_ref::<ConnectError>().unwrap();
            assert!(matches!(
                failure.error(),
                crate::ConnectFailure::Lookup(crate::LookupError::Invalid(
                    crate::InvalidInput::TargetHost
                ))
            ));
            assert!(failure.route().is_none());
        }
    }
}
