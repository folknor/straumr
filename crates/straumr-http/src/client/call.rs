//! The lifetime of a call from admission through its final response head.
use super::*;

pub(super) struct Acquisition {
    pub(super) place: Reservation,
    connect_end: Deadline,
}
enum Attempt {
    Initial,
    Replacement { newer_than: Stamp },
}
impl Attempt {
    fn floor(&self) -> Option<Stamp> {
        match self {
            Self::Initial => None,
            Self::Replacement { newer_than } => Some(*newer_than),
        }
    }
}

/// Only the caller waiting for a connection needs a stage. A response keeps
/// the hop alone to attribute later body errors.
pub(super) struct Connecting {
    pub(super) hop: History,
    /// What the request does as long as it has no connection. Kept here, so that
    /// a deadline that ends all of it from outside can say what it ended.
    pub(super) stage: Option<ConnectStage>,
    /// Of the last dial, which can go on while the request is not polled.
    pub(super) connects: Arc<AtomicBool>,
    /// The connection that is dialled for this request. `None` if none is, and once it has one.
    pub(super) dial: Option<ClientConnection>,
}

impl Connecting {
    pub(super) fn new(origin: url::Origin) -> Self {
        Self {
            hop: History::new(origin),
            stage: None,
            connects: Arc::default(),
            dial: None,
        }
    }

    pub(super) fn stage(&self) -> Option<ConnectStage> {
        match self.stage {
            Some(ConnectStage::Pool) if self.connects.load(SeqCst) => Some(ConnectStage::Connector),
            stage => stage,
        }
    }
}

impl Client {
    /// A place on a connection that came into the pool after `after`, and whether it
    /// did so for somebody else, with the end of the time to connect. See [`Pool::checkout`].
    pub(super) async fn acquire(
        &self,
        host: &OriginHost,
        total: &Cutoff,
        home: &Home,
        route: Route,
        after: Option<Stamp>,
        call: &mut Connecting,
    ) -> Result<Acquisition> {
        let cfg = &self.cfg;
        let origin = Arc::clone(&call.hop.origin);
        let deadline = total.within(cfg.connect_timeout.get());
        let end = deadline.end();
        let preferred = cfg.protocol.preferred(host.scheme());
        let (address, mut connector, source): (_, straumr_base::Shared<dyn Connector>, _) =
            match route {
                Route::Configured(addr) => (
                    addr,
                    cfg.connector.clone(),
                    cfg.connector.routes(host.routing_origin()),
                ),
                Route::Localhost => (None, straumr_base::Shared::new(Arc::new(Tcp)), None),
                Route::Loopback(addr) => (
                    Some(addr.socket()),
                    straumr_base::Shared::new(Arc::new(Tcp)),
                    None,
                ),
            };
        let changes = source.map(RouteSource::changes);
        let mut way = Way::Recorded(Arc::clone(&origin), home.clone(), RoutePartition::Shared);
        // The first checkout tells the pool what the connector said.
        if let Some(source) = source
            && let Some(router) = source.router()
        {
            call.stage = Some(ConnectStage::Pool);
            let view = host.route_path();
            let question = Question {
                path: view.path().into(),
                changes: source.changes(),
            };
            let recalled = self
                .pool
                .recall(&origin, preferred, question, home, after, &deadline);
            let asked = match in_time(total, &deadline, recalled)? {
                Recalled::Reused(place) => {
                    call.stage = None;
                    return Ok(Acquisition {
                        place,
                        connect_end: end,
                    });
                }
                Recalled::Ask(asked) => asked,
            };
            call.stage = Some(ConnectStage::Connector);
            let routed = home
                .run(async {
                    held_to(&deadline, router.route(view, &deadline))
                        .await
                        .map_err(Error::from)
                })
                .await;
            // An answer that came in time goes to the pool, which judges the time after it.
            let routed = routed.or_else(|error| in_time(total, &deadline, Err(error)))?;
            let (route, next) = routed.into_parts();
            connector = next;
            way = Way::Answer(asked, route);
        }
        // Once more if the dial was ended for this caller while nobody polled it.
        let (stream, ticket) = loop {
            call.stage = Some(ConnectStage::Pool);
            call.dial = None;
            // Of this moment, so that it shares no dial from before a change that it came after.
            let network = Network::of(changes);
            let checkout =
                self.pool
                    .checkout(preferred, way.take_answer(), network, after, &deadline);
            let checkout = in_time(total, &deadline, checkout.await)?;
            let ticket = match checkout {
                Checkout::Reused(r) => {
                    call.stage = None;
                    return Ok(Acquisition {
                        place: r,
                        connect_end: end,
                    });
                }
                Checkout::Dialed(stream, ticket) => break (stream, ticket),
                Checkout::Dial(ticket) => ticket,
            };
            let connection = ticket.connection();
            call.dial = Some(connection);
            let target = Target {
                origin: host.clone(),
                deadline: deadline.clone(),
                address,
                preferred_protocol: preferred,
                context: DialContext::of(connection, cfg.dial.clone()),
                driver: self.driver,
                // Another user can enable h2 in dial without enabling our engine.
                requirement: if cfg!(feature = "h2") {
                    RouteRequirement::Any
                } else {
                    RouteRequirement::Http1
                },
            };
            let connector = connector.clone();
            let work = async move {
                target
                    .connect(connector.as_ref())
                    .await
                    .map_err(Error::from)
            };
            let mut dialing = Dialing::new(ticket, &deadline, work);
            call.connects = dialing.connects();
            let dialed = std::future::poll_fn(|cx| dialing.poll(cx));
            match in_time(total, &deadline, dialed.await)? {
                Dialed::Here(stream, ticket) => break (stream, ticket),
                Dialed::Elsewhere => call.connects = Arc::default(),
            }
        };
        call.connects = Arc::default();
        call.dial = Some(ticket.connection());
        // If this took too long, the connection is there for another request.
        let connected = ticket.connected(stream, cfg, total.clock());
        let reservation = in_time(total, &deadline, connected)?;
        call.stage = None;
        call.dial = None;
        Ok(Acquisition {
            place: reservation,
            connect_end: end,
        })
    }

    // Prove Send here so a caller spawning a request need not traverse
    // the pool and session types again under its own stack of futures.
    pub(super) fn send_until(
        &self,
        req: resume::Outgoing,
        outer: Option<&Cutoff>,
    ) -> impl Future<Output = Result<Response>> + Send {
        let mut call = Connecting::new(req.request().url.origin());
        async move {
            // Once for the whole request: what it leaves with a connection is
            // judged there, on the same time.
            let home = Home::current(self.driver).map_err(|error| call.hop.failure(error))?;
            let clock = self
                .cfg
                .clock
                .clone()
                .map_or_else(|| home.clock(), Ok)
                .map_err(|error| call.hop.failure(error))?;
            let timeout = req.request().timeout.unwrap_or(self.cfg.total_timeout);
            let total = match outer {
                None => Cutoff::after(clock, timeout),
                // Connections are pooled on the client's clock, and are given the
                // end of the request without one.
                Some(outer) if straumr_base::time::same_time(outer.clock(), &clock) => {
                    outer.project(&clock).within(timeout)
                }
                Some(_) => return Err(call.hop.failure(Error::context(ContextError::Clock))),
            };
            let result = total
                .race(
                    self.follow(req, &total, &home, &mut call),
                    Error::new(crate::Reason::TotalTimeout { waiting: None }),
                )
                .await;
            // A request that fails is no event, whatever its reason and its time limit: this goes to
            // the one who made it. What it says of a connection or a dial is told as the end of that.
            within_total(&total, result)
                .map_err(|error| {
                    let error = match (error.connection(), call.dial) {
                        (None, Some(dial)) => error.of_dial(dial),
                        _ => error,
                    };
                    call.hop.failure(error.timed_out_in(call.stage()))
                })
                .map(|finish| finish(call.hop))
        }
    }
    async fn follow(
        &self,
        req: resume::Outgoing,
        total: &Cutoff,
        home: &Home,
        call: &mut Connecting,
    ) -> Result<impl FnOnce(History) -> Response + use<>> {
        let cfg = &self.cfg;
        let mut redirects = RedirectPolicy::new(req.request().redirects.unwrap_or(cfg.redirects));
        let replay = req.request().replay.unwrap_or(cfg.replay);
        let mut attempt = Attempt::Initial;
        let mut prepared = RequestPolicy::admit(req, cfg)?
            .prepare_in_time(total)
            .await?;
        loop {
            if total.expired() {
                return Err(Error::new(crate::Reason::TotalTimeout { waiting: None }));
            }
            let Acquisition {
                place: reserve,
                connect_end,
            } = self
                .acquire(
                    &prepared.head.host,
                    total,
                    home,
                    prepared.route,
                    attempt.floor(),
                    call,
                )
                .await?;
            let hop = &mut call.hop;
            let progress = reserve.progress();
            hop.progress = Some(Arc::clone(&progress));
            let again = (progress.reused()
                && matches!(attempt, Attempt::Initial)
                && replay == Replay::StaleConnection)
                .then(|| prepared.again())
                .flatten();
            // The pool gave out a connection on the same time as `total`.
            let (submission, mut sent) = prepared.submit(redirects.enabled());
            let started = reserve
                .submit(
                    submission,
                    session::Deadlines {
                        connect: connect_end,
                        total: total.end(),
                    },
                )
                .await;
            let (mut head, reader) = match started {
                Ok(answer) => answer,
                Err(error) => {
                    let loss = progress.loss();
                    let repeats = |next: &policy::Hop| {
                        repeats(error.kind(), loss, &next.head.method) && !total.expired()
                    };
                    let Some(next) = again.filter(repeats) else {
                        return Err(error);
                    };
                    straumr_diagnostics::report!(crate::telemetry::Event::HttpReplay {
                        connection: progress.connection(),
                        failure: error.diagnostic()
                    });
                    hop.lose(error);
                    attempt = Attempt::Replacement {
                        newer_than: loss.retired.unwrap_or_else(|| self.pool.lost()),
                    };
                    prepared = next;
                    continue;
                }
            };
            let response = sent.decode.select(&head)?;
            let redirect_refused = match redirects.next(&mut sent, &hop.origin, &mut head, cfg) {
                RedirectStep::Final => None,
                // The response says so to its caller, which is why no event does. Of one
                // that is followed the caller hears nothing.
                RedirectStep::Refused(reason) => Some(reason),
                RedirectStep::Follow {
                    next,
                    origin,
                    cross_origin,
                } => {
                    straumr_diagnostics::report!(crate::telemetry::Event::HttpRedirect {
                        connection: progress.connection(),
                        cross_origin
                    });
                    if !cross_origin
                        && cfg.idle_pool.is_some()
                        && head.drain.is_some_and(|n| {
                            n.get() <= cfg.wire_limit.0.min(crate::tuning::redirect::BYTES)
                        })
                    {
                        drain_redirect(reader, total).await;
                        if total.expired() {
                            return Err(Error::new(Reason::TotalTimeout { waiting: None }));
                        }
                    } else {
                        drop(reader);
                    }
                    hop.origin = Arc::new(origin);
                    hop.redirect();
                    prepared = next.prepare_in_time(total).await?;
                    attempt = Attempt::Initial;
                    continue;
                }
            };
            let (reader, budget, coding) = response.open(
                &mut head,
                reader,
                progress.exchange(),
                sent.decoded_limit,
                cfg.wire_limit,
                cfg.limits.buffered_body,
            );
            let alarm = total.alarm();
            return Ok(move |hop| Response {
                hop,
                status: head.status.into(),
                url: sent.head.host.url().clone(),
                protocol: head.protocol,
                handshake: head.handshake,
                headers: head.headers,
                coding,
                redirect_refused,
                body: ResponseBody::Reading(Reading {
                    reader,
                    total: alarm,
                    budget,
                }),
            });
        }
    }
}

/// Only the engine can return the connection to the pool. Read to its EOF,
/// giving up on a stall or error just as if the reader had been dropped.
async fn drain_redirect(mut reader: Reader, total: &Cutoff) {
    let grace = total.within(crate::tuning::redirect::GRACE);
    let mut alarm = grace.alarm();
    std::future::poll_fn(|cx| {
        let mut buf = [0; 512];
        while !grace.expired() {
            match reader.poll_read(cx, &mut buf) {
                Poll::Ready(Ok(0) | Err(_)) => break,
                Poll::Ready(Ok(_)) => continue,
                Poll::Pending => return alarm.poll(cx),
            }
        }
        Poll::Ready(())
    })
    .await;
}
