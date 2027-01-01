use super::*;
/// Read what has arrived, for a look at the peer.
pub(super) fn arrived(
    link: &mut Link<Transport>,
    buf: &mut [u8],
    (left, end): (straumr_base::time::Remaining, Deadline),
    reads: &mut usize,
) -> Transfer<Probe<usize>> {
    link.arrived(buf, (left.min(link.write_timeout().budget()), end), reads)
}
/// Look whether the peer is still there, which `owes` so much of a request body,
/// and what to wait for before the next look. None if that is to come at once.
pub(super) fn look(
    link: &mut Link<Transport>,
    owes: Option<u64>,
) -> Result<Option<Interest>, Failed> {
    let found = link.look(owes, |io| io.rest().map_err(Failed::from), arrived)?;
    // Also if there is no room for input. The peer may wait for it.
    let Some(room) = offer(link).map_err(departed)? else {
        return Ok((found != Found::More).then_some(Interest::Retry));
    };
    Ok(match found {
        Found::More => None,
        Found::Interrupted => Some(Interest::Retry),
        Found::Quiet => Some(Interest::Duplex { input: true, room }),
        Found::Full if room => Some(Interest::Duplex { input: false, room }),
        Found::Full => Some(Interest::Called),
    })
}
/// None after an interruption. Neither room nor input readiness is promised then.
pub(super) fn offer(link: &Link<Transport>) -> Transfer<Option<bool>> {
    match link.offer() {
        Err(Halt::Lost(error)) if crate::time::interrupted(&error) => Ok(None),
        result => result.map(Some),
    }
}
/// Who has the link of a connection whose client is watched.
enum Watched<'a> {
    Link(&'a mut Link<Transport>),
    Lent(&'a Lent),
}
impl Watched<'_> {
    /// Before the application's turn. The next look needs to know.
    pub(super) fn turn(&self) -> usize {
        match self {
            Self::Link(_) => 0,
            Self::Lent(lent) => lent.turn(),
        }
    }
    pub(super) fn look(
        &mut self,
        cx: &Context<'_>,
        turn: usize,
    ) -> Result<Option<Interest>, Failed> {
        match self {
            Self::Link(link) => look(link, Some(0)),
            Self::Lent(lent) => lent.look(cx, turn),
        }
    }
}
/// Wait for `work` of the application's, until the connection is over, or until
/// its `peer` has left if that is watched. Whether it is over is looked at before
/// every poll, so none begins after the end was seen.
async fn attend<T>(
    cell: &ParkCell,
    life: &Life,
    mut peer: Option<Watched<'_>>,
    work: impl Future<Output = T>,
) -> Result<T, Failed> {
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        life.budget()?;
        let turn = peer.as_ref().map_or(0, Watched::turn);
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Ok(done));
        }
        let Some(peer) = &mut peer else {
            return cell.wait(Ask::called());
        };
        match peer.look(cx, turn)? {
            None => {
                straumr_base::time::repoll(cx.waker());
                cell.wait(Ask::called())
            }
            // As there: a stop is no news to the application.
            Some(interest) => cell.wait(Ask::Application(interest)),
        }
    })
    .await
}

/// The wire of a connection whose thread may block. During an exchange the
/// request body has the link, and this is gone. It is made anew once the link is back.
pub(super) struct Direct<'a> {
    pub(super) link: Link<Transport>,
    pub(super) cell: &'a ParkCell,
}

/// What takes a connection over here.
pub(super) enum Handoff {
    Takeover(Takeover),
    Session(Opening),
}
/// The thread of the connection may block. Only [`Direct`] says so.
pub(super) struct InPlace(pub(super) ());
impl<'a> Wire for Direct<'a> {
    const BLOCKING: bool = true;
    type Http2 = &'a Http2;
    type Handoff = Handoff;
    fn life(&self) -> &Life {
        self.link.io.life()
    }
    async fn read(&mut self, b: &mut [u8], d: Wait) -> Transfer<usize> {
        let read = self.link.read(b, d);
        self.link.io.settle(read)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Wait,
        shrink: &mut (dyn FnMut() + Send),
    ) -> Transfer<usize> {
        loop {
            if self.link.io.called_back() {
                return Err(Halt::CalledBack);
            }
            let link = &mut self.link;
            let read = link.try_read(b, d, link.write_timeout());
            let now = link.now();
            // An error comes before the time: a connection that is over is
            // not to be answered.
            let read = read.and_then(|n| crate::time::left(d.0, now, d.1).map(|_| n));
            let room = match link.io.settle(read)? {
                Probe::Done(n) => return Ok(n),
                Probe::Interrupted => None,
                Probe::Blocked => {
                    shrink();
                    link.io.settle(offer(link))?
                }
            };
            // The server may have called it back since the look above, and that is no failure.
            let end = link.io.life().limits().deadline().map_err(Halt::Over);
            let ask = Ask::Idle {
                times: Times {
                    wake: Deadline::Never,
                    end: d
                        .0
                        .earlier(link.io.settle(end)?)
                        .unwrap_or(Deadline::At(now)),
                    // real-time: a signal can interrupt a ready socket.
                    look: room.is_none().then(|| SystemWake::after(endpoint::PACE)),
                },
                interest: match room {
                    Some(false) => Interest::Input,
                    _ => Interest::Duplex {
                        input: room.is_some(),
                        room: room.is_some(),
                    },
                },
            };
            self.cell.park(ask).await;
        }
    }
    fn write_policy(&self, timeout: straumr_base::time::Timeout) -> io::Result<()> {
        self.link.io.write_policy(timeout)
    }
    async fn write(&mut self, b: &[u8], d: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        self.link.write(b, d)
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        self.link.close(goodbye)
    }
    async fn handle<T>(
        &mut self,
        _owes: impl FnMut(&Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        let Self { link, cell } = self;
        let life = link.io.life().clone();
        let watched = link
            .on_disconnect
            .watches(crate::streaming::config::WorkPhase::Handler);
        let peer = watched.then_some(Watched::Link(link));
        let done = attend(cell, &life, peer, work).await;
        done.map_err(|failed| failed.during(Phase::Handler))
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        Some(&mut self.link.ahead)
    }
    async fn exchange(
        self,
        c: &mut ServerConn,
        app: &dyn Service,
        cfg: &Config,
        req: crate::streaming::request::Pending,
        state: Arc<UploadState>,
    ) -> Result<(Self, Reply), Failed> {
        // The upload has the connection meanwhile, and whoever waits for that
        // has the upload.
        let (life, leave) = (self.link.io.life().clone(), self.leave());
        let Self { link, cell } = self;
        let upload = Upload {
            link,
            conn: std::mem::take(c),
            pump: cfg.pump(&state)?,
            state: Arc::clone(&state),
            rest: Vec::new(),
            at: 0,
            ended: false,
            broken: None,
        };
        let lease = Lease(Arc::new(Lent {
            upload: TellingMutex::new(Some(upload)),
            state: Arc::clone(&state),
            begun: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
        }));
        let borrowed = Borrowed {
            lent: Arc::clone(&lease.0),
            threads: req.threads.clone(),
            waiting: None,
            yield_every: crate::tuning::streaming::UPLOAD_READS,
            reads: 0,
        };
        let req = req.attach(Body::new(Box::new(borrowed), Arc::clone(&state)));
        let watched = cfg
            .on_disconnect
            .watches(crate::streaming::config::WorkPhase::Handler);
        let peer = watched.then_some(Watched::Lent(&lease.0));
        // It goes after the reason is told, and may hold a reader of a reply.
        let mut work = std::pin::pin!(app.dispatch(req, leave));
        let reply = attend(cell, &life, peer, work.as_mut()).await;
        // What a look has found says so already.
        let reply = reply.map_err(|failed| match failed.phase {
            Some(_) => failed,
            None => state.lose_wire(Phase::Handler, failed),
        });
        // Only now is it what ends the exchange, and `work` has yet to go, as has a reply that
        // does not count.
        let ended = |failed: Failed| failed.shared(|lost| state.reports.reply.end(lost));
        let Some(upload) = lease.recall() else {
            // Nobody else takes it. The body is closed by now, so this is not for its reader.
            let gone = io::Error::other(crate::DriverFault::LostLease);
            return Err(ended(Failed::internal(gone).at(Phase::Handler)));
        };
        *c = upload.conn;
        if let Some(failed) = upload.broken {
            return Err(ended(failed));
        }
        let link = upload.link;
        match reply {
            Ok(reply) => Ok((Self { link, cell }, reply)),
            Err(failed) => Err(ended(failed)),
        }
    }
    fn takes(&self, upgrade: Upgrade) -> Result<Handoff, Upgrade> {
        match upgrade {
            Upgrade::Takeover(session) => Ok(Handoff::Takeover(session)),
            Upgrade::Session(open) => Ok(Handoff::Session(open)),
            other => Err(other),
        }
    }
    #[cfg(feature = "h2")]
    fn multiplex(
        self,
        http2: Self::Http2,
        start: h2::Start<'_>,
    ) -> impl Future<Output = Result<(), Failed>> {
        self.link.io.life().never_waits();
        h2::serve(line::Line::new(self), http2, start)
    }
    #[cfg(not(feature = "h2"))]
    async fn multiplex(self, never: Self::Http2) -> Result<(), Failed> {
        match *never {}
    }
}
impl Sources for Direct<'_> {
    type Inline = InPlace;
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        self.link.pull(r, b, arrived)
    }
    fn patience(
        &self,
    ) -> Option<(
        crate::streaming::quiet::Patience,
        straumr_base::Shared<dyn Clock>,
    )> {
        Some(self.link.terms())
    }
    fn inline(&self) -> Option<InPlace> {
        Some(InPlace(()))
    }
}
