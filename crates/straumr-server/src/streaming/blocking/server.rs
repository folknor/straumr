use super::*;
/// The paths of the Unix sockets that a server has bound. Each is cleaned up as this is dropped.
#[cfg(unix)]
#[derive(Default)]
pub(crate) struct Paths(Vec<crate::local::SocketFile>);
#[cfg(unix)]
impl Paths {
    pub fn bind(
        &mut self,
        path: std::path::PathBuf,
    ) -> io::Result<std::os::unix::net::UnixListener> {
        let (listener, file) = crate::local::bind(path)?;
        self.0.push(file);
        Ok(listener)
    }
    pub fn bindings(&self) -> impl Iterator<Item = straumr_base::ids::BindingId> + '_ {
        self.0.iter().map(|file| file.binding)
    }
}

/// Runs a service on listeners, with settings that were validated.
pub(crate) struct Engine {
    pub startup: Startup,
    pub app: Arc<dyn Service>,
    pub config: Config,
    pub admission: crate::Admission,
    pub retries: crate::blocking::HostRetries,
    pub listener: crate::ListenerId,
    pub worker_idle_timeout: straumr_base::time::Timeout,
    pub poll_retry: crate::NonZeroDuration,
    pub session_output: usize,
    // The listeners go before their paths.
    pub sources: Vec<Source>,
    #[cfg(unix)]
    pub paths: Paths,
    pub events: Events,
}
impl Engine {
    pub fn serve(self) -> io::Result<crate::DrainReport> {
        // On error the listeners must close before their paths are tested for cleanup, so
        // whoever has the ones has the others.
        #[cfg(unix)]
        let behind = Box::new(self.paths);
        #[cfg(not(unix))]
        let behind = Box::new(());
        let events = self.events.sink.weak();
        let threads = Threads::of_server(self.worker_idle_timeout, events);
        // Before the poller, which can have something to report.
        let ready = Listen {
            startup: self.startup,
            behind,
            threads: threads.clone(),
            sources: self.sources,
            first: self.listener,
            events: self.events,
            transport: self.config.transport.clone(),
            admission: self.admission,
            retries: self.retries,
        }
        .ready()?;
        // Dropped however this ends, once the listener has cut off whoever is left.
        let (poller, _watcher) = Poller::start(
            ready.clock().clone(),
            threads.clone(),
            self.poll_retry.get(),
        )?;
        let ready = ready.with_poller(&poller);
        let worker = Arc::new(Worker {
            poller: std::sync::Arc::<_>::clone(&poller),
            threads,
            app: self.app,
            config: self.config,
            admission: self.admission,
            session_output: self.session_output,
        });
        ready.serve(move |unopened, origin| {
            let connection = worker.start(unopened, origin.start);
            move || connection.run(None)
        })
    }
}

struct Worker {
    poller: Arc<Poller>,
    /// The poller's threads, also lent to offloaded work.
    threads: Threads,
    app: Arc<dyn Service>,
    config: Config,
    admission: crate::Admission,
    session_output: usize,
}

impl Worker {
    /// A connection that was just admitted, to be run on its first thread. It
    /// holds the slot itself from here on, wherever it goes.
    fn start(self: &Arc<Self>, unopened: Unopened, start: straumr_base::time::Reading) -> Exec {
        let cell = Arc::new(ParkCell::default());
        let slot = Arc::clone(unopened.slot());
        let (worker, owned, inner) = (
            std::sync::Arc::<_>::clone(self),
            std::sync::Arc::<_>::clone(&slot),
            std::sync::Arc::<_>::clone(&cell),
        );
        let life = Life::attached(&self.config.transport, start, &slot);
        let limits = life.limits().clone();
        let future = Box::pin(async move {
            let mut ending = crate::life::Guard::new(&life);
            let ran = worker.run(unopened, &owned, &life, &inner).await;
            ending.finish(ran);
        });
        Exec {
            future,
            cell,
            poller: Arc::clone(&self.poller),
            call: Arc::new(Call {
                key: slot.seat.key.id,
                made: AtomicBool::new(false),
                poller: Arc::downgrade(&self.poller),
            }),
            leave: crate::streaming::sync::Scope::new(),
            limits,
            crowd: Crowd::default(),
            slot,
        }
    }

    pub(super) async fn run(
        &self,
        unopened: Unopened,
        slot: &Slot,
        life: &Life,
        cell: &ParkCell,
    ) -> Result<(), Failed> {
        let (link, known) = Link::open(unopened, self.admission, life.clone(), &self.config)?;
        let mut info = ContextInfo {
            #[cfg(feature = "tls")]
            tls: known.tls().cloned(),
            ..ContextInfo::default()
        };
        let wire = Direct { link, cell };
        let done = drive(
            wire,
            known.begin(&self.config),
            self.app.as_ref(),
            &self.config,
            &mut info,
            &self.threads,
        );
        let Some((Direct { link, .. }, leftover, handoff)) = done.await? else {
            return Ok(());
        };
        link.io.phase(Phase::Upgrade);
        link.remaining()?;
        // From here on the stream may go anywhere, and the slot with it, so a
        // panic is not left for that to find.
        let _unwinding = Unwinding(slot);
        let mut stream = Stream::new(
            link,
            crate::tuning::StreamTimeouts::upgraded(&self.config.transport),
        );
        let up = |stream: Stream| Upgraded {
            stream,
            leftover,
            info,
        };
        match handoff {
            Handoff::Takeover(session) => {
                let life = stream.link.io.life().clone();
                session(up(stream)).map_err(|error| {
                    // Only this connection can say it was cancelled. The handler
                    // may return an error it got from a different stream.
                    let failure = match life.budget() {
                        Err(reason) => Failed::from(reason),
                        Ok(_) => Failed::application(error),
                    };
                    upgraded(failure)
                })
            }
            Handoff::Session(open) => {
                let outbox = Outbox::new(
                    (slot.socket().clone(), slot.seat.key),
                    &self.poller,
                    stream.link.io.blocking.clone(),
                    life.limits().clone(),
                    (self.session_output, stream.pace.timeout()),
                );
                stream.link.stream.queue(Arc::clone(&outbox));
                let rung = Arc::new(AtomicBool::new(false));
                let notify = Notify {
                    key: slot.seat.key.id,
                    rung: std::sync::Arc::<_>::clone(&rung),
                    poller: Arc::downgrade(&self.poller),
                };
                let open = || open(up(stream), notify);
                let ended = parked(open, rung, cell, Owner(outbox), life).await;
                ended.map_err(upgraded)
            }
        }
    }
}

/// What ended an upgraded connection, whatever has run out since. The stream may
/// be in use on another thread still, and that changes the phase.
fn upgraded(failed: Failed) -> Failed {
    failed.during(Phase::Upgrade)
}
/// Reports a panic of the code that a connection was handed to.
struct Unwinding<'a>(&'a Slot);
impl Drop for Unwinding<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.panicked(Phase::Upgrade);
        }
        // Whoever has the stream now may panic over something else.
        self.0.unwatch();
    }
}
