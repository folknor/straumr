use super::*;
/// The resources of one admitted connection. The seat enters Life only
/// on first poll, inside the task that reports cancellation and panic.
pub(super) struct Session {
    pub(super) info: ContextInfo,
    pub(super) cfg: Arc<Config>,
    pub(super) app: Arc<dyn Service>,
    pub(super) threads: Threads,
    pub(super) wake: Arc<Notify>,
    #[cfg(feature = "h2")]
    pub(super) alive: async_channel::Sender<()>,
}
impl Session {
    pub(super) async fn run<
        I: Setup,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(I, Handshake) -> F,
        F: Future<Output = Result<Opened<S>, Failed>>,
    >(
        self,
        seat: crate::admission::Seat<Tokio>,
        start: straumr_base::time::Reading,
        whose: Whose,
        stream: I,
        handshake: Handshake,
        accept: Arc<H>,
    ) {
        let key = seat.key;
        let life = Life::task(&self.cfg.transport, start, Arc::new(seat), whose);
        let mut running = Guard::new(&life);
        let result = std::panic::AssertUnwindSafe(async {
            let task = std::pin::pin!(self.serve(&life, key, stream, handshake, accept));
            let settled = |ended: &Ended| *ended == Ended::Cut;
            bounded(&life, settled, task).await
        })
        // panic: reported, and dropped below.
        .catch_unwind()
        .await;
        match result {
            Ok(Ok(_)) => running.finish(Ok(())),
            Ok(Err(unfinished)) => {
                let failed = life.interrupted(unfinished);
                running.finish(failed.map_or(Ok(()), Err));
            }
            Err(payload) => {
                running.finish(Ok(()));
                life.whose().panicked(life.current());
                discard(payload);
            }
        }
    }
    async fn serve<
        I: Setup,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(I, Handshake) -> F,
        F: Future<Output = Result<Opened<S>, Failed>>,
    >(
        self,
        life: &Life,
        key: crate::ConnectionKey,
        stream: I,
        handshake: Handshake,
        accept: Arc<H>,
    ) -> Result<Ended, Failed> {
        let Self {
            info,
            cfg,
            app,
            threads,
            wake,
            #[cfg(feature = "h2")]
            alive,
        } = self;
        let stop = life.token();
        let setup = stream.setup(cfg.transport.tcp, cfg.transport.write_timeout, hides::<S>());
        let beside = setup.map_err(Failed::socket_setup)?;
        life.phase(Phase::Handshake);
        // The hook goes no further once it is not wanted any more.
        let opened = tokio::select! {
            biased;
            _ = stop.stopped() => return Ok(Ended::Cut),
            _ = wake.notified() => return Ok(Ended::Cut),
            // Boxed, since the connection has no more use for it after that.
            r = Box::pin(accept(stream, handshake)) => r?,
        };
        // The handshake has a budget of its own, which may outlast
        // the connection's. No request is served then.
        if let Err(over) = life.alive() {
            // It may have been called back meanwhile.
            if life.woken() {
                return Ok(Ended::Cut);
            }
            return Err(over.into());
        }
        let (stream, known, _) = opened
            .of(Some(key))
            .map_err(|elsewhere| Failed::application(elsewhere.into()))?;
        #[cfg(feature = "tls")]
        if let Some(info) = known.tls() {
            life.whose().secured(info);
        }
        let host = Host {
            tcp: Below::of(beside),
            life: life.clone(),
            wake,
            owner: ListenerOwner {
                #[cfg(feature = "h2")]
                shared: h2::Shared {
                    app: Arc::clone(&app),
                    alive,
                },
            },
            threads: &threads,
            known: &known,
        };
        let served = connection(stream, app.as_ref(), &cfg, info, host).await?;

        Self::upgrade(life, &cfg, served).await
    }
    async fn upgrade<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        life: &Life,
        cfg: &Config,
        served: Over<S, ListenerOwner>,
    ) -> Result<Ended, Failed> {
        if let Some((up, session, beside)) = served {
            life.alive()?;
            life.phase(Phase::Upgrade);
            let up = Upgraded {
                stream: Stream::new(up.stream).taken(&cfg.transport, beside),
                leftover: up.leftover,
                info: up.info,
            };
            let done = session(up).await;
            done.map_err(|e| Failed::application(e).during(Phase::Upgrade))?;
        } else if life.evicted() {
            return Ok(Ended::Cut);
        }
        Ok(Ended::Served)
    }
}
