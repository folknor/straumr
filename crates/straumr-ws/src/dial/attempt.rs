use super::*;
impl Dialer {
    pub(super) fn prepare(
        &self,
        url: &str,
        handshake: &crate::opening::client::ClientOptions,
        driver: Driver,
        clock: straumr_base::Shared<dyn Clock>,
    ) -> Result<Opening, DialFailure> {
        let deadline = Cutoff::after(clock, self.timeout);
        // All that can be wrong with the request, before anything is dialled.
        let url = WsUrl::parse(url).map_err(|e| DialFailure {
            connection: None,
            reason: DialError::Url(e),
        })?;
        let origin = connector_origin(&url).map_err(|e| DialFailure {
            connection: None,
            reason: DialError::Url(e),
        })?;
        let source = self.entropy.clone();
        // One number for the connection and for the WebSocket on it.
        let context = DialContext::new(self.options.clone());
        let client = ClientOpening::numbered(
            handshake,
            url.destination(),
            source,
            context.connection().id,
        )
        .map_err(|e| DialFailure {
            connection: Some(context.connection().id),
            reason: match e {
                crate::opening::client::PreparationError::Config(e) => DialError::Config(e),
                crate::opening::client::PreparationError::Allocation(e) => DialError::Allocation(e),
                crate::opening::client::PreparationError::Setup(e) => DialError::ConnectionSetup(e),
            },
        })?;
        let target = Target {
            origin,
            address: self.address,
            preferred_protocol: HttpProtocol::Http1,
            context,
            driver,
            deadline,
            requirement: straumr_dial::RouteRequirement::Tunnel,
        };
        Ok(Opening { target, client })
    }

    pub(super) fn open_blocking(
        &self,
        url: &str,
        handshake: &crate::opening::client::ClientOptions,
    ) -> Result<(Opened, straumr_host::BlockingClock), DialFailure> {
        let clock = match &self.clock {
            Some(clock) => straumr_host::BlockingClock::new(clock.clone()).ok_or(DialFailure {
                connection: None,
                reason: DialError::BlockingClock,
            })?,
            None => straumr_host::BlockingClock::system(),
        };
        let opening = self.prepare(url, handshake, Driver::Blocking, clock.clock().clone())?;
        Ok((future::block_on(self.attempt(opening))?, clock))
    }

    #[cfg(feature = "tokio")]
    pub(super) async fn open(
        &self,
        url: &str,
        handshake: &crate::opening::client::ClientOptions,
    ) -> Result<Opened, DialFailure> {
        let clock = self
            .clock
            .clone()
            .map_or_else(|| Driver::Tokio.try_clock(), Ok)
            .map_err(|_| DialFailure {
                connection: None,
                reason: DialError::Runtime,
            })?;
        let opening = self.prepare(url, handshake, Driver::Tokio, clock)?;
        // A TLS driver wakes who last waited for a read when it is closed, and with the last close
        // of `DialIo` that can come in the middle of the drop of this future.
        straumr_base::wakers::relayed(self.attempt(opening)).await
    }

    async fn attempt(&self, opening: Opening) -> Result<Opened, DialFailure> {
        let connection = Some(opening.target.context.connection().id);
        self.establish(opening)
            .await
            .map_err(|reason| DialFailure { connection, reason })
    }

    async fn establish(&self, opening: Opening) -> Result<Opened, DialError> {
        let Opening { target, client } = opening;
        let connection = target.context.connection().id;
        let deadline = target.deadline.clone();
        let TunnelParts { io, security } = target.connect_tunnel(self.route.connector()).await?;
        let mut io = DialIo::new(io, connection, client, &deadline);
        let tls_peer = security.tls_peer();
        let (driver, protocol) = io
            .open(&deadline)
            .await
            .map_err(|error| upgrade_error(tls_peer, error))?;
        Ok(Opened {
            stream: Connected {
                io: io.into_inner(),
                tls_peer,
                handshake: security.origin_handshake(),
            },
            #[cfg(feature = "tokio")]
            clock: deadline.clock().clone(),
            driver,
            protocol,
        })
    }
}
