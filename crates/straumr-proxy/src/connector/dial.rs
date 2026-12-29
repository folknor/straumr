//! One route, from dial through proxy TLS and negotiation.
use super::*;
impl ProxyConnector {
    pub(super) async fn direct(
        &self,
        attempt: &Arc<Attempt>,
        target: &Target,
        means: &Means,
    ) -> Result<Reached> {
        let peer = (&*target.host(), target.port());
        let network = self.network.as_ref();
        let stream = attempt.dial(network, DialTarget::Origin, peer, means);
        Ok(Reached::Target(Unclaimed::new(Inner::Plain(stream.await?))))
    }

    pub(super) async fn via_proxy(
        &self,
        means: &Means,
        mode: Mode,
        choice: Choice,
        seen: &AttemptProgress,
        own: Weak<dyn Helped>,
    ) -> Result<Reached> {
        let attempt = Arc::clone(&seen.attempt);
        let proxy = &seen.proxy;
        let admit = || self.admit(seen.place, proxy, Some(Weak::clone(&own)));
        attempt.start(ConnectStep::Login)?;
        let provider = choice.select(self, proxy);
        if let Some(forward) = mode.prepare(self, proxy, provider.as_ref()).await? {
            let io = self.reach(means, seen).await?;
            return Ok(Reached::Forward(io, forward));
        }
        seen.tunnel.store(true, Relaxed);
        let mut destinations =
            super::destinations::Destinations::prepare(self, means, seen).await?;
        // A provider that logs in as somebody else needs none, unless the proxy wants
        // something that only the credentials can answer.
        let mut permit = if !needs_password_gate(provider.as_ref()) {
            None
        } else {
            admit().await?
        };
        let nonces = match &permit {
            Some(permit) => permit.nonces(),
            None => match self.shared.logins.nonces(proxy) {
                Ok(history) => history,
                // Only an independent provider can defer admission. A later
                // request for the configured identity still needs a permit.
                Err(Error::LoginCapacity) if !needs_password_gate(provider.as_ref()) => {
                    Arc::default()
                }
                Err(error) => return Err(error),
            },
        };
        loop {
            // Before the request is made: that can use up a Digest nonce count.
            attempt.start(ConnectStep::Login)?;
            // The connection before gave up its turn, and the proxy can ask this one
            // for the password.
            if destinations.renew(permit.as_ref()) {
                permit = admit().await?;
                attempt.start(ConnectStep::Login)?;
            }
            let mut handshake = Handshake::selected(
                proxy,
                &destinations.current,
                self.limits,
                provider.clone(),
                Arc::clone(&self.entropy),
                Arc::clone(&nonces),
            )?;
            let result = loop {
                let mut tunnel = self.reach(means, seen).await?;
                let io = tunnel.get_mut();
                match negotiate(io, &mut handshake, seen, &mut permit, admit).await {
                    Ok(Progress::Open) => break Ok(tunnel),
                    Ok(Progress::Reconnect) => handshake.reconnected()?,
                    Err(e) => break Err(e),
                }
            };
            match result {
                Err(Error::Socks(reply)) => destinations.retry(reply, seen)?,
                other => return other.map(Reached::Target),
            }
        }
    }
    /// A stream to the proxy itself.
    async fn reach(&self, means: &Means, seen: &AttemptProgress) -> Result<Unclaimed<Inner>> {
        let proxy = &seen.proxy;
        let host = bare(&proxy.address.host);
        let offer: &[&[u8]] = &[straumr_tls::ALPN_HTTP_11];
        // Built before the proxy is dialled, so a TLS setting that cannot be
        // used (roots that fail to load, a failing factory) reaches nobody
        // and is final.
        let attempt = Arc::clone(&seen.attempt);
        let session = if proxy.scheme().secure() {
            attempt.start(ConnectStep::ProxyTls)?;
            let session = self.proxy_tls.client(&host, offer).await;
            Some(session.map_err(Error::ProxyTlsSetup)?)
        } else {
            None
        };
        attempt.start(ConnectStep::Dial(DialTarget::Proxy, DialStep::Lookup))?;
        // Not when the attempt began: many can have waited one after the other for a turn
        // with the login, and what one found out counts for the next.
        let wait = seen.down.before(proxy, seen.reader.share);
        // That of the last connection ends outside of the lock, since it takes another one.
        let last = seen.wait.lock().replace(wait);
        drop(last);
        seen.heard.store(false, Relaxed);
        seen.reach.advance(Reach::Dialing);
        let (network, peer) = (self.network.as_ref(), (&*host, proxy.port()));
        let socket = attempt
            .dial(network, DialTarget::Proxy, peer, means)
            .await?;
        let Some(session) = session else {
            // The greeting of SOCKS 5 names no target, so who is silent on that is silent
            // to everybody. With the others there is nothing to tell a proxy by between
            // its connection and its answer for a target.
            if !matches!(proxy.scheme().protocol(), crate::proxy::Protocol::Socks5(_)) {
                seen.reach.advance(Reach::ProxyReady);
                seen.no_longer_down();
            }
            return Ok(Unclaimed::new(Inner::Plain(socket)));
        };
        attempt.start(ConnectStep::ProxyTls)?;
        let socket = Heard {
            socket,
            first_byte: Some(Arc::clone(&seen.reach)),
            handshake: Some(Arc::clone(&seen.attempt)),
        };
        match session.open(socket).await {
            Ok(mut tls) => {
                tls.get_mut().handshake = None;
                // First, since an observer can take its time: whoever judges the attempt
                // meanwhile must not take the proxy to be silent.
                seen.answered();
                // Also if it is too late, or another route is used. This is about the proxy.
                if let Some(info) = tls.connection().handshake_info() {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyTlsEstablished {
                        route: seen.place,
                        handshake: info.diagnostic(),
                    });
                }
                Ok(Unclaimed::new(Inner::Tls(Box::new(tls))))
            }
            Err(source) => Err(Error::ProxyTls {
                fault: fault(&source),
                source,
            }),
        }
    }
}
