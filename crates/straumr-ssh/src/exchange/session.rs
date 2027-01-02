use super::*;
use crate::{packet::Accepted, settings::Login};
use std::task::Context;

impl<M> Running<M> {
    pub(super) fn payload(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match &mut self.service {
            Service::Login(m) => Ok(m.take_payload()),
            Service::Channel(c) => c.control().map_err(Error::Channel),
            _ => Ok(None),
        }
    }
}

impl<M: Clone> Exchange<'_, M> {
    /// Continue this verified connection. The intended origin, host and
    /// original exchange hash come exclusively from the handshake.
    pub fn login(&mut self, plan: Login<login::Identity>) -> Result<()> {
        let r = self.state.running_mut().ok_or(Error::Unexpected)?;
        if !matches!(r.service, Service::Accepted) {
            return Err(Error::Unexpected);
        }
        let e = r.keys.evidence();
        let dest = login::Destination {
            server: Server {
                host: self.destination.host.clone(),
                port: self.destination.port,
            },
            host: e.host.clone(),
            session: *e.session,
            algorithms: r.keys.algorithms.take(),
        };
        r.service = Service::Login(Box::new(login::Machine::start(plan, dest)));
        self.deadline = Deadline::after(self.now, limits::LOGIN);
        Ok(())
    }

    pub fn renewals(&self) -> u64 {
        self.renewals
    }

    /// Ask for fresh keys at the next turn. Concurrent requests coalesce.
    pub fn renew(&mut self) -> Result<()> {
        if matches!(self.state, Client::Rekey(..)) {
            return Ok(());
        }
        let r = self.state.running_mut().ok_or(Error::Unexpected)?;
        r.renew = Deadline::At(self.now);
        Ok(())
    }

    pub fn channel(&self) -> Option<&channel::Channel<M>> {
        match &self.state.running()?.service {
            Service::Channel(c) => Some(c),
            _ => None,
        }
    }
    fn channel_mut(&mut self) -> Result<&mut channel::Channel<M>> {
        match &mut self.state.running_mut().ok_or(Error::Unexpected)?.service {
            Service::Channel(c) => Ok(c),
            _ => Err(Error::Unexpected),
        }
    }
    pub fn consume_data(&mut self, n: usize) -> Result<()> {
        self.channel_mut()?.consume_data(n).map_err(Error::Channel)
    }
    pub fn send_eof(&mut self) -> Result<()> {
        self.channel_mut()?.send_eof().map_err(Error::Channel)
    }
    pub fn close_channel(&mut self) -> Result<()> {
        self.channel_mut()?.close().map_err(Error::Channel)
    }
    // Do not report a failed setup as successful shutdown, or lose a
    // mandatory reply already sealed when the peer closed.
    pub(crate) fn finished(&self) -> bool {
        self.output.is_none()
            && self.state.running().is_some_and(|r| r.replies.is_empty())
            && self.channel().is_some_and(|c| c.ready() && c.finished())
    }
    pub(crate) fn stalled(&self) -> bool {
        self.channel().is_some_and(|c| {
            c.data().is_some() || self.finished() || (c.refused() && c.sent_close())
        })
    }

    /// Advance time first. One accepted prefix owns one immutable wire packet.
    pub fn send(&mut self, bytes: &[u8], rng: &mut impl CryptoRng) -> Result<Accepted> {
        self.advance(self.now, rng)?;
        if self.output.is_some() {
            return Ok(Accepted::Blocked);
        }
        let Some(r) = self.state.sender() else {
            return Ok(Accepted::Blocked);
        };
        let Service::Channel(c) = &mut r.service else {
            return Err(Error::Unexpected);
        };
        let Some(data) = c.send(bytes).map_err(Error::Channel)? else {
            return Ok(Accepted::Blocked);
        };
        let result =
            r.keys.send.seal(&data.payload, rng).and_then(|wire| {
                Outgoing::new(wire, data.accepted.get()).map_err(|_| Error::Length)
            });
        match result {
            Ok(packet) => {
                self.output = Some(packet);
                self.service_output = true;
                Ok(Accepted::Queued(data.accepted))
            }
            Err(e) => {
                self.close();
                Err(e)
            }
        }
    }

    /// Capture once per raw read, including reads ahead of a write.
    pub fn read_mark(&self) -> ReadState {
        let attempt = match self.state.running().map(|r| &r.service) {
            Some(Service::Login(m)) => m.read_mark(),
            _ => Default::default(),
        };
        ReadState {
            attempt,
            channel: self.channel().and_then(channel::Channel::awaiting),
        }
    }

    /// Advance with the current task's waker. Returns whether signing is pending.
    pub fn poll_session(
        &mut self,
        now: Reading,
        cx: &mut Context<'_>,
        rng: &mut impl CryptoRng,
    ) -> Result<bool> {
        self.advance(now, rng)?;
        if let Some(r) = self.state.running_mut()
            && let Service::Login(m) = &mut r.service
        {
            if let Err(e) = m.advance(cx) {
                self.close();
                return Err(Error::Login(e));
            }
            if m.signing() {
                return Ok(true);
            }
            self.advance(now, rng)?;
        }
        Ok(false)
    }

    /// Untrusted message and language pairs, bounded over the entire login.
    pub fn take_banners(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.banner)
    }

    pub(super) fn deliver(&mut self, r: &mut Running<M>, marked: &Marked<'_, M>) -> Result<()> {
        match &mut r.service {
            Service::Login(m) => match m
                .input(marked.bytes(), self.packet_state.attempt)
                .map_err(Error::Login)?
            {
                login::Event::Continue => {}
                login::Event::Banner(b) => self.banner.push((b.message.into(), b.language.into())),
                login::Event::Authenticated { server_sig_algs } => {
                    r.keys.algorithms = server_sig_algs;
                    r.service = Service::Channel(Box::default());
                }
            },
            Service::Channel(c) => {
                if let Some((success, failure)) = c.awaiting()
                    && [success, failure].contains(&marked.bytes()[0])
                    && self.packet_state.channel != Some((success, failure))
                {
                    return Err(Error::Unexpected);
                }
                if let channel::Event::Reply(payload) = c
                    .input(marked.bytes(), marked.mark().clone())
                    .map_err(Error::Channel)?
                {
                    r.replies.push(payload)?;
                }
            }
            _ => return Err(Error::Unexpected),
        }
        Ok(())
    }
}
