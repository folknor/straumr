//! The one way to run two ends in memory against each other, engines or connections, and to say
//! how it went. No test has a loop of its own for that: what one has to see or change on the way
//! goes into the hook for flights, or into an [`Endpoint`] around the real one.
use super::conn::{Engine, Side};
use super::{AlertDescription, Connection, Error, Step};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// Far more than any handshake needs, a busy signer included. It only ends what would never
/// end, so it says nothing about how many flights there should be. Count those in the hook.
const ROUNDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum End {
    Client,
    Server,
}

pub(crate) trait Endpoint {
    /// What it has to say now, nothing if it waits for the peer, and `None` while it waits for
    /// a signer.
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error>;
    /// What it still had to say when it failed.
    fn drain(&mut self) -> Vec<u8>;
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error>;
    /// Whether its handshake was ever completed, also if it has failed since.
    fn complete(&self) -> bool;
}

impl<S: Side> Endpoint for Engine<S> {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        Ok(Some(self.write_tls()))
    }
    fn drain(&mut self) -> Vec<u8> {
        self.write_tls()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.read_tls(wire);
        self.process_new_packets()
    }
    fn complete(&self) -> bool {
        self.is_handshake_complete()
    }
}

impl Endpoint for Connection {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let step = self.drive();
        obey(self, step)
    }
    fn drain(&mut self) -> Vec<u8> {
        self.pop()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.feed(wire).map(drop)
    }
    fn complete(&self) -> bool {
        self.is_handshake_complete()
    }
}

/// A connection whose [`drive`](Connection::drive) is called by the test, which can sign before
/// it, look at the step or wait for a device.
pub(crate) struct Driven<'a, D> {
    pub(crate) conn: &'a mut Connection,
    pub(crate) drive: D,
}

impl<D: FnMut(&mut Connection) -> Result<Step, Error>> Endpoint for Driven<'_, D> {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let step = (self.drive)(self.conn);
        obey(self.conn, step)
    }
    fn drain(&mut self) -> Vec<u8> {
        self.conn.drain()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.conn.incoming(wire)
    }
    fn complete(&self) -> bool {
        self.conn.complete()
    }
}

/// Does what a step of `drive` asks for and nothing else, as a driver would. One that asks for
/// the wrong thing would leave a real driver waiting.
fn obey(conn: &mut Connection, step: Result<Step, Error>) -> Result<Option<Vec<u8>>, Error> {
    let state = (conn.pending_output() > 0, conn.is_handshake_complete());
    match step {
        Ok(Step::WantWrite) => {
            assert!(state.0, "there is nothing to write");
            Ok(Some(conn.pop()))
        }
        Ok(Step::WantSigner(_)) => Ok(None),
        Ok(Step::WantRead) => {
            assert_eq!(state, (false, false), "output waits, or it is complete");
            Ok(Some(Vec::new()))
        }
        Ok(Step::Complete) => {
            assert_eq!(state, (false, true), "output waits, or it is not complete");
            Ok(Some(Vec::new()))
        }
        // That is no end of the connection, but the test has to sign.
        Err(Error::ManualSignatureRequired) => panic!("nobody signs for this end"),
        Err(error) => Err(error),
    }
}

/// How an exchange went that came to an end: both ends are quiet, and either both are complete
/// or one has failed.
#[derive(Debug)]
pub(crate) struct Outcome {
    /// The first error of each end. That it is `Ok` after a failure of the other says only that
    /// it knows of none.
    pub(crate) client: Result<(), Error>,
    pub(crate) server: Result<(), Error>,
    /// Which end failed first.
    pub(crate) first: Option<End>,
    /// All that this one had to say from then on, before the hook saw it. The alert is the last
    /// of it, and there can be messages in front.
    pub(crate) last_words: Vec<u8>,
}

impl Outcome {
    fn of(&mut self, end: End) -> &mut Result<(), Error> {
        match end {
            End::Client => &mut self.client,
            End::Server => &mut self.server,
        }
    }

    fn fail(&mut self, end: End, error: Error) {
        *self.of(end) = Err(error);
        self.first.get_or_insert(end);
    }

    /// Neither end has an error, and so both are complete.
    #[track_caller]
    pub(crate) fn completed(&self) {
        assert!(self.first.is_none(), "the handshake failed: {self:?}");
    }

    /// The error over which `end` refused the handshake: its own, before the other one had any,
    /// and which that one heard of by `alert` and not by an error of its own.
    pub(crate) fn refusal_by(&self, end: End, alert: AlertDescription) -> Option<&Error> {
        let (own, other) = match end {
            End::Client => (&self.client, &self.server),
            End::Server => (&self.server, &self.client),
        };
        match (own, other) {
            (Err(error), Err(heard))
                if self.first == Some(end)
                    && error.peer_alert().is_none()
                    && heard.peer_alert() == Some(alert) =>
            {
                Some(error)
            }
            _ => None,
        }
    }

    /// [`refusal_by`](Self::refusal_by), where anything else is a panic.
    #[track_caller]
    pub(crate) fn refused_by(&self, end: End, alert: AlertDescription) -> Error {
        let refusal = self.refusal_by(end, alert).cloned();
        refusal.unwrap_or_else(|| panic!("not refused by the {end:?} with {alert:?}: {self:?}"))
    }
}

/// An exchange that came to no end, with what is known of it.
#[derive(Debug)]
pub(crate) enum Stall {
    /// Each end waits for the other.
    Silent(Box<Outcome>),
    /// They still had something to say or to wait for after all rounds.
    Endless(Box<Outcome>),
}

/// Carries flights until there are none, `watch` seeing each before it is delivered. It may
/// change it, and an empty one is not delivered. An end that has failed only says what it still
/// had to, the way a host flushes before it closes.
pub(crate) fn attempt(
    client: &mut impl Endpoint,
    server: &mut impl Endpoint,
    mut watch: impl FnMut(End, &mut Vec<u8>),
) -> Result<Outcome, Stall> {
    let mut out = Outcome {
        client: Ok(()),
        server: Ok(()),
        first: None,
        last_words: Vec::new(),
    };
    for _ in 0..ROUNDS {
        let there = turn(
            (End::Client, client),
            (End::Server, server),
            &mut out,
            &mut watch,
        );
        let back = turn(
            (End::Server, server),
            (End::Client, client),
            &mut out,
            &mut watch,
        );
        if there || back {
            continue;
        }
        if out.first.is_some() || (client.complete() && server.complete()) {
            return Ok(out);
        }
        return Err(Stall::Silent(Box::new(out)));
    }
    Err(Stall::Endless(Box::new(out)))
}

/// Whether `from` had something to say or waits for its signer. A flight that the hook empties
/// was said all the same.
fn turn(
    (from, sender): (End, &mut impl Endpoint),
    (to, receiver): (End, &mut impl Endpoint),
    out: &mut Outcome,
    watch: &mut impl FnMut(End, &mut Vec<u8>),
) -> bool {
    let said = if out.of(from).is_ok() {
        sender.outgoing()
    } else {
        Ok(Some(sender.drain()))
    };
    // The alert goes out in the same turn, or a failure after a wait would pass for silence.
    let said = said.unwrap_or_else(|error| {
        out.fail(from, error);
        Some(sender.drain())
    });
    let Some(mut flight) = said else {
        return true;
    };
    if flight.is_empty() {
        return false;
    }
    if out.first == Some(from) {
        out.last_words.extend_from_slice(&flight);
    }
    watch(from, &mut flight);
    if !flight.is_empty()
        && out.of(to).is_ok()
        && let Err(error) = receiver.incoming(&flight)
    {
        out.fail(to, error);
    }
    true
}

/// [`run`] with a hook for the flights, as in [`attempt`].
#[track_caller]
pub(crate) fn run_watched(
    client: &mut impl Endpoint,
    server: &mut impl Endpoint,
    watch: impl FnMut(End, &mut Vec<u8>),
) -> Outcome {
    match attempt(client, server, watch) {
        Ok(out) => {
            assert_eq!(
                out.client.is_ok(),
                out.server.is_ok(),
                "one end does not know that the other failed: {out:?}"
            );
            out
        }
        Err(stall) => panic!("the handshake stalled: {stall:?}"),
    }
}

/// Runs a handshake until both ends are complete or both have an error, and anything else is a
/// panic. So an `Ok` of one end alone says that both are complete. That both have an error does
/// not say that they have the same one: see [`Outcome::refused_by`].
#[track_caller]
pub(crate) fn run(client: &mut impl Endpoint, server: &mut impl Endpoint) -> Outcome {
    run_watched(client, server, |_, _| {})
}

/// Runs a handshake that both ends complete.
#[track_caller]
pub(crate) fn drive_pair(client: &mut impl Endpoint, server: &mut impl Endpoint) {
    run(client, server).completed();
}

/// A HelloRetryRequest carrying only a `cookie` (RFC 8446 §4.2.2).
pub(crate) fn synthetic_cookie_only_hrr_record(cookie: &[u8]) -> Vec<u8> {
    use crate::tls::codec::{CipherSuite, ExtensionType, ServerHello, write_record};
    let hrr_random: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    let mut cookie_body = Vec::new();
    crate::tls::codec::with_len_u16(&mut cookie_body, |b| b.extend_from_slice(cookie));
    let sh = ServerHello {
        random: crate::tls::codec::ServerRandom(hrr_random),
        session_id: Default::default(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::numbered(0x002c), cookie_body),
        ],
    };
    let mut out = Vec::new();
    write_record(
        &mut out,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &sh.encode(),
    )
    .unwrap();
    out
}
