//! In-memory flights for the connection facade and both pairs of engines.
//! Failure tests may inspect both the local error and the delivered alert.
use super::conn::{ClientConnection, ClientConnection12, ServerConnection, ServerConnection12};
use super::{Connection, Error};
use crate::{hash::Sha256, rng::HmacDrbg};
use alloc::vec::Vec;

pub(super) trait Endpoint {
    const ROUNDS: usize = 16;
    fn outgoing(&mut self) -> Result<Vec<u8>, Error>;
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error>;
    fn complete(&self) -> bool;
}

impl Endpoint for Connection {
    const ROUNDS: usize = 64;
    fn outgoing(&mut self) -> Result<Vec<u8>, Error> {
        self.drive()?;
        self.pop()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.feed(wire).map(drop)
    }
    fn complete(&self) -> bool {
        self.is_handshake_complete()
    }
}

macro_rules! endpoints {
    ($($ty:ty),*) => { $(
        impl Endpoint for $ty {
            fn outgoing(&mut self) -> Result<Vec<u8>, Error> { Ok(self.write_tls()) }
            fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
                self.read_tls(wire);
                self.process_new_packets()
            }
            fn complete(&self) -> bool { self.is_handshake_complete() }
        }
    )* };
}
endpoints!(
    ClientConnection,
    ClientConnection12,
    ServerConnection<HmacDrbg<Sha256>>,
    ServerConnection12<HmacDrbg<Sha256>>
);

pub(super) fn try_drive_pair<C: Endpoint>(
    client: &mut C,
    server: &mut impl Endpoint,
) -> Result<(), Error> {
    for _ in 0..C::ROUNDS {
        let c = client.outgoing()?;
        if !c.is_empty() {
            server.incoming(&c)?;
        }
        let s = server.outgoing()?;
        if !s.is_empty() {
            client.incoming(&s)?;
        }
        if c.is_empty() && s.is_empty() && client.complete() && server.complete() {
            return Ok(());
        }
    }
    panic!("handshake stalled");
}

pub(super) fn drive_pair(client: &mut impl Endpoint, server: &mut impl Endpoint) {
    try_drive_pair(client, server).unwrap();
}

pub(super) fn drive_until_error(client: &mut impl Endpoint, server: &mut impl Endpoint) -> Error {
    try_drive_pair(client, server).unwrap_err()
}

/// Require the client specifically to reject the flight.
pub(super) fn drive_until_client_error(
    client: &mut impl Endpoint,
    server: &mut impl Endpoint,
) -> Error {
    for _ in 0..16 {
        let c = client.outgoing().unwrap();
        if !c.is_empty() {
            server.incoming(&c).unwrap();
        }
        let s = server.outgoing().unwrap();
        if !s.is_empty()
            && let Err(e) = client.incoming(&s)
        {
            return e;
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    panic!("client accepted the server flight");
}

/// The outcome of [`run`]: each side's first error, if any.
pub(super) struct Outcome {
    pub(super) client: Result<(), Error>,
    pub(super) server: Result<(), Error>,
}

/// Drives `client` and `server` against each other until both complete or
/// one fails. Bytes a failing side queued (its fatal alert) are still
/// delivered to the peer, the way a host that flushes before closing would.
pub(super) fn run(client: &mut Connection, server: &mut Connection) -> Outcome {
    let mut out = Outcome {
        client: Ok(()),
        server: Ok(()),
    };
    for _ in 0..64 {
        if out.client.is_ok()
            && let Err(e) = client.drive()
        {
            out.client = Err(e);
        }
        let c = client.pop().unwrap();
        if !c.is_empty()
            && out.server.is_ok()
            && let Err(e) = server.feed(&c)
        {
            out.server = Err(e);
        }
        if out.server.is_ok()
            && let Err(e) = server.drive()
        {
            out.server = Err(e);
        }
        let s = server.pop().unwrap();
        if !s.is_empty()
            && out.client.is_ok()
            && let Err(e) = client.feed(&s)
        {
            out.client = Err(e);
        }
        let done = client.is_handshake_complete() && server.is_handshake_complete();
        let failed = out.client.is_err() || out.server.is_err();
        if (done || failed) && c.is_empty() && s.is_empty() {
            break;
        }
    }
    out
}

/// A completed handshake, then one application record each way.
pub(super) fn drive_and_exchange(client: &mut Connection, server: &mut Connection) {
    drive_pair(client, server);
    client.send(b"ping").unwrap();
    server.feed(&client.pop().unwrap()).unwrap();
    assert_eq!(server.recv().unwrap(), b"ping");
    server.send(b"pong").unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    assert_eq!(client.recv().unwrap(), b"pong");
}
