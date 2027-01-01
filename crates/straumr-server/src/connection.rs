//! Which connection something is about.
#[cfg(test)]
use crate::{ConnectionId, ListenerId};

/// The transport peer of a server request.
#[derive(Clone, Copy, Default)]
pub enum Peer {
    Tcp(std::net::SocketAddr),
    Unix,
    #[default]
    InProcess,
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tcp(_) => "Tcp(..)",
            Self::Unix => "Unix",
            Self::InProcess => "InProcess",
        })
    }
}

#[test]
fn peer_debug_omits_addresses() {
    for address in ["192.0.2.34:51723", "[2001:db8::ad]:51723"] {
        let socket = address.parse().unwrap();
        let peer = Peer::Tcp(socket);
        assert_eq!(format!("{peer:?} {peer:#?}"), "Tcp(..) Tcp(..)");
        assert!(matches!(peer,Peer::Tcp(actual) if actual==socket));
    }
}

/// Stable, ordered names for the connections in a test scenario, including
/// scenarios where another thread looks up the same connection.
#[cfg(test)]
pub(crate) fn test_id(n: u64) -> ConnectionId {
    static IDS: std::sync::LazyLock<[ConnectionId; 100]> =
        std::sync::LazyLock::new(|| std::array::from_fn(|_| ConnectionId::next()));
    IDS[usize::try_from(n).unwrap()]
}
#[cfg(test)]
pub(crate) fn test_key(id: u64, listener: usize) -> ConnectionKey {
    ConnectionKey {
        id: test_id(id),
        listener: ListenerId(listener),
    }
}

/// Identity assigned by an accept loop. A caller driving its own stream can
/// supply a fresh [`crate::ConnectionId::next`] or leave the identity absent.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConnectionInfo {
    pub id: Option<crate::ConnectionId>,
    pub listener: crate::ListenerId,
    pub peer: Peer,
}

/// An admitted connection and the listener it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionKey {
    pub id: crate::ConnectionId,
    pub listener: crate::ListenerId,
}

impl ConnectionKey {
    pub(crate) fn info(self, peer: Peer) -> ConnectionInfo {
        ConnectionInfo {
            id: Some(self.id),
            listener: self.listener,
            peer,
        }
    }
}
