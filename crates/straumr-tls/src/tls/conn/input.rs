//! What may come next: each message as it is, what a state waits for, and what the record layer is
//! told of that.

use crate::signature_registry::SignatureScheme;
use crate::tls::codec::{ReceivePhase, read_handshake};
use crate::tls::{
    CertificateMessageLimit, Due, Error, HandshakeMessage, InternalFault, ProtocolFault,
};
use alloc::vec::Vec;

/// What the handshake says about the next records. The rest a record layer knows itself.
#[derive(Clone, Copy)]
pub(crate) struct Inbound {
    /// How long the peer's Certificate message may be, where one is due.
    pub(super) certificate: Option<CertificateMessageLimit>,
    pub(super) phase: ReceivePhase,
}

impl Inbound {
    /// While the server signs, even a single byte of a new message is too early.
    pub(super) fn admit_beginning(self, begun: Option<HandshakeMessage>) -> Result<(), Error> {
        if let (ReceivePhase::SigningServer, Some(kind)) = (self.phase, begun) {
            return Err(ProtocolFault::BeforeServerFinished(kind).into());
        }
        Ok(())
    }
}

/// A handshake message of the peer.
#[derive(Clone, Copy)]
pub(crate) struct Received<'a> {
    /// Exactly one framed message, including the bytes hashed by the transcript.
    name: HandshakeMessage,
    raw: &'a [u8],
}

impl<'a> Received<'a> {
    pub(super) fn read(raw: &'a [u8]) -> Result<Self, Error> {
        let (name, body) = read_handshake(raw)?;
        if body.len() + crate::tls::codec::HANDSHAKE_HEADER_LEN != raw.len() {
            return Err(name
                .field(crate::tls::HandshakeField::Body)
                .breaks(crate::tls::FormRule::Trailing));
        }
        Ok(Self { name, raw })
    }

    pub(super) fn body(self) -> &'a [u8] {
        &self.raw[crate::tls::codec::HANDSHAKE_HEADER_LEN..]
    }

    pub(super) fn raw(self) -> &'a [u8] {
        self.raw
    }

    pub(super) fn name(&self) -> HandshakeMessage {
        self.name
    }
}

/// Each turn determines both reassembly and the diagnostic on an unexpected message.
/// A signing client can hear post-handshake messages. A signing server cannot.
pub(crate) enum Input<'a> {
    Certificate(CertificateMessageLimit),
    CertificateAfterRequest(CertificateMessageLimit),
    CertificateOrRequest(CertificateMessageLimit),
    Message(Due),
    ClientSignature(&'a Unsigned),
    ServerSignature(&'a Unsigned),
}
impl<'a> Input<'a> {
    pub(super) fn limit(&self) -> Option<CertificateMessageLimit> {
        match self {
            Self::Certificate(n)
            | Self::CertificateAfterRequest(n)
            | Self::CertificateOrRequest(n) => Some(*n),
            _ => None,
        }
    }
    pub(super) fn unsigned(self) -> Option<&'a Unsigned> {
        match self {
            Self::ClientSignature(u) | Self::ServerSignature(u) => Some(u),
            _ => None,
        }
    }
    pub(super) fn accept(self, message: Received<'_>) -> Result<Branch, Error> {
        use HandshakeMessage as M;
        let m = message.name();
        let due = match self {
            Self::ServerSignature(_) | Self::ClientSignature(_) => {
                return Err(InternalFault::HandshakeState.into());
            }
            Self::CertificateAfterRequest(_) | Self::Message(Due::ServerHelloDone)
                if m == M::CertificateRequest =>
            {
                return Err(ProtocolFault::Repeated(m).into());
            }
            Self::Certificate(_) | Self::CertificateAfterRequest(_) => Due::Certificate,
            Self::CertificateOrRequest(_) => Due::CertificateOrRequest,
            Self::Message(due) => due,
        };
        due.accept(m)
    }
}

/// The optional message precedes the required one without displacing it.
#[derive(Clone, Copy)]
pub(crate) enum Branch {
    Required,
    Optional,
}

impl Due {
    pub(super) fn accept(self, m: HandshakeMessage) -> Result<Branch, Error> {
        use HandshakeMessage as M;
        let required = match self {
            Self::CertificateOrRequest | Self::HelloDoneOrRequest if m == M::CertificateRequest => {
                return Ok(Branch::Optional);
            }
            Self::StatusOrKeyExchange if m == M::CertificateStatus => return Ok(Branch::Optional),
            Self::CertificateOrRequest | Self::Certificate => M::Certificate,
            Self::StatusOrKeyExchange | Self::ServerKeyExchange => M::ServerKeyExchange,
            Self::HelloDoneOrRequest | Self::ServerHelloDone => M::ServerHelloDone,
            Self::ClientHello => M::ClientHello,
            Self::ServerHello => M::ServerHello,
            Self::EncryptedExtensions => M::EncryptedExtensions,
            Self::CertificateVerify => M::CertificateVerify,
            Self::ClientKeyExchange => M::ClientKeyExchange,
            Self::Finished => M::Finished,
        };
        if m == required {
            Ok(Branch::Required)
        } else {
            Err(ProtocolFault::OutOfTurn(m, self).into())
        }
    }
}

/// A signature that a handshake waits for.
pub(crate) struct Unsigned {
    pub(super) scheme: SignatureScheme,
    pub(super) content: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn received_covers_exactly_one_frame() {
        let pair = &[255, 0, 0, 1, 7, 20, 0, 0, 0];
        let first = Received::read(&pair[..5]).unwrap();
        assert_eq!(first.name(), HandshakeMessage::Unknown(255));
        assert_eq!(first.body(), &[7]);
        assert_eq!(first.raw(), &pair[..5]);
        assert!(Received::read(pair).is_err());
        assert!(Received::read(&pair[..4]).is_err());
    }
}
