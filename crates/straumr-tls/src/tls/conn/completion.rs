//! The end of a handshake: what a verified Finished is worth, and the four operations that
//! complete a connection.
//!
//! Nothing outside of this module can make a [`PeerFinished`] or an [`Established`]. So a
//! connection is complete only after the Finished of its peer was verified, with the evidence of
//! who that is in hand, and after our own last flight was queued.

use super::engine::{Received, RecordLayer, send};
use super::keys12::Keys12;
use super::peer::{ClientIdentity, VerifiedServer};
use super::record12::Records12;
use super::record13::ConnectionCore;
use crate::tls::codec::{Finished, hs_type};
use crate::tls::crypto::Sender;
use crate::tls::crypto::aead12::RecordCrypter12;
use crate::tls::crypto::{Secret, TrafficSecret, Transcript, tls_exporter};
use crate::tls::{CertChain, Due, Error};
use alloc::boxed::Box;
use alloc::vec::Vec;

/// What a peer showed of itself, for whoever asks once the handshake is complete.
pub(super) enum Shown {
    None,
    Client(CertChain),
    Server(super::peer::ServerCertificates),
}

/// The evidence of who a peer is.
pub(super) trait PeerEvidence {
    /// What the peer's Finished says in TLS 1.2.
    const FINISHED12: Sender;
    fn into_shown(self) -> Shown;
}

/// The peer has shown that it saw the handshake as we did, and `P` is who it is.
pub(super) struct PeerFinished<P>(P);

impl<P: PeerEvidence> PeerFinished<P> {
    /// `secret` is the handshake traffic secret of the peer. RFC 8446 §4.4.4: an incorrect
    /// Finished MUST terminate the connection with `decrypt_error`.
    pub(super) fn tls13(
        peer: P,
        secret: &TrafficSecret,
        transcript: &mut Transcript,
        message: Received<'_>,
    ) -> Result<Self, Error> {
        message.require(hs_type::FINISHED, Due::Finished)?;
        secret.verify_finished(&transcript.current_hash(), message.body())?;
        transcript.update(message.raw());
        Ok(Self(peer))
    }

    /// One that has not even the length of a Finished is told that first, and then whether it
    /// came under the new key.
    pub(super) fn tls12(
        peer: P,
        keys: &Keys12,
        records: &Records12,
        transcript: &mut Transcript,
        message: Received<'_>,
    ) -> Result<Self, Error> {
        message.require(hs_type::FINISHED, Due::Finished)?;
        let body = Finished::decode_tls12(message.body())?;
        records.check_changed()?;
        keys.verify(P::FINISHED12, transcript, body)?;
        transcript.update(message.raw());
        Ok(Self(peer))
    }
}

#[cfg(test)]
impl<P> PeerFinished<P> {
    /// For a Finished that nobody verified.
    pub(super) fn for_test(peer: P) -> Self {
        Self(peer)
    }
}

/// What a complete handshake leaves behind.
pub(crate) struct Established {
    shown: Shown,
    exporter: Exporter,
}

/// What an application exports from.
enum Exporter {
    Tls13(Box<Secret>),
    Tls12(Box<Keys12>),
    /// A TLS 1.2 handshake without `extended_master_secret`. Its master secret is not bound to
    /// it, so nothing is exported, and nothing else needs the secret.
    Unbound,
}

impl Exporter {
    fn of(keys: Box<Keys12>) -> Self {
        if keys.hello.extended {
            Self::Tls12(keys)
        } else {
            Self::Unbound
        }
    }
}

impl Established {
    fn new(PeerFinished(peer): PeerFinished<impl PeerEvidence>, exporter: Exporter) -> Self {
        Self {
            shown: peer.into_shown(),
            exporter,
        }
    }

    /// A TLS 1.3 client, whose Finished ends its flight. `handshake` and `application` are its
    /// own secrets.
    pub(super) fn client13(
        records: &mut ConnectionCore,
        transcript: &Transcript,
        handshake: &TrafficSecret,
        application: Box<TrafficSecret>,
        exporter: Box<Secret>,
        server: PeerFinished<VerifiedServer>,
    ) -> Result<Self, Error> {
        let verify = handshake.finished_verify_data(&transcript.current_hash());
        records.emit_handshake(&Finished(verify.as_slice()).encode())?;
        // The whole flight must be queued before the handshake may count as complete.
        records.open_application_write(application)?;
        Ok(Self::new(server, Exporter::Tls13(exporter)))
    }

    /// A TLS 1.3 server, whose flight went out first. `read` and `write` are the application
    /// secrets of the client and its own.
    pub(super) fn server13(
        records: &mut ConnectionCore,
        read: Box<TrafficSecret>,
        write: Box<TrafficSecret>,
        exporter: Box<Secret>,
        client: PeerFinished<ClientIdentity>,
    ) -> Result<Self, Error> {
        records.install_application(&client, read, Some(write))?;
        Ok(Self::new(client, Exporter::Tls13(exporter)))
    }

    /// A TLS 1.2 client, whose flight went out first.
    pub(super) fn client12(
        records: &mut Records12,
        keys: Box<Keys12>,
        server: PeerFinished<VerifiedServer>,
    ) -> Result<Self, Error> {
        records.open_application()?;
        Ok(Self::new(server, Exporter::of(keys)))
    }

    /// A TLS 1.2 server, which has its `ChangeCipherSpec` and its Finished still to send. The
    /// latter is under `write`.
    pub(super) fn server12(
        records: &mut Records12,
        mut transcript: Transcript,
        keys: Box<Keys12>,
        write: Box<RecordCrypter12>,
        client: PeerFinished<ClientIdentity>,
    ) -> Result<Self, Error> {
        records.change_write_key(write)?;
        let finished = keys.finished(Sender::Server, &transcript);
        send(records, &mut transcript, &finished)?;
        records.open_application()?;
        Ok(Self::new(client, Exporter::of(keys)))
    }

    pub(crate) fn peer_certificates(&self) -> Option<&CertChain> {
        match &self.shown {
            Shown::None => None,
            Shown::Client(chain) => Some(chain),
            Shown::Server(server) => Some(server.chain()),
        }
    }

    /// By position in [`peer_certificates`](Self::peer_certificates). A certificate past the
    /// end has none.
    pub(crate) fn peer_ocsp_responses(&self) -> &[Option<Vec<u8>>] {
        match &self.shown {
            Shown::Server(server) => server.responses(),
            _ => &[],
        }
    }

    #[cfg(test)]
    pub(crate) fn peer_stapled_crl(&self) -> Option<&[u8]> {
        match &self.shown {
            Shown::Server(server) => server.stapled().crl,
            _ => None,
        }
    }

    /// Whether RFC 7627 was negotiated, in TLS 1.2.
    pub(crate) fn extended_master_secret(&self) -> Option<bool> {
        match self.exporter {
            Exporter::Tls13(_) => None,
            Exporter::Tls12(_) => Some(true),
            Exporter::Unbound => Some(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn master_secret(&self) -> Option<&crate::tls::secret::MasterSecret> {
        match &self.exporter {
            Exporter::Tls12(keys) => Some(&keys.master),
            _ => None,
        }
    }

    /// See [`Engine::tls_exporter`](super::engine::Engine::tls_exporter).
    pub(super) fn export(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        match &self.exporter {
            Exporter::Tls13(secret) => {
                tls_exporter(secret, label, context.unwrap_or_default(), out)
            }
            Exporter::Tls12(keys) => keys.export(label, context, out),
            Exporter::Unbound => Err(Error::Exporter(
                crate::tls::ExporterFault::NoExtendedMasterSecret,
            )),
        }
    }
}
