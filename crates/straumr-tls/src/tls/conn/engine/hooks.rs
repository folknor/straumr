//! What tests ask of an engine, and do to one, that nothing else does.

use super::*;
use crate::tls::NamedGroup;
use crate::tls::conn::client::{Client13, ClientState};
use crate::tls::conn::record12::Records12;
use crate::tls::conn::record13::ConnectionCore;
use crate::tls::conn::server::Server13;
use crate::tls::crypto::TrafficSecret;
use crate::tls::{CertChain, ContentType};

impl<S: Side> Engine<S> {
    /// Direct engine fixtures have already chosen the role and version.
    /// Run their wire input through the same opening reader as Connection.
    pub(in crate::tls::conn) fn before_hello(
        mut self,
        role: crate::tls::Role,
        versions: crate::tls::Versions,
    ) -> Self {
        self.fixture = Some((role, versions, Default::default()));
        self
    }
    pub(super) fn read_fixture(&mut self) -> Result<bool, Error> {
        if let Some((role, versions, mut reader)) = self.fixture.take() {
            if !self.state().is_some_and(|s| {
                matches!(
                    self.side.input(s),
                    Input::Message(Due::ClientHello | Due::ServerHello)
                )
            }) {
                return Ok(true);
            }
            match reader.collect(self.records.io_mut(), role, versions) {
                Ok(false) => {
                    self.fixture = Some((role, versions, reader));
                    return Ok(false);
                }
                Ok(true) => reader.transfer(self.records.io_mut()),
                Err(e @ Error::AlertReceived(_)) => {
                    self.end();
                    return Err(e);
                }
                Err(e) => return Err(self.fail(e)),
            }
        }
        Ok(true)
    }

    pub(crate) fn assume_hello(&mut self, suite: SupportedCipherSuite, group: NamedGroup) {
        self.observed.suite = Some(suite);
        self.observed.group = Some(group);
    }

    /// Takes the bytes to be sent to the peer.
    pub(crate) fn write_tls(&mut self) -> Vec<u8> {
        self.records.io_mut().write_tls()
    }

    pub(crate) fn wants_write(&self) -> bool {
        self.records.io().wants_write()
    }

    pub(crate) fn take_received_plaintext(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.take_received_into(&mut out);
        out
    }

    pub(crate) fn received_close_notify(&self) -> bool {
        self.records.received_close_notify()
    }

    /// Feeds one complete handshake message straight into the handshake, past the record layer:
    /// for what no well-behaved peer's records can reach. Nobody is alerted.
    pub(crate) fn handle_handshake_for_test(&mut self, message: &[u8]) -> Result<(), Error> {
        self.fixture = None;
        if self.records.reads_application() {
            return self.records.post_handshake(Received::read(message)?);
        }
        self.inbound()
            .admit_beginning(Some(Received::read(message)?.name()))?;
        self.on_handshake(message)
    }

    /// One record of application data, whatever the state is.
    pub(crate) fn send_early(&mut self, data: &[u8]) -> Result<(), Error> {
        self.records.send_early(data)
    }

    pub(crate) fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.observed.suite
    }

    pub(crate) fn negotiated_group(&self) -> Option<NamedGroup> {
        self.observed.group
    }

    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        self.observed.alpn.as_deref()
    }

    pub(crate) fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.observed.peer_signature_scheme
    }

    pub(crate) fn hello_retry_request_sent(&self) -> bool {
        self.observed.retried
    }

    pub(crate) fn hello_retry_request_seen(&self) -> bool {
        self.observed.retried
    }

    pub(crate) fn record_size_limit_negotiated(&self) -> bool {
        self.records.record_size_limit_negotiated()
    }

    pub(crate) fn peer_key_updates(&self) -> u64 {
        self.records.key_updates().received
    }

    pub(crate) fn sent_key_updates(&self) -> u64 {
        self.records.key_updates().sent
    }

    pub(crate) fn peer_certificates(&self) -> Option<&CertChain> {
        self.established()?.peer_certificates()
    }

    pub(crate) fn peer_stapled_crl(&self) -> Option<&[u8]> {
        self.established()?.peer_stapled_crl()
    }

    pub(crate) fn master_secret(&self) -> Option<&crate::tls::secret::MasterSecret> {
        self.established()?.master_secret()
    }

    /// `None` until the handshake is complete, and in TLS 1.3.
    pub(crate) fn extended_master_secret(&self) -> Option<bool> {
        self.established()?.extended_master_secret()
    }

    /// Whether it could still derive application secrets again.
    pub(crate) fn holds_key_schedule(&self) -> bool {
        self.state().is_some_and(S::holds_key_schedule)
    }
}

impl<S: Side<Records = ConnectionCore>> Engine<S> {
    pub(crate) fn forge_after_close(&mut self, kind: ContentType, data: &[u8]) {
        self.records.forge_after_close(kind, data);
    }

    pub(crate) fn emit_unfragmented_application_data_for_test(&mut self, data: &[u8]) {
        self.records
            .emit_unfragmented_application_data_for_test(data);
    }

    pub(crate) fn emit_key_update_for_test(&mut self) -> Result<(), Error> {
        self.records.emit_key_update_for_test()
    }

    pub(crate) fn emit_eager_key_update_for_test(&mut self) {
        self.records.emit_eager_key_update_for_test();
    }

    pub(crate) fn emit_post_handshake(&mut self, message: &[u8]) {
        assert!(self.is_handshake_complete());
        self.records.emit_handshake(message).unwrap();
    }

    pub(crate) fn set_write_seq_for_test(&mut self, seq: u64) {
        self.records.set_write_seq_for_test(seq);
    }

    pub(crate) fn write_seq_for_test(&self) -> Option<u64> {
        self.records.write_seq().map(|n| n.0)
    }
}

impl<S: Side<Records = Records12>> Engine<S> {
    /// One record of `payload` under our write key, whatever the state is.
    pub(crate) fn test_emit_encrypted(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
    ) -> Result<(), Error> {
        self.records.emit_encrypted(content_type, payload)
    }
}

impl Engine<Client13> {
    pub(crate) fn holds_ephemeral_keys(&self) -> bool {
        matches!(self.state(), Some(ClientState::ServerHello(_)))
    }

    pub(crate) fn server_handshake_traffic_secret(&self) -> Option<&TrafficSecret> {
        self.state()?.keyed().map(|keyed| &keyed.server.secret)
    }

    pub(crate) fn client_handshake_traffic_secret(&self) -> Option<&TrafficSecret> {
        self.state()?.client_handshake_secret()
    }

    /// The body of the `CertificateRequest`, if there was one.
    pub(crate) fn certificate_request(&self) -> &[u8] {
        &self.side.certificate_request
    }

    pub(crate) fn unsent_certificate_for_test(&self) -> Option<&[u8]> {
        match self.state()? {
            ClientState::Signature(flight) => Some(&flight.certificate),
            _ => None,
        }
    }
}

impl<R> Engine<Server13<R>>
where
    Server13<R>: Side,
{
    /// Which our `CertificateVerify` was signed under.
    pub(crate) fn negotiated_signature_scheme(&self) -> Option<SignatureScheme> {
        self.side.signed_under
    }
}
