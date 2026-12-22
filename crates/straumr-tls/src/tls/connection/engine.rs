//! The one interface [`Connection`](super::Connection) drives every engine
//! through: the four per-(version, role) engines in `conn/` and the two
//! version selectors that stand in for one until the peer's hello decides.
//!
//! Each version's own rules live in its impl, once: TLS 1.2 maps an empty
//! exporter context to "no context" and reports a failed close_notify
//! write; only TLS 1.3 has early data, external signing and key updates.
//! The facade keeps what is not the engine's: lifecycle,
//! the signing broker and resumption evidence.

use crate::signature_registry::SignatureScheme;
use crate::tls::SupportedCipherSuite;
use alloc::boxed::Box;
use alloc::vec::Vec;

use super::super::conn::{
    ClientConnection, ClientConnection12, ResumptionSessionKind, ServerConnection,
    ServerConnection12,
};
use super::super::error::{AlertDescription, Error};
use super::super::psk::PskKeyExchangeMode;
use super::super::version::ProtocolVersion;
use super::ConfigRng;

/// What an engine has negotiated so far. Each field follows its engine's own
/// timing (a suite is known from the hello on, a group from the key
/// exchange), so a snapshot taken mid-handshake reports what is fixed by
/// then and nothing else.
#[derive(Default)]
pub(super) struct Negotiated<'a> {
    pub(super) version: Option<ProtocolVersion>,
    pub(super) cipher_suite: Option<SupportedCipherSuite>,
    pub(super) group: Option<super::super::codec::NamedGroup>,
    pub(super) alpn: Option<&'a [u8]>,
    pub(super) peer_certificates: Option<&'a crate::tls::CertChain>,
    pub(super) peer_signature_scheme: Option<SignatureScheme>,
    pub(super) hello_retry_request: bool,
    pub(super) psk_mode: Option<PskKeyExchangeMode>,
    pub(super) external_psk_identity: Option<&'a [u8]>,
    /// A ticket resumption; an external PSK resumes nothing.
    pub(super) resumed: bool,
    pub(super) early_data_accepted: bool,
    pub(super) early_data_offered: bool,
    pub(super) peer_key_updates: u32,
    pub(super) sent_key_updates: u32,
    /// TLS 1.2 only, and only once the handshake completed.
    pub(super) extended_master_secret: Option<bool>,
    pub(super) server_cert_type: crate::tls::CertType,
    pub(super) client_cert_type: crate::tls::CertType,
    /// By position in `peer_certificates`.
    pub(super) peer_ocsp_responses: &'a [Option<Vec<u8>>],
    /// TLS 1.3 clients only.
    pub(super) peer_stapled_crl: Option<&'a [u8]>,
    pub(super) record_size_limit: bool,
}

/// One TLS engine as the facade sees it. Methods with a default are those
/// only some versions or roles have; the default is what the others answer.
pub(super) trait SessionEngine: Send {
    /// Takes wire bytes from the peer and processes every complete record.
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error>;
    /// Appends what is queued for the peer to `out` (trading buffers into an
    /// empty `out`); returns the number of bytes.
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize;
    /// Appends received application data to `out`, as `write_into` does.
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize;
    fn send(&mut self, app: &[u8]) -> Result<(), Error>;
    fn pending_output(&self) -> usize;
    fn wants_write(&self) -> bool;
    /// Queues close_notify; nothing more is sent afterwards.
    fn close_notify(&mut self) -> Result<(), Error>;
    /// Queues a fatal alert and closes.
    fn abort(&mut self, description: AlertDescription);
    fn is_handshaking(&self) -> bool;
    /// Only a handshake that really finished, never one that closed first.
    fn is_handshake_complete(&self) -> bool;
    fn received_close_notify(&self) -> bool;
    /// RFC 8446 §7.5 / RFC 5705 keying material; an empty `context` is
    /// "no context".
    fn exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error>;
    fn negotiated(&self) -> Negotiated<'_>;

    fn peer_server_name(&self) -> Option<&str> {
        None
    }
    fn take_early_data(&mut self) -> Vec<u8> {
        Vec::new()
    }
    fn write_early_data(&mut self, _data: &[u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    fn take_session(&mut self) -> Option<ResumptionSessionKind> {
        None
    }
    /// The external `CertificateVerify` the engine is parked on: scheme and
    /// signature input.
    fn pending_signature(&self) -> Option<(SignatureScheme, Vec<u8>)> {
        None
    }
    fn provide_signature(&mut self, _signature: &[u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    fn export_established(&self) -> Result<super::super::handover::Established, Error> {
        Err(Error::InappropriateState)
    }
    /// A version selector that has decided hands over the engine it built;
    /// the facade swaps it in, so nothing dispatches twice afterwards.
    /// Asked after every feed, failed ones included: the engine owns the
    /// connection from the moment it exists.
    fn resolve(&mut self) -> Option<Box<dyn SessionEngine>> {
        None
    }
}

/// The 1.2 exporter's "no context" for an empty one (RFC 5705 tells the
/// two apart; RFC 8446 always carries a context).
fn context12(context: &[u8]) -> Option<&[u8]> {
    (!context.is_empty()).then_some(context)
}

impl SessionEngine for ClientConnection {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.read_tls(wire);
        self.process_new_packets()
    }
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.write_tls_into(out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        ClientConnection::take_received_into(self, out)
    }
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.send_application_data(app)
    }
    fn pending_output(&self) -> usize {
        ClientConnection::pending_output(self)
    }
    fn wants_write(&self) -> bool {
        ClientConnection::wants_write(self)
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.send_close_notify();
        Ok(())
    }
    fn abort(&mut self, description: AlertDescription) {
        ClientConnection::abort(self, description);
    }
    fn is_handshaking(&self) -> bool {
        ClientConnection::is_handshaking(self)
    }
    fn is_handshake_complete(&self) -> bool {
        ClientConnection::is_handshake_complete(self)
    }
    fn received_close_notify(&self) -> bool {
        ClientConnection::received_close_notify(self)
    }
    fn exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.tls_exporter(label, context, out)
    }
    fn negotiated(&self) -> Negotiated<'_> {
        Negotiated {
            version: Some(ProtocolVersion::TLSv1_3),
            cipher_suite: self.negotiated_cipher_suite(),
            group: ClientConnection::negotiated_group(self),
            alpn: self.alpn_protocol(),
            peer_certificates: self.peer_certificates(),
            peer_signature_scheme: self.peer_signature_scheme(),
            hello_retry_request: self.hello_retry_request_seen(),
            psk_mode: self.psk_key_exchange_mode(),
            external_psk_identity: self.external_psk_identity(),
            resumed: self.psk_accepted(),
            early_data_accepted: self.early_data_accepted(),
            early_data_offered: self.early_data_offered(),
            peer_key_updates: self.peer_key_updates(),
            sent_key_updates: self.sent_key_updates(),
            extended_master_secret: None,
            server_cert_type: self.negotiated_server_cert_type(),
            client_cert_type: self.negotiated_client_cert_type(),
            peer_ocsp_responses: self.peer_ocsp_responses(),
            peer_stapled_crl: self.peer_stapled_crl(),
            record_size_limit: self.record_size_limit_negotiated(),
        }
    }
    fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        ClientConnection::write_early_data(self, data)
    }
    fn take_session(&mut self) -> Option<ResumptionSessionKind> {
        ClientConnection::take_session(self).map(ResumptionSessionKind::Tls13)
    }
    fn pending_signature(&self) -> Option<(SignatureScheme, Vec<u8>)> {
        ClientConnection::pending_signature(self)
    }
    fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        ClientConnection::provide_signature(self, signature)
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        ClientConnection::request_key_update(self)
    }
}

impl SessionEngine for ServerConnection<ConfigRng> {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.read_tls(wire);
        self.process_new_packets()
    }
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.write_tls_into(out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        ServerConnection::take_received_into(self, out)
    }
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.send_application_data(app)
    }
    fn pending_output(&self) -> usize {
        ServerConnection::pending_output(self)
    }
    fn wants_write(&self) -> bool {
        ServerConnection::wants_write(self)
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.send_close_notify();
        Ok(())
    }
    fn abort(&mut self, description: AlertDescription) {
        ServerConnection::abort(self, description);
    }
    fn is_handshaking(&self) -> bool {
        ServerConnection::is_handshaking(self)
    }
    fn is_handshake_complete(&self) -> bool {
        ServerConnection::is_handshake_complete(self)
    }
    fn received_close_notify(&self) -> bool {
        ServerConnection::received_close_notify(self)
    }
    fn exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.tls_exporter(label, context, out)
    }
    fn negotiated(&self) -> Negotiated<'_> {
        Negotiated {
            version: Some(ProtocolVersion::TLSv1_3),
            cipher_suite: self.negotiated_cipher_suite(),
            group: ServerConnection::negotiated_group(self),
            alpn: self.alpn_protocol(),
            peer_certificates: self.peer_certificates(),
            peer_signature_scheme: self.peer_signature_scheme(),
            hello_retry_request: self.hello_retry_request_sent(),
            psk_mode: self.psk_key_exchange_mode(),
            external_psk_identity: self.external_psk_identity(),
            resumed: self.psk_used(),
            early_data_accepted: self.early_data_accepted(),
            early_data_offered: self.early_data_offered(),
            peer_key_updates: self.peer_key_updates(),
            sent_key_updates: self.sent_key_updates(),
            extended_master_secret: None,
            server_cert_type: self.negotiated_server_cert_type(),
            client_cert_type: self.negotiated_client_cert_type(),
            peer_ocsp_responses: &[],
            peer_stapled_crl: None,
            record_size_limit: self.record_size_limit_negotiated(),
        }
    }
    fn peer_server_name(&self) -> Option<&str> {
        ServerConnection::peer_server_name(self)
    }
    fn take_early_data(&mut self) -> Vec<u8> {
        ServerConnection::take_early_data(self)
    }
    fn pending_signature(&self) -> Option<(SignatureScheme, Vec<u8>)> {
        ServerConnection::pending_signature(self)
    }
    fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        ServerConnection::provide_signature(self, signature)
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        ServerConnection::request_key_update(self)
    }
    fn export_established(&self) -> Result<super::super::handover::Established, Error> {
        ServerConnection::export_established(self)
    }
}

impl SessionEngine for ClientConnection12 {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.read_tls(wire);
        self.process_new_packets()
    }
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.write_tls_into(out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        ClientConnection12::take_received_into(self, out)
    }
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.send_application_data(app)
    }
    fn pending_output(&self) -> usize {
        ClientConnection12::pending_output(self)
    }
    fn wants_write(&self) -> bool {
        ClientConnection12::wants_write(self)
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.send_close_notify();
        self.check_write_error()
    }
    fn abort(&mut self, description: AlertDescription) {
        ClientConnection12::abort(self, description);
    }
    fn is_handshaking(&self) -> bool {
        ClientConnection12::is_handshaking(self)
    }
    fn is_handshake_complete(&self) -> bool {
        ClientConnection12::is_handshake_complete(self)
    }
    fn received_close_notify(&self) -> bool {
        ClientConnection12::received_close_notify(self)
    }
    fn exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.tls_exporter(label, context12(context), out)
    }
    fn negotiated(&self) -> Negotiated<'_> {
        Negotiated {
            // The 1.2 engine also drives the opt-in legacy versions.
            version: self.negotiated_protocol_version(),
            cipher_suite: self.negotiated_cipher_suite(),
            group: ClientConnection12::negotiated_group(self),
            alpn: self.alpn_protocol(),
            peer_certificates: self.peer_certificates(),
            peer_signature_scheme: self.peer_signature_scheme(),
            resumed: self.did_resume(),
            server_cert_type: self.negotiated_server_cert_type,
            client_cert_type: self.negotiated_client_cert_type,
            extended_master_secret: self.is_handshake_complete().then(|| self.ems_negotiated()),
            peer_ocsp_responses: self.peer_ocsp_responses(),
            ..Negotiated::default()
        }
    }
    fn take_session(&mut self) -> Option<ResumptionSessionKind> {
        ClientConnection12::take_session(self).map(ResumptionSessionKind::Tls12)
    }
}

impl SessionEngine for ServerConnection12<ConfigRng> {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.read_tls(wire);
        self.process_new_packets()
    }
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.write_tls_into(out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        ServerConnection12::take_received_into(self, out)
    }
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.send_application_data(app)
    }
    fn pending_output(&self) -> usize {
        ServerConnection12::pending_output(self)
    }
    fn wants_write(&self) -> bool {
        ServerConnection12::wants_write(self)
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.send_close_notify();
        self.check_write_error()
    }
    fn abort(&mut self, description: AlertDescription) {
        ServerConnection12::abort(self, description);
    }
    fn is_handshaking(&self) -> bool {
        ServerConnection12::is_handshaking(self)
    }
    fn is_handshake_complete(&self) -> bool {
        ServerConnection12::is_handshake_complete(self)
    }
    fn received_close_notify(&self) -> bool {
        ServerConnection12::received_close_notify(self)
    }
    fn exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.tls_exporter(label, context12(context), out)
    }
    fn negotiated(&self) -> Negotiated<'_> {
        Negotiated {
            version: self.negotiated_protocol_version(),
            cipher_suite: self.negotiated_cipher_suite(),
            group: ServerConnection12::negotiated_group(self),
            alpn: self.alpn_protocol(),
            peer_certificates: self.peer_certificates(),
            peer_signature_scheme: self.peer_signature_scheme(),
            resumed: self.did_resume(),
            server_cert_type: self.negotiated_server_cert_type,
            client_cert_type: self.negotiated_client_cert_type,
            extended_master_secret: self.is_handshake_complete().then(|| self.ems_negotiated()),
            ..Negotiated::default()
        }
    }
    fn peer_server_name(&self) -> Option<&str> {
        ServerConnection12::peer_server_name(self)
    }
    fn export_established(&self) -> Result<super::super::handover::Established, Error> {
        ServerConnection12::export_established(self)
    }
}
