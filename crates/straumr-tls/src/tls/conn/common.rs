//! Handshake dispatch, SNI, ALPN and terminal states.
use super::record13::{ConnectionCore, Incoming};
use crate::tls::codec::{InboundAlertPolicy, extension as ext};
use crate::tls::{AlertDescription, Error, HandshakeMessage, ProtocolFault, ProtocolVersion};
use alloc::vec::Vec;

/// The `server_name` extension's host name for a connection to
/// `server_name`, or `None` when the ClientHello must omit the extension.
///
/// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
/// HostName", so an IP-literal reference identity - still verified against
/// the certificate's iPAddress SAN entries - is never sent.
pub(crate) fn sni_host_name(server_name: Option<&crate::tls::ReferenceName>) -> Option<&str> {
    match server_name {
        Some(crate::tls::ReferenceName::Dns(name)) => Some(name.as_str()),
        Some(crate::tls::ReferenceName::Ip(_)) | None => None,
    }
}

/// Choose the server's preferred common protocol. The choice stays local
/// until the server can send its answer, including across a TLS 1.3 retry.
pub(super) fn select_alpn(
    offered: Option<&[Vec<u8>]>,
    protocols: &[Vec<u8>],
    version: ProtocolVersion,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(offered) = offered else {
        return Ok(None);
    };
    if protocols.is_empty() {
        return Ok(None);
    }
    protocols
        .iter()
        // HTTP/2 restricts the suites and groups in TLS 1.2.
        .filter(|p| version == ProtocolVersion::TLSv1_3 || *p != crate::tls::config::H2)
        .find(|p| offered.contains(p))
        .cloned()
        .map(Some)
        .ok_or(Error::NoApplicationProtocol)
}

/// RFC 7301 section 3.1. A server that answers ALPN names exactly one
/// protocol from our offer. The answer is in `message`.
pub(super) fn check_alpn(
    body: &[u8],
    offered: &[Vec<u8>],
    message: HandshakeMessage,
) -> Result<Vec<u8>, Error> {
    let names = ext::parse_alpn(body, message)?;
    let [name] =
        <[Vec<u8>; 1]>::try_from(names).map_err(|_| ProtocolFault::ProtocolCount(message))?;
    if !offered.contains(&name) {
        return Err(ProtocolFault::UnofferedProtocol(message).into());
    }
    Ok(name)
}

/// Only a terminal state needs to remember whether authentication
/// succeeded before the connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Closed {
    pub(super) reason: CloseReason,
    pub(super) completed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CloseReason {
    Graceful,
    Failed,
    PeerAlert(AlertDescription),
}

/// What [`drive13`] needs from a TLS 1.3 engine: its core and its handshake
/// state machine. Everything else - the record loop, the close and failure
/// policy, `KeyUpdate` - is the same for both roles and lives here.
pub(super) trait Engine13 {
    fn core(&mut self) -> &mut ConnectionCore;
    /// Handles one complete handshake message (header included).
    fn handle_handshake(&mut self, msg: &[u8]) -> Result<(), Error>;
    /// The handshake completed: the peer was authenticated.
    fn handshake_completed(&self) -> bool;
    /// Parks the engine in its closed state for good, dropping any
    /// suspended flight.
    fn close(&mut self, reason: CloseReason);
    /// By which rule an alert is judged. Asked for each one, since a hello before it in the
    /// same read can have settled the version.
    fn alert_policy(&self) -> InboundAlertPolicy {
        InboundAlertPolicy::Tls13
    }
    /// Stop draining after the message just handled: the client's
    /// ServerHello selected TLS 1.2 and the rest of the flight belongs to a
    /// TLS 1.2 engine.
    fn handed_off(&self) -> bool {
        false
    }
}

/// Queues the fatal alert for `error` and closes the engine.
fn fail13<E: Engine13>(engine: &mut E, error: &Error) {
    engine.core().send_alert(error.alert());
    engine.close(CloseReason::Failed);
}

/// Processes every buffered record, advancing the handshake. On a protocol
/// error it queues a fatal alert and returns the error.
///
/// Once the peer's `close_notify` has been processed, everything received
/// after it is discarded unread (RFC 8446 §6.1: "Any data received after a
/// closure alert has been received MUST be ignored").
pub(super) fn drive13<E: Engine13>(engine: &mut E) -> Result<(), Error> {
    if engine.core().received_close_notify() {
        engine.core().discard_input();
        return Ok(());
    }
    loop {
        let alert = match engine.core().next_message() {
            Ok(Some(Incoming::Handshake(msg))) => {
                // Our close_notify went out before the handshake completed:
                // nothing may follow it (RFC 8446 §6.1), so the flight this
                // message would call for can never be sent and the handshake
                // can never complete. Behind the peer's Finished no message
                // calls for one, and a KeyUpdate still has to be followed to
                // read what the peer answers.
                if engine.core().sent_close_notify()
                    && !engine.handshake_completed()
                    && !engine.core().reads_application()
                {
                    engine.close(CloseReason::Failed);
                    return Err(Error::InappropriateState);
                }
                if let Err(e) = engine.handle_handshake(&msg) {
                    fail13(engine, &e);
                    return Err(e);
                }
                if engine.handed_off() {
                    return Ok(());
                }
                continue;
            }
            // The read epoch admitted it; it is buffered for the reader.
            Ok(Some(Incoming::ApplicationData)) => continue,
            Ok(Some(Incoming::Alert(alert))) => alert,
            Ok(None) => break,
            Err(e) => {
                fail13(engine, &e);
                return Err(e);
            }
        };
        let completed = engine.handshake_completed();
        let policy = engine.alert_policy();
        match engine.core().receive_alert(alert, policy, completed) {
            Ok(false) => {}
            Ok(true) => {
                if engine.core().sent_close_notify() {
                    engine.close(CloseReason::Graceful);
                }
                break;
            }
            Err(error) => {
                engine.close(match error {
                    Error::AlertReceived(description) => CloseReason::PeerAlert(description),
                    _ => CloseReason::Failed,
                });
                return Err(error);
            }
        }
    }
    // The peer closing its write side ends this drain too. An update
    // requested just before it gets the same answer whether the records
    // arrived together or separately.
    if let Err(error) = engine.core().discharge_key_update_reply() {
        fail13(engine, &error);
        return Err(error);
    }
    engine.core().check_write_error()
}
