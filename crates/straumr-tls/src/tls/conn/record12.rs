//! The TLS 1.2 record layer, one for both TLS 1.2 engines.
//!
//! Its bytes live in the [`RecordBuffers`] the TLS 1.3 [`ConnectionCore`]
//! keeps too; what differs is the protection and what a record means. TLS 1.2
//! records keep their real content type under protection (RFC 5246 §6.2.3:
//! no `TLSInnerPlaintext` byte), the peer's `ChangeCipherSpec` is the key
//! change rather than a middlebox courtesy (§7.1), and each direction has its
//! own pending key waiting for that CCS. [`drive`] is the processing loop both
//! engines run over it, so alert handling and the close rules exist once.
//!
//! [`ConnectionCore`]: super::common::ConnectionCore

use super::client12::SuiteParams12;
use super::common::RecordBuffers;
use crate::tls::codec::Random;
use crate::tls::codec::{
    MAX_FRAGMENT, MAX_PLAINTEXT_FRAGMENT, ParsedRecord, fragments, is_legal_record_version,
    read_record_with_max, write_record,
};
use crate::tls::crypto::record_prot::RecordProtection;
use crate::tls::{Alert, AlertDescription, ContentType, Error, ProtocolVersion};
use alloc::vec::Vec;
use core::ops::Range;

/// One decoded inbound message.
pub(super) enum Incoming12 {
    /// A complete handshake message, header included.
    Handshake(Vec<u8>),
    /// Application data arrived and is buffered for the reader.
    ApplicationData,
    Alert(Alert),
}

/// Which `legacy_record_version` an inbound record may carry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum VersionRule {
    /// The client's first flight: any `{03,XX}` (RFC 5246 Appendix E.1).
    ClientFirstFlight,
    /// The server's first flight: a legal record version, or any `{03,XX}`
    /// on an alert, which a peer may send before it picks a version.
    ServerFirstFlight,
    /// Every record after the hello: TLS 1.2 exactly.
    Negotiated,
}

/// What the engine's state allows in the next records.
#[derive(Clone, Copy)]
pub(super) struct Inbound {
    pub(super) version: VersionRule,
    /// The peer's `ChangeCipherSpec` is due: the engine waits for its
    /// `Finished`.
    pub(super) awaiting_finished: bool,
    /// The handshake is over, so application data may arrive.
    pub(super) connected: bool,
}

/// The TLS 1.2 record layer of one connection.
pub(crate) struct Records12 {
    pub(super) io: RecordBuffers,
    /// Record-header version. Always TLS 1.2: the engines negotiate nothing
    /// lower.
    version: ProtocolVersion,
    /// Our protection, once our own `ChangeCipherSpec` is out.
    write: Option<RecordProtection>,
    /// The peer's protection, once its `ChangeCipherSpec` is in.
    read: Option<RecordProtection>,
    /// The peer's key, derived and waiting for its `ChangeCipherSpec`. A
    /// plaintext `NewSessionTicket` may come first, so it is not installed
    /// early.
    pending_read: Option<RecordProtection>,
    /// Our key, derived and waiting for our `ChangeCipherSpec`.
    pending_write: Option<RecordProtection>,
    /// `true` while a `ChangeCipherSpec` may arrive (from the hello to the
    /// peer's `Finished`).
    ccs_window_open: bool,
    /// The peer's `ChangeCipherSpec` was processed; RFC 5246 §7.1 allows one.
    ccs_received: bool,
    /// First failure to queue a record from an infallible send operation.
    write_error: Option<Error>,
    /// We queued our `close_notify`; nothing but it follows (RFC 5246 §7.2.1).
    sent_close_notify: bool,
    /// The peer's `close_notify` was processed. `state` alone cannot tell a
    /// graceful shutdown from a failure, both end in `Closed`.
    received_close_notify: bool,
    /// The peer's `record_size_limit` (RFC 8449), bounding the plaintext of
    /// every protected record we send.
    pub(super) peer_record_size_limit: Option<u16>,
    /// Our own `record_size_limit`, once the peer acknowledged it: a larger
    /// protected record from the peer is a fatal `record_overflow` (RFC 8449
    /// §4).
    pub(super) inbound_record_size_limit: Option<u16>,
}

impl Records12 {
    pub(super) fn new() -> Self {
        Records12 {
            io: RecordBuffers::default(),
            version: ProtocolVersion::TLSv1_2,
            write: None,
            read: None,
            pending_read: None,
            pending_write: None,
            ccs_window_open: true,
            ccs_received: false,
            write_error: None,
            sent_close_notify: false,
            received_close_notify: false,
            peer_record_size_limit: None,
            inbound_record_size_limit: None,
        }
    }

    pub(super) fn version(&self) -> ProtocolVersion {
        self.version
    }

    pub(super) fn check_write_error(&self) -> Result<(), Error> {
        match &self.write_error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    pub(super) fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }

    /// Whether the peer's `ChangeCipherSpec` has installed its key, which is
    /// what its `Finished` must be protected under.
    pub(super) fn peer_keys_active(&self) -> bool {
        self.read.is_some() && self.ccs_received
    }

    /// Parks both derived keys until the `ChangeCipherSpec` of each side.
    pub(super) fn stage_keys(&mut self, read: RecordProtection, write: RecordProtection) {
        self.pending_read = Some(read);
        self.pending_write = Some(write);
    }

    /// Parks the peer's key until its `ChangeCipherSpec`.
    pub(super) fn stage_read(&mut self, read: RecordProtection) {
        self.pending_read = Some(read);
    }

    /// Sends our `ChangeCipherSpec` and protects everything after it under
    /// `write`.
    pub(super) fn change_write_key(&mut self, write: RecordProtection) {
        self.emit_plain(ContentType::ChangeCipherSpec, &[0x01]);
        if self.write_error.is_none() {
            self.write = Some(write);
        }
    }

    /// Sends our `ChangeCipherSpec` and switches to the staged write key.
    pub(super) fn change_to_staged_write_key(&mut self) -> Result<(), Error> {
        let write = self.pending_write.take().ok_or(Error::InappropriateState)?;
        self.change_write_key(write);
        self.check_write_error()
    }

    /// Both directions keyed from an exported session (`crate::tls::handover`).
    pub(super) fn resume_established(&mut self, read: RecordProtection, write: RecordProtection) {
        self.read = Some(read);
        self.write = Some(write);
        self.ccs_window_open = false;
        self.ccs_received = true;
    }

    /// The handshake is over: a further `ChangeCipherSpec` is a violation.
    pub(super) fn close_ccs_window(&mut self) {
        self.ccs_window_open = false;
    }

    /// `(read_seq, write_seq)` for an export, at a clean record boundary
    /// only: nothing buffered either way, no key waiting for a CCS, neither
    /// side closed.
    pub(super) fn quiescent_seqs(&self) -> Option<(u64, u64)> {
        if !self.io.is_drained()
            || self.pending_read.is_some()
            || self.pending_write.is_some()
            || self.write_error.is_some()
            || self.sent_close_notify
            || self.received_close_notify
        {
            return None;
        }
        Some((
            self.read.as_ref()?.aead_seq()?,
            self.write.as_ref()?.aead_seq()?,
        ))
    }

    /// Frames `payload` unprotected, in records of at most 2^14 bytes.
    pub(super) fn emit_plain(&mut self, ct: ContentType, payload: &[u8]) {
        if self.write_error.is_some() {
            return;
        }
        for chunk in fragments(payload, MAX_PLAINTEXT_FRAGMENT) {
            if let Err(error) = write_record(&mut self.io.outbuf, ct, self.version, chunk) {
                self.write_error = Some(error);
                break;
            }
        }
    }

    /// Protects `payload` (one fragment) under the write key and frames it.
    /// `InappropriateState` before our `ChangeCipherSpec`.
    pub(super) fn emit_encrypted(&mut self, ct: ContentType, payload: &[u8]) -> Result<(), Error> {
        self.check_write_error()?;
        let crypter = self.write.as_mut().ok_or(Error::InappropriateState)?;
        crypter.encrypt_into(ct, self.version, payload, &mut self.io.outbuf)
    }

    /// Queues an alert, protected once our write key is in.
    pub(super) fn emit_alert(&mut self, body: &[u8; 2]) -> Result<(), Error> {
        // RFC 5246 §7.2.1: nothing follows our own close_notify.
        if self.sent_close_notify && *body != [1, AlertDescription::CloseNotify.as_u8()] {
            return Ok(());
        }
        if self.write.is_some() {
            self.emit_encrypted(ContentType::Alert, body)
        } else {
            self.emit_plain(ContentType::Alert, body);
            self.check_write_error()
        }
    }

    /// Queues a `close_notify` warning alert, once.
    pub(super) fn send_close_notify(&mut self) {
        if self.sent_close_notify || self.write_error.is_some() {
            return;
        }
        let body = [1u8, AlertDescription::CloseNotify.as_u8()]; // level = warning
        match self.emit_alert(&body) {
            Ok(()) => self.sent_close_notify = true,
            Err(error) => {
                self.write_error.get_or_insert(error);
            }
        }
    }

    /// Protects application data, in records of at most 2^14 bytes or the
    /// peer's `record_size_limit` (RFC 5246 §6.2.1; RFC 8449 §4: in TLS 1.2
    /// the limit is the plaintext fragment length itself). The whole write
    /// is refused up front if the key's record budget cannot carry it.
    pub(super) fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.sent_close_notify {
            return Err(Error::InappropriateState);
        }
        let cap = record_fragment_cap(self.peer_record_size_limit);
        let count = data.len().div_ceil(cap).max(1);
        self.write
            .as_ref()
            .ok_or(Error::InappropriateState)?
            .check_application_capacity(count)?;
        for chunk in fragments(data, cap) {
            self.emit_encrypted(ContentType::ApplicationData, chunk)?;
        }
        Ok(())
    }

    /// RFC 8449 §4: a protected record whose plaintext exceeds the
    /// `record_size_limit` we advertised is a fatal `record_overflow`.
    fn check_inbound_record_size_limit(&self, plaintext_len: usize) -> Result<(), Error> {
        match self.inbound_record_size_limit {
            Some(limit) if plaintext_len > usize::from(limit) => Err(Error::RecordOverflow),
            _ => Ok(()),
        }
    }

    /// Removes the peer's protection from the fragment at `frag` in place,
    /// once its key is in, and returns where the plaintext lies in `inbuf`.
    fn open(&mut self, header: &[u8; 5], frag: Range<usize>) -> Result<Range<usize>, Error> {
        let Some(c) = self.read.as_mut() else {
            return Ok(frag);
        };
        let (_ct, r) = c.decrypt_in_place(header, &mut self.io.inbuf[frag.clone()])?;
        self.check_inbound_record_size_limit(r.len())?;
        Ok(frag.start + r.start..frag.start + r.end)
    }

    /// Pulls the next decoded message from the inbound buffer, or `Ok(None)`
    /// if more bytes are needed. The read cursor moves past each record
    /// before it is looked at, so an error leaves nothing to re-read.
    pub(super) fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming12>, Error> {
        loop {
            // A complete buffered handshake message takes priority.
            if let Some(msg) = self.io.hs_pending.pop() {
                return Ok(Some(Incoming12::Handshake(msg)));
            }

            // The largest fragment the read key's protection allows, or the
            // `2^14 + 256` bound for plaintext records.
            let max_fragment = self
                .read
                .as_ref()
                .map_or(MAX_FRAGMENT, RecordProtection::max_fragment_len);
            let Some(ParsedRecord {
                content_type,
                version,
                fragment: _,
                len,
            }) = read_record_with_max(&self.io.inbuf[self.io.in_off..], max_fragment)?
            else {
                return Ok(None);
            };
            let valid = match at.version {
                VersionRule::ClientFirstFlight => version >> 8 == 3,
                VersionRule::ServerFirstFlight if content_type == ContentType::Alert => {
                    version >> 8 == 3
                }
                VersionRule::ServerFirstFlight => is_legal_record_version(version),
                VersionRule::Negotiated => version == 0x0303,
            };
            if !valid {
                return Err(Error::UnsupportedVersion);
            }
            // The header is the AAD; the fragment is decrypted where it is.
            let mut header = [0u8; 5];
            header.copy_from_slice(&self.io.inbuf[self.io.in_off..self.io.in_off + 5]);
            let frag = self.io.in_off + 5..self.io.in_off + len;
            self.io.in_off += len;

            match content_type {
                ContentType::ChangeCipherSpec => {
                    // Exactly `[0x01]`, inside the window, once per direction
                    // (RFC 5246 §7.1), and only when the engine waits for the
                    // peer's Finished with its key staged. RFC 5246 §6.2.1:
                    // no handshake message spans the key change, so nothing
                    // read in plaintext may be left half-assembled.
                    if !self.ccs_window_open
                        || self.io.inbuf[frag] != [0x01]
                        || self.ccs_received
                        || !at.awaiting_finished
                        || !self.io.hs_pending.is_empty()
                    {
                        return Err(Error::UnexpectedMessage);
                    }
                    let read = self.pending_read.take().ok_or(Error::UnexpectedMessage)?;
                    self.read = Some(read);
                    self.ccs_received = true;
                }
                ContentType::Handshake => {
                    // TLS 1.2 keeps the real content type on a protected
                    // record, so a handshake record is opened when a read
                    // key is in and taken as it is before.
                    let plain = self.open(&header, frag)?;
                    // RFC 5246 §6.2.1 / RFC 8446 §5.1: no zero-length
                    // handshake fragments, protected or not.
                    if plain.is_empty() {
                        return Err(Error::UnexpectedMessage);
                    }
                    self.io.budget.handshake_fragment();
                    let RecordBuffers {
                        inbuf, hs_pending, ..
                    } = &mut self.io;
                    hs_pending.push(&inbuf[plain])?;
                }
                ContentType::ApplicationData => {
                    if self.read.is_none() {
                        return Err(Error::UnexpectedMessage);
                    }
                    let plain = self.open(&header, frag)?;
                    if !at.connected {
                        return Err(Error::UnexpectedMessage);
                    }
                    self.io.budget.account(self.io.app_in.len(), plain.len())?;
                    let RecordBuffers { inbuf, app_in, .. } = &mut self.io;
                    app_in.extend_from_slice(&inbuf[plain]);
                    return Ok(Some(Incoming12::ApplicationData));
                }
                ContentType::Alert => {
                    let plain = self.open(&header, frag)?;
                    return Ok(Some(parse_alert(&self.io.inbuf[plain])?));
                }
                _ => return Err(Error::UnexpectedMessage),
            }
        }
    }
}

/// The largest plaintext fragment a TLS 1.2 record we send may carry: the
/// protocol's 2¹⁴ (RFC 5246 §6.2.1), lowered to the peer's
/// `record_size_limit` when it advertised one (RFC 8449 §4 - for TLS 1.2 the
/// limit is the plaintext fragment length itself; a value above the protocol
/// maximum, which a peer may legally send, is simply capped).
pub(crate) fn record_fragment_cap(peer_limit: Option<u16>) -> usize {
    peer_limit.map_or(MAX_PLAINTEXT_FRAGMENT, |l| {
        usize::from(l).min(MAX_PLAINTEXT_FRAGMENT)
    })
}

fn parse_alert(body: &[u8]) -> Result<Incoming12, Error> {
    if body.len() != 2 || !matches!(body[0], 1 | 2) {
        return Err(Error::Decode);
    }
    Ok(Incoming12::Alert(Alert {
        fatal: body[0] == 2,
        description: AlertDescription::from_u8(body[1]),
    }))
}

/// What the two hellos settle, set together: a suite never exists without
/// both randoms.
#[derive(Clone, Copy)]
pub(crate) struct Hello12 {
    pub(crate) suite: SuiteParams12,
    pub(crate) client_random: Random,
    pub(crate) server_random: Random,
}

/// How far a TLS 1.2 handshake has negotiated. The master secret exists
/// only beside the hello it was derived under, so a handler that needs
/// both takes them from one place instead of trusting the call order; one
/// reached out of order fails with `InappropriateState` rather than a panic.
#[derive(Default)]
pub(crate) enum Session12 {
    #[default]
    Unnegotiated,
    Hello(Hello12),
    Keyed(Hello12, [u8; 48]),
}

impl Session12 {
    pub(crate) fn hello(&self) -> Option<Hello12> {
        match self {
            Session12::Unnegotiated => None,
            Session12::Hello(h) | Session12::Keyed(h, _) => Some(*h),
        }
    }

    /// The hello, for a handler that runs after it.
    pub(super) fn negotiated(&self) -> Result<Hello12, Error> {
        self.hello().ok_or(Error::InappropriateState)
    }

    pub(crate) fn master(&self) -> Option<[u8; 48]> {
        match self {
            Session12::Keyed(_, m) => Some(*m),
            _ => None,
        }
    }

    /// The hello and the master secret, for a handler that runs after the
    /// key exchange. The copy is the caller's to wipe.
    pub(super) fn keyed(&self) -> Result<(Hello12, [u8; 48]), Error> {
        match self {
            Session12::Keyed(h, m) => Ok((*h, *m)),
            _ => Err(Error::InappropriateState),
        }
    }

    /// Adds the master secret to the negotiated hello.
    pub(super) fn derive(&mut self, master: [u8; 48]) -> Result<(), Error> {
        let Session12::Hello(h) = self else {
            return Err(Error::InappropriateState);
        };
        let h = *h;
        *self = Session12::Keyed(h, master);
        Ok(())
    }
}

// The TLS 1.2 master secret lives for the whole connection (resumption,
// exporters, Finished); scrub it on drop.
impl Drop for Session12 {
    fn drop(&mut self) {
        if let Session12::Keyed(_, m) = self {
            super::wipe(m);
        }
    }
}

/// What [`drive`] needs from a TLS 1.2 engine.
pub(super) trait Engine12 {
    fn records(&mut self) -> &mut Records12;
    /// What the current state allows in the next records.
    fn inbound(&self) -> Inbound;
    /// The handshake completed: the peer was authenticated.
    fn handshake_completed(&self) -> bool;
    fn handle_handshake(&mut self, msg: &[u8]) -> Result<(), Error>;
    /// The alert to send the peer for `error`.
    fn alert_for(error: &Error) -> AlertDescription;
    /// Parks the engine in its closed state.
    fn close(&mut self);
}

/// Queues the fatal alert for `error` and closes the engine.
pub(super) fn fail<E: Engine12>(engine: &mut E, error: &Error) {
    let body = [2u8, E::alert_for(error).as_u8()]; // level = fatal
    drop(engine.records().emit_alert(&body));
    engine.close();
}

/// Processes every buffered record, advancing the handshake. On a protocol
/// error it queues a fatal alert and returns the error.
///
/// Once the peer's `close_notify` has been processed, everything received
/// after it - records coalesced behind the alert or fed later - is discarded
/// unread (RFC 5246 §7.2.1 ends the read side; RFC 8446 §6.1 spells out
/// "MUST be ignored", which the TLS 1.3 engines do too) rather than failing
/// the cleanly closed connection with a fatal alert.
pub(super) fn drive<E: Engine12>(engine: &mut E) -> Result<(), Error> {
    engine.records().check_write_error()?;
    if engine.records().received_close_notify {
        engine.records().io.discard_input();
        return Ok(());
    }
    let r = drain(engine);
    let records = engine.records();
    if records.received_close_notify {
        records.io.discard_input();
        return r;
    }
    // One compaction per call, on the success and the error path alike,
    // rather than one memmove per record.
    records.io.compact();
    r
}

fn drain<E: Engine12>(engine: &mut E) -> Result<(), Error> {
    loop {
        let at = engine.inbound();
        let alert = match engine.records().next_message(at) {
            Ok(Some(Incoming12::Handshake(msg))) => match engine.handle_handshake(&msg) {
                Ok(()) => {
                    engine.records().check_write_error()?;
                    continue;
                }
                Err(e) => {
                    fail(engine, &e);
                    return Err(e);
                }
            },
            // `next_message` refuses application data before the
            // handshake completes, so what arrives here is readable.
            Ok(Some(Incoming12::ApplicationData)) => continue,
            Ok(Some(Incoming12::Alert(alert))) => alert,
            Ok(None) => return Ok(()),
            Err(e) => {
                fail(engine, &e);
                return Err(e);
            }
        };
        if let Err(e) = engine.records().io.budget.control() {
            fail(engine, &e);
            return Err(e);
        }
        match alert.description {
            // A close_notify before the handshake completed is not a
            // graceful shutdown: the peer was never authenticated (and a
            // plaintext alert is trivially injectable). Fail the handshake
            // hard so no caller mistakes the closed engine for a completed
            // one.
            AlertDescription::CloseNotify if !engine.handshake_completed() => {
                engine.close();
                engine.records().close_ccs_window();
                return Err(Error::AlertReceived(AlertDescription::CloseNotify));
            }
            AlertDescription::CloseNotify => {
                engine.records().received_close_notify = true;
                engine.close();
                return Ok(());
            }
            // RFC 5246 §7.2.2: only at warning level - a fatal-level alert
            // is fatal whatever its description.
            AlertDescription::UserCanceled | AlertDescription::NoRenegotiation if !alert.fatal => {}
            _ => {
                // Any other alert (fatal, or a warning we do not recognise
                // as benign) ends the connection: no further records are
                // processed and writes are refused (RFC 5246 §7.2.2),
                // matching the TLS 1.3 core.
                engine.close();
                engine.records().close_ccs_window();
                return Err(Error::AlertReceived(alert.description));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::crypto::{AeadAlg, aead12::RecordCrypter12};

    #[test]
    fn close_notify_at_write_cap_latches_error() {
        let alg = AeadAlg::Aes128Gcm;
        let mut write = RecordCrypter12::new(alg, &[0; 16], &[0; 4]);
        write.set_seq(alg.max_tls_write_records_per_key());
        let mut records = Records12::new();
        records.write = Some(write.into());

        for _ in 0..2 {
            records.send_close_notify();
            assert_eq!(records.check_write_error(), Err(Error::TooManyRecords));
            assert!(!records.sent_close_notify);
            assert!(records.io.write_tls().is_empty());
        }
    }
}
