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
//! [`ConnectionCore`]: super::record13::ConnectionCore

use super::common::CloseReason;
use super::records::RecordBuffers;
use crate::tls::codec::{
    AlertAction, Framing, InboundAlertPolicy, MAX_PLAINTEXT_FRAGMENT, ParsedRecord,
    RECORD_HEADER_LEN, Random, RecordHeader, fragments, is_legal_record_version, read_record_with,
    write_record,
};
use crate::tls::crypto::SuiteParams;
use crate::tls::crypto::aead12::RecordCrypter12;
use crate::tls::{
    Alert, AlertDescription, AlertLevel, ContentType, Error, InternalFault, ProtocolVersion,
    RecordRule, VersionFault,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::Range;

/// One decoded inbound message.
pub(super) enum Incoming12 {
    /// A complete handshake message, header included.
    Handshake(Vec<u8>),
    /// Application data arrived and is buffered for the reader.
    ApplicationData,
    Alerts(AlertAction),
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
    /// Our protection, once our own `ChangeCipherSpec` is out.
    write: Option<Box<RecordCrypter12>>,
    /// The peer's protection, once its `ChangeCipherSpec` is in.
    read: Option<Box<RecordCrypter12>>,
    /// The peer's key, derived and waiting for its `ChangeCipherSpec`.
    pending_read: Option<Box<RecordCrypter12>>,
    /// Our key, derived and waiting for our `ChangeCipherSpec`.
    pending_write: Option<Box<RecordCrypter12>>,
    /// `true` while a `ChangeCipherSpec` may arrive (from the hello to the
    /// peer's `Finished`).
    ccs_window_open: bool,
    /// The peer's `ChangeCipherSpec` was processed; RFC 5246 §7.1 allows one.
    ccs_received: bool,
    /// The first byte of a two-byte alert split across records.
    alert_level: Option<AlertLevel>,
    /// First failure to queue a record from an infallible send operation.
    write_error: Option<Error>,
    /// We queued our `close_notify`; nothing but it follows (RFC 5246 §7.2.1).
    sent_close_notify: bool,
    /// The peer's `record_size_limit` (RFC 8449), bounding the plaintext of
    /// every protected record we send.
    pub(super) peer_record_size_limit: Option<crate::tls::RecordSizeLimit>,
    /// Our own `record_size_limit`, once the peer acknowledged it: a larger
    /// protected record from the peer is a fatal `record_overflow` (RFC 8449
    /// §4).
    pub(super) inbound_record_size_limit: Option<crate::tls::RecordSizeLimit>,
}

impl Records12 {
    pub(super) fn sent_close_notify(&self) -> bool {
        self.sent_close_notify
    }

    pub(super) fn new() -> Self {
        Records12 {
            io: RecordBuffers::default(),
            write: None,
            read: None,
            pending_read: None,
            pending_write: None,
            ccs_window_open: true,
            ccs_received: false,
            alert_level: None,
            write_error: None,
            sent_close_notify: false,
            peer_record_size_limit: None,
            inbound_record_size_limit: None,
        }
    }

    pub(super) fn check_write_error(&self) -> Result<(), Error> {
        match &self.write_error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    /// Whether the peer's `ChangeCipherSpec` has installed its key, which is
    /// what its `Finished` must be protected under.
    pub(super) fn peer_keys_active(&self) -> bool {
        self.read.is_some() && self.ccs_received
    }

    /// Parks both derived keys until the `ChangeCipherSpec` of each side.
    pub(super) fn stage_keys(&mut self, read: Box<RecordCrypter12>, write: Box<RecordCrypter12>) {
        self.pending_read = Some(read);
        self.pending_write = Some(write);
    }

    /// The handshake will not complete, so our staged key is never put to use. The
    /// peer's stays: it can still send its `ChangeCipherSpec` and a last alert.
    pub(super) fn forget_staged_write_key(&mut self) {
        self.pending_write = None;
    }

    /// Parks the peer's key until its `ChangeCipherSpec`.
    pub(super) fn stage_read(&mut self, read: Box<RecordCrypter12>) {
        self.pending_read = Some(read);
    }

    /// Sends our `ChangeCipherSpec` and protects everything after it under
    /// `write`.
    pub(super) fn change_write_key(&mut self, write: Box<RecordCrypter12>) {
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

    /// The handshake is over: a further `ChangeCipherSpec` is a violation.
    pub(super) fn close_ccs_window(&mut self) {
        self.ccs_window_open = false;
    }

    /// Frames `payload` unprotected, in records of at most 2^14 bytes.
    pub(super) fn emit_plain(&mut self, ct: ContentType, payload: &[u8]) {
        if self.write_error.is_some() {
            return;
        }
        for chunk in fragments(payload, MAX_PLAINTEXT_FRAGMENT) {
            if let Err(error) =
                write_record(&mut self.io.outbuf, ct, ProtocolVersion::TLSv1_2, chunk)
            {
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
        crypter.encrypt_into(ct, payload, &mut self.io.outbuf)
    }

    /// Queues an alert, protected once our write key is in.
    pub(super) fn emit_alert(&mut self, alert: Alert) -> Result<(), Error> {
        // RFC 5246 §7.2.1: nothing follows our own close_notify.
        if self.sent_close_notify {
            return Ok(());
        }
        if self.write.is_some() {
            self.emit_encrypted(ContentType::Alert, &alert.encode())
        } else {
            self.emit_plain(ContentType::Alert, &alert.encode());
            self.check_write_error()
        }
    }

    /// Queues a `close_notify` warning alert, once.
    pub(super) fn send_close_notify(&mut self) {
        if self.sent_close_notify || self.write_error.is_some() {
            return;
        }
        match self.emit_alert(Alert::warning(AlertDescription::CloseNotify)) {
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
        let cap = self
            .peer_record_size_limit
            .map_or(MAX_PLAINTEXT_FRAGMENT, |l| {
                l.send_cap(crate::tls::ProtocolVersion::TLSv1_2)
            });
        let chunks = fragments(data, cap);
        let write = self.write.as_ref().ok_or(Error::InappropriateState)?;
        let overhead = RECORD_HEADER_LEN + write.expansion();
        let wire_len = data
            .len()
            .saturating_add(chunks.len().saturating_mul(overhead));
        self.io.check_output(wire_len)?;
        write.check_application_capacity(chunks.len())?;
        for chunk in chunks {
            self.emit_encrypted(ContentType::ApplicationData, chunk)?;
        }
        Ok(())
    }

    /// RFC 8449 §4: a protected record whose plaintext exceeds the
    /// `record_size_limit` we advertised is a fatal `record_overflow`.
    fn check_inbound_record_size_limit(&self, plaintext_len: usize) -> Result<(), Error> {
        match self.inbound_record_size_limit {
            Some(limit)
                if !limit.accepts_inbound(crate::tls::ProtocolVersion::TLSv1_2, plaintext_len) =>
            {
                Err(RecordRule::NegotiatedLength.into())
            }
            _ => Ok(()),
        }
    }

    /// Removes the peer's protection from the fragment at `frag` in place,
    /// once its key is in, and returns where the plaintext lies in `inbuf`.
    fn open(&mut self, header: &RecordHeader, frag: Range<usize>) -> Result<Range<usize>, Error> {
        let Some(c) = self.read.as_mut() else {
            return Ok(frag);
        };
        let (_ct, r) = c.decrypt_in_place(header, &mut self.io.inbuf[frag.clone()])?;
        self.check_inbound_record_size_limit(r.len())?;
        Ok(frag.start + r.start..frag.start + r.end)
    }

    /// RFC 5246 sections 6.2.1 and 7.2. An alert record can hold several
    /// messages or part of one. Charge each complete alert once and stop
    /// at the first one that ends the connection.
    fn alerts(&mut self, plain: Range<usize>, connected: bool) -> Result<AlertAction, Error> {
        if plain.is_empty() {
            return Err(RecordRule::EmptyAlert.into());
        }
        for &byte in &self.io.inbuf[plain] {
            let Some(level) = self.alert_level.take() else {
                self.alert_level = Some(AlertLevel::decode(byte)?);
                continue;
            };
            let alert = Alert {
                level,
                description: AlertDescription::from_u8(byte),
            };
            self.io.budget.control()?;
            let action = InboundAlertPolicy::Tls12.classify(alert, connected);
            if action != AlertAction::Continue {
                return Ok(action);
            }
        }
        Ok(AlertAction::Continue)
    }

    /// Pulls the next decoded message from the inbound buffer, or `Ok(None)`
    /// if more bytes are needed. The read cursor moves past each record
    /// before it is looked at, so an error leaves nothing to re-read.
    pub(super) fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming12>, Error> {
        loop {
            // A complete buffered handshake message takes priority.
            if let Some(msg) = self.io.hs_pending.pop() {
                self.io.budget.control()?;
                return Ok(Some(Incoming12::Handshake(msg)));
            }

            // Only protected records have room for ciphertext expansion.
            let framing = if self.read.is_some() {
                Framing::Any
            } else {
                Framing::Plaintext
            };
            let Some(ParsedRecord {
                header,
                content_type,
                version,
                fragment: _,
                len,
            }) = read_record_with(&self.io.inbuf[self.io.in_off..], framing)?
            else {
                return Ok(None);
            };
            let valid = match at.version {
                VersionRule::ClientFirstFlight => version >> 8 == 3,
                VersionRule::ServerFirstFlight if content_type == ContentType::Alert => {
                    version >> 8 == 3
                }
                VersionRule::ServerFirstFlight => is_legal_record_version(version),
                VersionRule::Negotiated => version == ProtocolVersion::TLSv1_2.as_u16(),
            };
            if !valid {
                return Err(match at.version {
                    VersionRule::Negotiated => RecordRule::Version.into(),
                    VersionRule::ClientFirstFlight | VersionRule::ServerFirstFlight => {
                        VersionFault::OpeningRecord.into()
                    }
                });
            }
            // The header is the AAD; the fragment is decrypted where it is.
            let frag = self.io.in_off + RECORD_HEADER_LEN..self.io.in_off + len;
            self.io.in_off += len;

            match content_type {
                ContentType::ChangeCipherSpec => {
                    // Exactly `[0x01]`, inside the window, once per direction
                    // (RFC 5246 §7.1), and only when the engine waits for the
                    // peer's Finished with its key staged. RFC 5246 §6.2.1:
                    // no handshake message spans the key change, so nothing
                    // read in plaintext may be left half-assembled.
                    let broken = if !self.ccs_window_open {
                        Some(RecordRule::ChangeCipherSpecTurn)
                    } else if self.io.inbuf[frag] != [0x01] {
                        Some(RecordRule::ChangeCipherSpecContent)
                    } else if self.ccs_received {
                        Some(RecordRule::ChangeCipherSpecTwice)
                    } else if !at.awaiting_finished {
                        Some(RecordRule::ChangeCipherSpecTurn)
                    } else if !self.io.hs_pending.is_empty() {
                        Some(RecordRule::HandshakeInterrupted)
                    } else if self.alert_level.is_some() {
                        Some(RecordRule::AlertInterrupted)
                    } else {
                        None
                    };
                    if let Some(rule) = broken {
                        return Err(rule.into());
                    }
                    // The engine stages the key before it waits for the Finished.
                    let read = self
                        .pending_read
                        .take()
                        .ok_or(Error::Internal(InternalFault::MissingStagedKey))?;
                    self.read = Some(read);
                    self.io.budget.control()?;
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
                        return Err(RecordRule::EmptyHandshake.into());
                    }
                    self.io.budget.handshake_fragment();
                    let RecordBuffers {
                        inbuf, hs_pending, ..
                    } = &mut self.io;
                    hs_pending.push(&inbuf[plain])?;
                }
                ContentType::ApplicationData => {
                    if self.read.is_none() {
                        return Err(RecordRule::ApplicationDataWithoutKey.into());
                    }
                    let plain = self.open(&header, frag)?;
                    if !at.connected {
                        return Err(RecordRule::EarlyApplicationData.into());
                    }
                    self.io.budget.account(self.io.app_in.len(), plain.len())?;
                    let RecordBuffers { inbuf, app_in, .. } = &mut self.io;
                    app_in.extend_from_slice(&inbuf[plain]);
                    return Ok(Some(Incoming12::ApplicationData));
                }
                ContentType::Alert => {
                    let plain = self.open(&header, frag)?;
                    return Ok(Some(Incoming12::Alerts(self.alerts(plain, at.connected)?)));
                }
                ContentType::Unknown(_) => return Err(RecordRule::UnknownType.into()),
            }
        }
    }
}

/// What the two hellos settle, set together: a suite never exists without
/// both randoms.
#[derive(Clone, Copy)]
pub(crate) struct Hello12 {
    pub(crate) suite: SuiteParams,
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
    Keyed(Hello12, crate::tls::secret::MasterSecret),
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

    #[cfg(test)]
    pub(crate) fn master(&self) -> Option<&crate::tls::secret::MasterSecret> {
        match self {
            Session12::Keyed(_, m) => Some(m),
            _ => None,
        }
    }

    /// The hello and the master secret, for a handler that runs after the
    /// key exchange.
    pub(super) fn keyed(&self) -> Result<(Hello12, &crate::tls::secret::MasterSecret), Error> {
        match self {
            Session12::Keyed(h, m) => Ok((*h, m)),
            _ => Err(Error::InappropriateState),
        }
    }

    /// Adds the master secret to the negotiated hello.
    pub(super) fn derive(&mut self, master: crate::tls::secret::MasterSecret) -> Result<(), Error> {
        let Session12::Hello(h) = self else {
            return Err(Error::InappropriateState);
        };
        let h = *h;
        *self = Session12::Keyed(h, master);
        Ok(())
    }

    /// Drops the master secret. What the hellos settled stays known.
    pub(super) fn forget_master(&mut self) {
        if let Session12::Keyed(h, _) = self {
            *self = Session12::Hello(*h);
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
    /// Parks the engine in its closed state.
    fn close(&mut self, reason: CloseReason);
    fn received_close_notify(&self) -> bool;
}

/// Queues the fatal alert for `error` and closes the engine.
pub(super) fn fail<E: Engine12>(engine: &mut E, error: &Error) {
    drop(
        engine
            .records()
            .emit_alert(Alert::fatal(error.alert_tls12())),
    );
    engine.close(CloseReason::Failed);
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
    if engine.received_close_notify() {
        engine.records().io.discard_input();
        return Ok(());
    }
    let r = drain(engine);
    if engine.received_close_notify() {
        engine.records().io.discard_input();
        return r;
    }
    // One compaction per call, on the success and the error path alike,
    // rather than one memmove per record.
    engine.records().io.compact();
    r
}

fn drain<E: Engine12>(engine: &mut E) -> Result<(), Error> {
    loop {
        let at = engine.inbound();
        match engine.records().next_message(at) {
            Ok(Some(Incoming12::Handshake(msg))) => {
                // Our close_notify went out before the handshake completed:
                // the flight this message may call for cannot follow it (RFC
                // 5246 §7.2.1).
                if engine.records().sent_close_notify && !engine.handshake_completed() {
                    engine.close(CloseReason::Failed);
                    return Err(Error::InappropriateState);
                }
                if let Err(e) = engine.handle_handshake(&msg) {
                    fail(engine, &e);
                    return Err(e);
                }
                engine.records().check_write_error()?;
            }
            // `next_message` refuses application data before the
            // handshake completes, so what arrives here is readable.
            Ok(Some(Incoming12::ApplicationData | Incoming12::Alerts(AlertAction::Continue))) => {}
            Ok(Some(Incoming12::Alerts(AlertAction::Close))) => {
                engine.close(CloseReason::Graceful);
                return Ok(());
            }
            Ok(Some(Incoming12::Alerts(AlertAction::Fatal(description)))) => {
                engine.close(CloseReason::PeerAlert(description));
                engine.records().close_ccs_window();
                return Err(Error::AlertReceived(description));
            }
            Ok(None) => return Ok(()),
            Err(e) => {
                fail(engine, &e);
                return Err(e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::crypto::AeadAlg;
    use straumr_crypto::cipher::{AeadAlgorithm, AeadKey};

    /// A failed write is returned to whoever asked for it, and only the infallible
    /// `send_close_notify` has to keep its failure. That one is not replaced.
    #[test]
    fn a_kept_write_failure_is_the_first() {
        use crate::tls::{InternalFault as I, TlsLimit};
        use straumr_crypto::cipher::AeadError;
        let seal = Err(Error::Internal(I::RecordSeal(AeadError::InputTooLong)));
        let length = Err(Error::Internal(I::RecordLength));
        let long = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1];
        let mut write = RecordCrypter12::new(AeadKey::zeroed(AeadAlgorithm::Aes128Gcm), &[0; 4]);
        write.fail_seals_for_test();
        let mut records = Records12::new();
        records.write = Some(write.into());
        let data = ContentType::ApplicationData;
        assert_eq!(records.emit_encrypted(data, &long), length);
        assert_eq!(records.send_application_data(b"x"), seal);
        records.check_write_error().unwrap();
        records.send_close_notify();
        assert_eq!(records.check_write_error(), seal);
        assert_eq!(records.emit_encrypted(data, &long), seal);
        assert!(records.io.write_tls().is_empty());

        // The queue is asked before the key. TLS 1.3 has it the other way round.
        let mut write = RecordCrypter12::new(AeadKey::zeroed(AeadAlgorithm::Aes128Gcm), &[0; 4]);
        write.set_seq_for_test(AeadAlg::Aes128Gcm.max_tls_write_records_per_key());
        let mut records = Records12::new();
        records.write = Some(write.into());
        let full = crate::tls::limits::MAX_PENDING_OUTPUT;
        records.io.outbuf.resize(full, 0);
        assert_eq!(
            records.send_application_data(b"x"),
            Err(Error::OutputBufferFull)
        );
        records.io.write_tls();
        assert_eq!(
            records.send_application_data(b"x"),
            Err(Error::Limit(TlsLimit::WriteKeyRecords))
        );
    }

    #[test]
    fn close_notify_at_write_cap_latches_error() {
        let mut write = RecordCrypter12::new(AeadKey::zeroed(AeadAlgorithm::Aes128Gcm), &[0; 4]);
        write.set_seq_for_test(AeadAlg::Aes128Gcm.max_tls_write_records_per_key());
        let mut records = Records12::new();
        records.write = Some(write.into());

        for _ in 0..2 {
            records.send_close_notify();
            assert_eq!(
                records.check_write_error(),
                Err(Error::Limit(crate::tls::TlsLimit::WriteKeyRecords))
            );
            assert!(!records.sent_close_notify);
            assert!(records.io.write_tls().is_empty());
        }
    }
}
