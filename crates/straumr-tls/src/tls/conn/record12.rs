//! The TLS 1.2 record layer, one for both TLS 1.2 engines.
//!
//! Its bytes live in the [`RecordBuffers`] the TLS 1.3 [`ConnectionCore`]
//! keeps too; what differs is the protection and what a record means. TLS 1.2
//! records keep their real content type under protection (RFC 5246 §6.2.3:
//! no `TLSInnerPlaintext` byte), and the peer's `ChangeCipherSpec` is the key
//! change rather than a middlebox courtesy (§7.1).
//!
//! [`ConnectionCore`]: super::record13::ConnectionCore

use super::engine::{Inbound, Incoming, RecordLayer};
use super::records::RecordBuffers;
use crate::tls::AlertOutcome;
use crate::tls::InternalFault;
use crate::tls::codec::{
    AlertAction, Framing, InboundAlertPolicy, MAX_PLAINTEXT_FRAGMENT, ParsedRecord,
    RECORD_HEADER_LEN, RecordHeader, RecordVersion, fragments, read_record_with, write_record,
};
use crate::tls::crypto::aead12::RecordCrypter12;
use crate::tls::crypto::aead12::Slot;
use crate::tls::{
    Alert, AlertDescription, AlertLevel, ContentType, Error, ProtocolFault, ProtocolVersion,
    RecordRule, VersionFault,
};
use alloc::boxed::Box;
use core::ops::Range;

use crate::tls::Role;

fn takes(role: Role, content_type: ContentType, version: RecordVersion) -> bool {
    match role {
        Role::Server if content_type != ContentType::Alert => version.before_server_hello(),
        Role::Client | Role::Server => version.opening(),
    }
}

/// What opens the peer's records, and so what those records may be.
enum ReadEpoch12 {
    /// Before its hello was taken.
    FirstFlight(Role),
    Plaintext,
    /// Its `ChangeCipherSpec` is due, which puts this key in use.
    ChangeDue(Box<RecordCrypter12>),
    /// The key is in use, and its Finished is due under it.
    Finishing(Box<RecordCrypter12>),
    /// The handshake is complete: application data may come, and no `ChangeCipherSpec`.
    Application(Box<RecordCrypter12>),
}

impl ReadEpoch12 {
    fn crypter_mut(&mut self) -> Option<&mut RecordCrypter12> {
        match self {
            Self::FirstFlight(_) | Self::Plaintext | Self::ChangeDue(_) => None,
            Self::Finishing(key) | Self::Application(key) => Some(key),
        }
    }

    fn is_keyed(&self) -> bool {
        matches!(self, Self::Finishing(_) | Self::Application(_))
    }

    fn check_version(
        &self,
        content_type: ContentType,
        version: RecordVersion,
    ) -> Result<(), Error> {
        match self {
            Self::FirstFlight(rule) if takes(*rule, content_type, version) => Ok(()),
            Self::FirstFlight(_) => Err(VersionFault::OpeningRecord.into()),
            _ if version.tls12() => Ok(()),
            _ => Err(RecordRule::Version.into()),
        }
    }
}

/// The TLS 1.2 record layer of one connection.
pub(crate) struct Records12 {
    pub(super) io: RecordBuffers,
    /// Our protection, once our own `ChangeCipherSpec` is out.
    write: Option<Box<RecordCrypter12>>,
    read: ReadEpoch12,
    /// The first byte of a two-byte alert split across records.
    alert_level: Option<AlertLevel>,
    /// We queued our `close_notify`; nothing but it follows (RFC 5246 §7.2.1).
    sent_close_notify: bool,
    received_close_notify: bool,
    /// We have answered a request to renegotiate. There is one answer in the life of a
    /// connection, so that a peer that goes on asking cannot make us queue without bound.
    declined_renegotiation: bool,
    limits: crate::tls::limits::RecordLimits,
}

impl Records12 {
    pub(super) fn install_limits(&mut self, limits: crate::tls::limits::RecordLimits) {
        self.limits = limits;
    }
    #[cfg(test)]
    pub(super) fn limits(&self) -> crate::tls::limits::RecordLimits {
        self.limits
    }

    pub(super) fn of_client() -> Self {
        Self::new(Role::Server)
    }

    pub(super) fn of_server(io: RecordBuffers) -> Self {
        Self {
            io,
            ..Self::new(Role::Client)
        }
    }

    fn new(peer: Role) -> Self {
        Records12 {
            io: RecordBuffers::default(),
            write: None,
            read: ReadEpoch12::FirstFlight(peer),
            alert_level: None,
            sent_close_notify: false,
            received_close_notify: false,
            declined_renegotiation: false,
            limits: Default::default(),
        }
    }

    /// The peer's hello was taken, so the version is settled.
    pub(super) fn hello_received(&mut self) {
        if matches!(self.read, ReadEpoch12::FirstFlight(_)) {
            self.read = ReadEpoch12::Plaintext;
        }
    }

    /// Nothing but its Finished is left for the peer to send, and that comes under `key`, behind
    /// a `ChangeCipherSpec`. Before this one is out of turn.
    pub(super) fn expect_change(&mut self, key: Box<RecordCrypter12>) -> Result<(), Error> {
        if !matches!(self.read, ReadEpoch12::Plaintext) {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        }
        self.read = ReadEpoch12::ChangeDue(key);
        Ok(())
    }

    /// Whether the peer's Finished, which has just come, was under its new key.
    pub(super) fn check_changed(&self) -> Result<(), Error> {
        match self.read {
            ReadEpoch12::Finishing(_) => Ok(()),
            _ => Err(ProtocolFault::FinishedBeforeChange.into()),
        }
    }

    /// The handshake is complete.
    pub(super) fn open_application(&mut self) -> Result<(), Error> {
        match core::mem::replace(&mut self.read, ReadEpoch12::Plaintext) {
            ReadEpoch12::Finishing(key) => {
                self.read = ReadEpoch12::Application(key);
                Ok(())
            }
            other => {
                self.read = other;
                Err(Error::Internal(InternalFault::RecordEpoch))
            }
        }
    }

    /// Sends our `ChangeCipherSpec` and protects everything after it under
    /// `write`.
    pub(super) fn change_write_key(&mut self, write: Box<RecordCrypter12>) -> Result<(), Error> {
        self.emit_plain(ContentType::ChangeCipherSpec, &[0x01]);
        if self.check_write_error().is_ok() {
            self.write = Some(write);
        }
        self.check_write_error()
    }

    /// Answers a request to renegotiate with a warning (RFC 5746 §4.2), once, and passes over
    /// it after that.
    pub(super) fn decline_renegotiation(&mut self) -> Result<(), Error> {
        if core::mem::replace(&mut self.declined_renegotiation, true) {
            return Ok(());
        }
        self.emit_alert(Alert::warning(AlertDescription::NoRenegotiation))
    }

    /// Frames `payload` unprotected, in records of at most 2^14 bytes.
    fn emit_plain(&mut self, ct: ContentType, payload: &[u8]) {
        if self.check_write_error().is_err() {
            return;
        }
        for chunk in fragments(payload, MAX_PLAINTEXT_FRAGMENT) {
            if let Err(error) = self
                .io
                .output
                .append(|out| write_record(out, ct, ProtocolVersion::TLSv1_2, chunk))
            {
                self.io.output.fail(error);
                break;
            }
        }
    }

    /// Protects `payload` (one fragment) under the write key and frames it.
    /// The engine must have sent our `ChangeCipherSpec` first.
    pub(super) fn emit_encrypted(&mut self, ct: ContentType, payload: &[u8]) -> Result<(), Error> {
        self.protect(ct, payload, Slot::Ordinary)
    }
    fn protect(&mut self, ct: ContentType, payload: &[u8], slot: Slot) -> Result<(), Error> {
        self.check_write_error()?;
        let crypter = self.write.as_mut().ok_or(InternalFault::RecordEpoch)?;
        self.io
            .output
            .append(|out| crypter.encrypt_into(ct, payload, slot, out))
    }

    /// Queues an alert, protected once our write key is in.
    fn emit_alert(&mut self, alert: Alert) -> Result<(), Error> {
        // RFC 5246 §7.2.1: nothing follows our own close_notify.
        if self.sent_close_notify {
            return Ok(());
        }
        if self.write.is_some() {
            let slot = if alert.level == AlertLevel::Fatal
                || alert.description == AlertDescription::CloseNotify
            {
                Slot::Closing
            } else {
                Slot::Ordinary
            };
            self.protect(ContentType::Alert, &alert.encode(), slot)
        } else {
            self.emit_plain(ContentType::Alert, &alert.encode());
            self.check_write_error()
        }
    }

    /// RFC 8449 §4: a protected record whose plaintext exceeds the
    /// `record_size_limit` we advertised is a fatal `record_overflow`.
    fn check_inbound_record_size_limit(&self, plaintext_len: usize) -> Result<(), Error> {
        match self.limits.receive {
            Some(limit) if !limit.accepts_inbound(ProtocolVersion::TLSv1_2, plaintext_len) => {
                Err(RecordRule::NegotiatedLength.into())
            }
            _ => Ok(()),
        }
    }

    /// Removes the peer's protection from the fragment at `frag` in place,
    /// once its key is in, and returns where the plaintext lies in `inbuf`.
    fn open(&mut self, header: &RecordHeader, frag: Range<usize>) -> Result<Range<usize>, Error> {
        let Some(c) = self.read.crypter_mut() else {
            return Ok(frag);
        };
        let (_ct, r) = c.decrypt_in_place(header, &mut self.io.inbuf[frag.clone()])?;
        self.check_inbound_record_size_limit(r.len())?;
        Ok(frag.start + r.start..frag.start + r.end)
    }

    /// The peer's `ChangeCipherSpec`: exactly `[0x01]`, once (RFC 5246 §7.1), and only when all
    /// that is left is its Finished. RFC 5246 §6.2.1: no handshake message spans the key
    /// change, so nothing read in plaintext may be left half-assembled.
    fn change_read_key(&mut self, content: Range<usize>) -> Result<(), Error> {
        if matches!(self.read, ReadEpoch12::Application(_)) {
            return Err(RecordRule::ChangeCipherSpecTurn.into());
        }
        if self.io.inbuf[content] != [0x01] {
            return Err(RecordRule::ChangeCipherSpecContent.into());
        }
        let read = core::mem::replace(&mut self.read, ReadEpoch12::Plaintext);
        let ReadEpoch12::ChangeDue(key) = read else {
            let twice = matches!(read, ReadEpoch12::Finishing(_));
            self.read = read;
            return Err(if twice {
                RecordRule::ChangeCipherSpecTwice.into()
            } else {
                RecordRule::ChangeCipherSpecTurn.into()
            });
        };
        if !self.io.hs_pending.is_empty() {
            return Err(RecordRule::HandshakeInterrupted.into());
        }
        if self.alert_level.is_some() {
            return Err(RecordRule::AlertInterrupted.into());
        }
        self.read = ReadEpoch12::Finishing(key);
        self.io.budget.control()
    }

    /// RFC 5246 sections 6.2.1 and 7.2. An alert record can hold several
    /// messages or part of one. Charge each complete alert once and stop
    /// at the first one that ends the connection.
    fn alerts(
        &mut self,
        plain: Range<usize>,
        phase: crate::tls::codec::ReceivePhase,
    ) -> Result<AlertAction, Error> {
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
            match self
                .io
                .budget
                .alert(InboundAlertPolicy::Tls12, alert, phase)?
            {
                AlertAction::Continue => {}
                action => {
                    self.received_close_notify = action == AlertAction::Close;
                    return Ok(action);
                }
            }
        }
        Ok(AlertAction::Continue)
    }
}

impl RecordLayer for Records12 {
    fn io(&self) -> &RecordBuffers {
        &self.io
    }

    fn io_mut(&mut self) -> &mut RecordBuffers {
        &mut self.io
    }

    fn reads_application(&self) -> bool {
        matches!(self.read, ReadEpoch12::Application(_))
    }

    fn end_drain(&mut self) -> Result<(), Error> {
        self.check_write_error()
    }

    fn emit_handshake(&mut self, message: &[u8]) -> Result<(), Error> {
        if self.write.is_none() {
            self.emit_plain(ContentType::Handshake, message);
        } else if let Err(error) = self.emit_encrypted(ContentType::Handshake, message) {
            self.io.output.fail(error);
        }
        self.check_write_error()
    }

    /// Protects application data, in records of at most 2^14 bytes or the
    /// peer's `record_size_limit` (RFC 5246 §6.2.1; RFC 8449 §4: in TLS 1.2
    /// the limit is the plaintext fragment length itself). The whole write
    /// is refused up front if the key's record budget cannot carry it.
    ///
    /// The peer's `close_notify` ends our side as well (RFC 5246 §7.2.1).
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        self.check_write_error()?;
        if self.sent_close_notify || self.reply_required() {
            return Err(Error::InappropriateState);
        }
        let cap = self.limits.send.map_or(MAX_PLAINTEXT_FRAGMENT, |l| {
            l.send_cap(ProtocolVersion::TLSv1_2)
        });
        let chunks = fragments(data, cap);
        let write = self.write.as_ref().ok_or(InternalFault::RecordEpoch)?;
        // Draining the queue cannot recover a spent key. Report that first.
        write.check_application_capacity(chunks.len())?;
        let overhead = RECORD_HEADER_LEN + write.expansion();
        let wire_len = data
            .len()
            .saturating_add(chunks.len().saturating_mul(overhead));
        self.io.check_output(wire_len)?;
        for chunk in chunks {
            self.emit_encrypted(ContentType::ApplicationData, chunk)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn send_early(&mut self, data: &[u8]) -> Result<(), Error> {
        self.emit_encrypted(ContentType::ApplicationData, data)
    }

    fn send_close_notify(&mut self) -> Result<(), Error> {
        self.check_write_error()?;
        if !self.sent_close_notify {
            self.emit_alert(Alert::warning(AlertDescription::CloseNotify))
                .inspect_err(|error| {
                    self.io.output.fail(error.clone());
                })?;
            self.sent_close_notify = true;
        }
        Ok(())
    }

    fn send_alert(&mut self, description: AlertDescription) -> AlertOutcome {
        if self.sent_close_notify {
            return AlertOutcome::Suppressed;
        }
        let result = self.emit_alert(Alert::fatal(description));
        match result {
            Ok(()) => AlertOutcome::Queued,
            Err(_) => AlertOutcome::Failed,
        }
    }

    fn alert_for(error: &Error) -> AlertDescription {
        error.alert_tls12()
    }

    fn sent_close_notify(&self) -> bool {
        self.sent_close_notify
    }

    fn reply_required(&self) -> bool {
        self.received_close_notify
    }
    fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }

    fn record_size_limit_negotiated(&self) -> bool {
        self.limits.receive.is_some()
    }

    /// The read cursor moves past each record before it is looked at, so an error leaves
    /// nothing to re-read.
    fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error> {
        loop {
            // A complete buffered handshake message takes priority.
            if let Some(msg) = self.io.hs_pending.pop(at.certificate)? {
                self.io.budget.control()?;
                return Ok(Some(Incoming::Handshake(msg)));
            }

            // Only protected records have room for ciphertext expansion.
            let framing = if self.read.is_keyed() {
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
            self.read.check_version(content_type, version)?;
            // The header is the AAD; the fragment is decrypted where it is.
            let frag = self.io.in_off + RECORD_HEADER_LEN..self.io.in_off + len;
            self.io.in_off += len;

            match content_type {
                ContentType::ChangeCipherSpec => self.change_read_key(frag)?,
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
                    hs_pending.push(&inbuf[plain]);
                }
                ContentType::ApplicationData => {
                    if !self.read.is_keyed() {
                        return Err(RecordRule::ApplicationDataWithoutKey.into());
                    }
                    let plain = self.open(&header, frag)?;
                    // The peer is not authenticated yet, so nobody is ever shown this.
                    if !self.reads_application() {
                        return Err(RecordRule::EarlyApplicationData.into());
                    }
                    self.io.budget.account(self.io.app_in.len(), plain.len())?;
                    let RecordBuffers { inbuf, app_in, .. } = &mut self.io;
                    app_in.extend_from_slice(&inbuf[plain]);
                    return Ok(Some(Incoming::ApplicationData));
                }
                ContentType::Alert => {
                    let plain = self.open(&header, frag)?;
                    return Ok(Some(Incoming::Alerts(self.alerts(plain, at.phase)?)));
                }
                ContentType::Unknown(_) => return Err(RecordRule::UnknownType.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_crypto::cipher::{AeadAlgorithm, AeadKey};

    fn key() -> Box<RecordCrypter12> {
        RecordCrypter12::new(AeadKey::aes_128_gcm([0; 16].into()), &[0; 4]).into()
    }

    /// A failed write is returned to whoever asked for it, and what fails without anybody to
    /// ask is kept. The first of those is not replaced.
    #[test]
    fn a_kept_write_failure_is_the_first() {
        use crate::tls::{InternalFault as I, TlsLimit};
        use straumr_crypto::cipher::AeadLengthError;
        let seal = Err(Error::Internal(I::RecordSeal(AeadLengthError::Payload(0))));
        let length = Err(Error::Internal(I::RecordLength));
        let long = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1];
        let data = ContentType::ApplicationData;
        for flight in [false, true] {
            let mut write = key();
            write.fail_seals_for_test();
            let mut records = Records12::of_client();
            records.write = Some(write);
            assert_eq!(records.emit_encrypted(data, &long), length);
            assert_eq!(records.send_application_data(b"x"), seal);
            records.check_write_error().unwrap();
            if flight {
                assert_eq!(records.emit_handshake(&[20, 0, 0, 0]), seal);
            } else {
                assert_eq!(records.send_close_notify(), seal);
            }
            assert_eq!(records.check_write_error(), seal);
            assert_eq!(records.emit_encrypted(data, &long), seal);
            assert_eq!(records.send_close_notify(), seal);
            assert!(records.io.write_tls().is_empty());
        }

        let mut records = Records12::of_client();
        records.write = Some(key());
        let full = crate::tls::limits::MAX_PENDING_OUTPUT;
        records.io.output.buffer().resize(full, 0);
        assert_eq!(
            records.send_application_data(b"x"),
            Err(Error::OutputBufferFull)
        );
        let mut write = key();
        write.set_seq_for_test(
            crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max(),
        );
        records.write = Some(write);
        assert_eq!(
            records.send_application_data(b"x"),
            Err(Error::Limit(TlsLimit::WriteKeyRecords(23_726_565)))
        );
        assert_eq!(records.io.write_tls().len(), full);
        assert_eq!(
            records.send_application_data(b"x"),
            Err(Error::Limit(TlsLimit::WriteKeyRecords(23_726_565)))
        );
    }

    #[test]
    fn only_closing_alerts_may_take_the_last_slot() {
        let cap = crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max();
        for (alert, closing) in [
            (Alert::warning(AlertDescription::NoRenegotiation), false),
            (Alert::warning(AlertDescription::CloseNotify), true),
            (Alert::fatal(AlertDescription::InternalError), true),
        ] {
            let mut write = key();
            write.set_seq_for_test(cap - 1);
            let mut records = Records12::of_client();
            records.write = Some(write);
            let result = records.emit_alert(alert);
            if closing {
                result.unwrap();
            } else {
                assert_eq!(
                    result,
                    Err(Error::Limit(crate::tls::TlsLimit::WriteKeyRecords(cap - 1)))
                );
            }
            assert_eq!(records.io.write_tls().is_empty(), !closing);
        }
    }

    #[test]
    fn close_notify_at_write_cap_latches_error() {
        let mut write = key();
        write.set_seq_for_test(
            crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max(),
        );
        let mut records = Records12::of_client();
        records.write = Some(write);

        let full = Err(Error::Limit(crate::tls::TlsLimit::WriteKeyRecords(
            23_726_565,
        )));
        for _ in 0..2 {
            assert_eq!(records.send_close_notify(), full);
            assert_eq!(records.check_write_error(), full);
            assert!(!records.sent_close_notify);
            assert!(records.io.write_tls().is_empty());
        }
    }

    /// Each epoch has its own answer to a `ChangeCipherSpec`, and only one takes it.
    #[test]
    fn a_change_of_keys_has_one_place() {
        use RecordRule::{
            ChangeCipherSpecContent as Content, ChangeCipherSpecTurn as Turn,
            ChangeCipherSpecTwice as Twice, HandshakeInterrupted,
        };
        let at = Inbound {
            certificate: None,
            phase: crate::tls::codec::ReceivePhase::Handshaking,
        };
        let outcome = |read, before: &[u8], body: u8| {
            let mut records = Records12::of_client();
            records.read = read;
            records.io.feed(before);
            records.io.feed(&[20, 3, 3, 0, 1, body]);
            let done = records.next_message(at).map(|message| {
                assert!(message.is_none());
            });
            (done, records.check_changed().is_ok())
        };
        let refused = |rule: RecordRule| Err(rule.into());
        let first = || ReadEpoch12::FirstFlight(Role::Server);
        for (read, wrong, right) in [
            (first(), Content, Turn),
            (ReadEpoch12::Plaintext, Content, Turn),
            (ReadEpoch12::Application(key()), Turn, Turn),
        ] {
            let again = match &read {
                ReadEpoch12::Application(_) => ReadEpoch12::Application(key()),
                ReadEpoch12::Plaintext => ReadEpoch12::Plaintext,
                _ => first(),
            };
            assert_eq!(outcome(read, &[], 2), (refused(wrong), false));
            assert_eq!(outcome(again, &[], 1), (refused(right), false));
        }
        let finishing = || ReadEpoch12::Finishing(key());
        assert_eq!(outcome(finishing(), &[], 2), (refused(Content), true));
        assert_eq!(outcome(finishing(), &[], 1), (refused(Twice), true));

        let due = || ReadEpoch12::ChangeDue(key());
        assert_eq!(outcome(due(), &[], 2), (refused(Content), false));
        assert_eq!(outcome(due(), &[], 1), (Ok(()), true));
        let half = [22, 3, 3, 0, 1, 20];
        let part = outcome(due(), &half, 1);
        assert_eq!(part, (refused(HandshakeInterrupted), false));
    }

    /// Half an alert is not a message that is passed over, so it cannot span the change either.
    #[test]
    fn an_alert_does_not_span_the_change_of_keys() {
        let mut records = Records12::of_client();
        records.read = ReadEpoch12::ChangeDue(key());
        records.io.feed(&[21, 3, 3, 0, 1, 1, 20, 3, 3, 0, 1, 1]);
        let at = Inbound {
            certificate: None,
            phase: crate::tls::codec::ReceivePhase::Handshaking,
        };
        let half = records.next_message(at);
        assert!(matches!(
            half,
            Ok(Some(Incoming::Alerts(AlertAction::Continue)))
        ));
        let refused = records.next_message(at).err();
        assert_eq!(refused, Some(RecordRule::AlertInterrupted.into()));
    }

    /// The key that comes with the change is not left behind by one that is refused.
    #[test]
    fn epochs_are_entered_in_order() {
        let state = Err(Error::Internal(InternalFault::RecordEpoch));
        let mut records = Records12::of_client();
        assert_eq!(records.expect_change(key()), state);
        assert_eq!(records.open_application(), state);
        records.hello_received();
        assert_eq!(records.open_application(), state);
        assert_eq!(records.expect_change(key()), Ok(()));
        assert_eq!(records.expect_change(key()), state);
        assert_eq!(records.open_application(), state);
        assert!(records.check_changed().is_err());
        assert!(!records.reads_application());
    }
}
