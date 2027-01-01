//! The TLS 1.2 record layer, one for both TLS 1.2 engines.
//!
//! Its bytes live in the [`RecordBuffers`] the TLS 1.3 [`ConnectionCore`]
//! keeps too; what differs is the protection and what a record means. TLS 1.2
//! records keep their real content type under protection (RFC 5246 §6.2.3:
//! no `TLSInnerPlaintext` byte), and the peer's `ChangeCipherSpec` is the key
//! change rather than a middlebox courtesy (§7.1).
//!
//! [`ConnectionCore`]: super::record13::ConnectionCore

use super::input::{Inbound, Received};
use super::records::{Incoming, Output, RecordBuffers, RecordLayer, Writer};
use crate::tls::InternalFault;
use crate::tls::codec::{
    AlertAction, Framing, InboundAlertPolicy, MAX_PLAINTEXT_FRAGMENT, ParsedRecord,
    RECORD_HEADER_LEN, RecordHeader, fragments, read_record_with,
};
use crate::tls::crypto::aead12::RecordCrypter12;
use crate::tls::crypto::aead12::Slot;
use crate::tls::crypto::{Opener, Sealer};
use crate::tls::{
    Alert, AlertDescription, AlertLevel, ContentType, Error, ProtocolFault, ProtocolVersion,
    RecordRule, Role,
};
use alloc::boxed::Box;
use core::ops::Range;
use straumr_crypto::cipher::{Aead, AeadLengthError, AeadTag, SealNonce};

/// What opens the peer's records, and so what those records may be.
enum ReadEpoch12 {
    Plaintext,
    /// Its `ChangeCipherSpec` is due, which puts this key in use.
    ChangeDue(Box<RecordCrypter12<Opener>>),
    /// The key is in use, and its Finished is due under it.
    Finishing(Box<RecordCrypter12<Opener>>),
    /// The handshake is complete: application data may come, and no `ChangeCipherSpec`.
    Application(Box<RecordCrypter12<Opener>>),
}

impl ReadEpoch12 {
    fn crypter_mut(&mut self) -> Option<&mut RecordCrypter12<Opener>> {
        match self {
            Self::Plaintext | Self::ChangeDue(_) => None,
            Self::Finishing(key) | Self::Application(key) => Some(key),
        }
    }

    fn is_keyed(&self) -> bool {
        matches!(self, Self::Finishing(_) | Self::Application(_))
    }
}

/// The TLS 1.2 record layer of one connection.
pub(crate) struct Records12 {
    role: Role,
    pub(super) io: RecordBuffers,
    /// Our protection, once our own `ChangeCipherSpec` is out.
    write: Option<Box<RecordCrypter12<Sealer>>>,
    read: ReadEpoch12,
    /// The first byte of a two-byte alert split across records.
    alert_level: Option<AlertLevel>,
    /// We have answered a request to renegotiate. There is one answer in the life of a
    /// connection, so that a peer that goes on asking cannot make us queue without bound.
    declined_renegotiation: bool,
    limits: crate::tls::limits::RecordLimits,
}

/// RFC 5246 §7.4.1.1 excludes a HelloRequest during the handshake
/// from both the state machine and the transcript.
pub(super) fn hello_request(message: Received<'_>) -> Result<bool, Error> {
    if message.name() != crate::tls::HandshakeMessage::HelloRequest {
        return Ok(false);
    }
    crate::tls::codec::handshake12::empty(message.name(), message.body())?;
    Ok(true)
}

impl Records12 {
    pub(super) fn install_limits(&mut self, limits: crate::tls::limits::RecordLimits) {
        self.limits = limits;
    }

    pub(super) fn new(role: Role, io: RecordBuffers) -> Self {
        Records12 {
            role,
            io,
            write: None,
            read: ReadEpoch12::Plaintext,
            alert_level: None,
            declined_renegotiation: false,
            limits: Default::default(),
        }
    }

    /// Nothing but its Finished is left for the peer to send, and that comes under `key`, behind
    /// a `ChangeCipherSpec`. Before this one is out of turn.
    pub(super) fn expect_change(&mut self, key: Box<RecordCrypter12>) -> Result<(), Error> {
        if !matches!(self.read, ReadEpoch12::Plaintext) {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        }
        self.read = ReadEpoch12::ChangeDue(Box::new(key.into_direction()));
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
    /// `write`. This happens once, and a second time changes and sends nothing.
    pub(super) fn change_write_key(&mut self, write: Box<RecordCrypter12>) -> Result<(), Error> {
        if self.write.is_some() {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        }
        self.io.output.plain(ContentType::ChangeCipherSpec, &[1])?;
        self.write = Some(Box::new(write.into_direction()));
        Ok(())
    }

    /// Answers a request to renegotiate with a warning (RFC 5746 §4.2), once, and passes over
    /// it after that.
    pub(super) fn decline_renegotiation(&mut self) -> Result<(), Error> {
        if self.sent_close_notify() || core::mem::replace(&mut self.declined_renegotiation, true) {
            return Ok(());
        }
        self.emit_alert(Alert::warning(AlertDescription::NoRenegotiation))
    }

    /// Protects `payload` (one fragment) under the write key and frames it.
    /// The engine must have sent our `ChangeCipherSpec` first.
    pub(super) fn emit_encrypted(&mut self, ct: ContentType, payload: &[u8]) -> Result<(), Error> {
        self.protect(ct, payload, Slot::Ordinary)
    }
    fn protect(&mut self, ct: ContentType, payload: &[u8], slot: Slot) -> Result<(), Error> {
        self.protect_with(ct, payload, slot, Aead::seal_with_nonce)
    }

    /// [`Self::protect`] with `seal` in the place of [`Aead::seal_with_nonce`], see
    /// [`RecordCrypter12::encrypt_with`].
    fn protect_with(
        &mut self,
        ct: ContentType,
        payload: &[u8],
        slot: Slot,
        seal: impl FnOnce(&Aead, SealNonce, &[u8], &mut [u8]) -> Result<AeadTag, AeadLengthError>,
    ) -> Result<(), Error> {
        self.check_write_error()?;
        let crypter = self.write.as_mut().ok_or(InternalFault::RecordEpoch)?;
        self.io
            .output
            .append(|out| crypter.encrypt_with(ct, payload, slot, out, seal))
    }

    /// Queues an alert, protected once our write key is in.
    fn emit_alert(&mut self, alert: Alert) -> Result<(), Error> {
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
            self.io.output.plain(ContentType::Alert, &alert.encode())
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

    fn allow_record(&self, kind: ContentType) -> Result<(), Error> {
        self.io.hs_pending.allow_record(kind)?;
        if kind != ContentType::Alert && self.alert_level.is_some() {
            return Err(RecordRule::AlertInterrupted.into());
        }
        Ok(())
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
        self.allow_record(ContentType::ChangeCipherSpec)?;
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
                    self.io.received_close_notify = action == AlertAction::Close;
                    return Ok(action);
                }
            }
        }
        Ok(AlertAction::Continue)
    }
}

impl Writer for Records12 {
    fn output(&self) -> &Output {
        &self.io.output
    }
    fn output_mut(&mut self) -> &mut Output {
        &mut self.io.output
    }
    fn write_alert(&mut self, alert: Alert) -> Result<(), Error> {
        self.emit_alert(alert)
    }
}

impl RecordLayer for Records12 {
    fn io(&self) -> &RecordBuffers {
        &self.io
    }

    fn io_mut(&mut self) -> &mut RecordBuffers {
        &mut self.io
    }

    fn post_handshake(&mut self, message: Received<'_>) -> Result<(), Error> {
        use crate::tls::HandshakeMessage as M;
        match (self.role, message.name()) {
            (Role::Client, M::HelloRequest) => {
                crate::tls::codec::handshake12::empty(M::HelloRequest, message.body())?;
            }
            (Role::Server, M::ClientHello) => {}
            (Role::Server, M::HelloRequest) => {
                return Err(ProtocolFault::HelloRequestFromClient.into());
            }
            (_, other) => return Err(ProtocolFault::AfterFinished(other).into()),
        }
        self.decline_renegotiation()
    }

    fn reads_application(&self) -> bool {
        matches!(self.read, ReadEpoch12::Application(_))
    }

    fn end_drain(&mut self) -> Result<(), Error> {
        self.check_write_error()
    }

    fn emit_handshake(&mut self, message: &[u8]) -> Result<(), Error> {
        if self.write.is_none() {
            return self.io.output.plain(ContentType::Handshake, message);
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
        self.application_writable()?;
        let cap = self.limits.send.map_or(MAX_PLAINTEXT_FRAGMENT, |l| {
            l.send_cap(ProtocolVersion::TLSv1_2)
        });
        let chunks = fragments(data, cap);
        let write = self.write.as_ref().ok_or(InternalFault::RecordEpoch)?;
        // Draining the queue cannot recover a spent key. Report that first.
        write
            .check_application_capacity(chunks.len())
            .map_err(Error::before_write)?;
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

    const VERSION: ProtocolVersion = ProtocolVersion::TLSv1_2;

    fn record_size_limit_negotiated(&self) -> bool {
        self.limits.receive.is_some()
    }

    /// The read cursor moves past each record before it is looked at, so an error leaves
    /// nothing to re-read.
    fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error> {
        loop {
            if let Some(incoming) = self.take_message(at)? {
                return Ok(Some(incoming));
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
            if !version.tls12() {
                return Err(RecordRule::Version.into());
            }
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
                    self.allow_record(content_type)?;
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
                    self.allow_record(content_type)?;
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
                    self.allow_record(content_type)?;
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

    #[test]
    fn an_unwinding_seal_keeps_only_finished_records() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let mut records = Records12::new(Role::Client, RecordBuffers::default());
        records.write = Some(Box::new(key().into_direction()));
        let data = ContentType::ApplicationData;
        records.emit_encrypted(data, b"earlier").unwrap();
        let earlier = records.io.output.buffer().clone();
        let result = catch_unwind(AssertUnwindSafe(|| {
            records.protect_with(data, b"secret", Slot::Ordinary, |_, _, _, body| {
                body[0] ^= 1;
                panic!("interrupted seal")
            })
        }));
        assert!(result.is_err());
        assert_eq!(records.write.as_ref().unwrap().seq().0, 2);
        assert_eq!(
            records.emit_encrypted(data, b"later"),
            Err(Error::Internal(InternalFault::RecordEpoch))
        );
        assert_eq!(records.io.write_tls(), earlier);
    }

    /// A failed write is returned to whoever asked for it, and what fails without anybody to
    /// ask is kept. The first of those is not replaced.
    #[test]
    fn a_kept_write_failure_is_the_first() {
        use crate::tls::{InternalFault as I, TlsLimit, WriteLimit};
        let fails = |_: &Aead, _, _: &[u8], _: &mut [u8]| Err(AeadLengthError::Payload(0));
        let seal = Err(Error::Internal(I::RecordSeal(AeadLengthError::Payload(0))));
        let length = Err(Error::Internal(I::RecordLength));
        let long = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1];
        let data = ContentType::ApplicationData;
        let most = crate::tls::limits::write_records_per_key(AeadAlgorithm::Aes128Gcm).max();
        for flight in [false, true] {
            let mut records = Records12::new(Role::Client, RecordBuffers::default());
            records.write = Some(Box::new(key().into_direction()));
            assert_eq!(records.emit_encrypted(data, &long), length);
            let failed = records.protect_with(data, b"x", Slot::Ordinary, fails);
            assert_eq!(failed, seal);
            assert_eq!(records.check_write_error(), seal);
            assert_eq!(records.write.as_ref().unwrap().seq().0, 1);
            assert!(records.io.write_tls().is_empty());
            records.write = Some(Box::new(key().into_direction()));
            assert_eq!(records.emit_encrypted(data, b"later"), seal);
            assert!(records.io.write_tls().is_empty());

            let mut records = Records12::new(Role::Client, RecordBuffers::default());
            records.write = Some(Box::new(key().into_direction()));
            records.write.as_mut().unwrap().set_seq_for_test(most);
            let spent = Err(Error::Limit(TlsLimit::WriteKeyRecords(23_726_565)));
            if flight {
                assert_eq!(records.emit_handshake(&[20, 0, 0, 0]), spent);
            } else {
                assert_eq!(records.send_close_notify(), spent);
            }
            assert_eq!(records.check_write_error(), spent);
            assert_eq!(records.emit_encrypted(data, &long), spent);
            let failed = records.protect_with(data, b"x", Slot::Ordinary, fails);
            assert_eq!(failed, spent);
            assert_eq!(records.send_close_notify(), spent);
            assert!(records.io.write_tls().is_empty());
        }

        let mut records = Records12::new(Role::Client, RecordBuffers::default());
        records.write = Some(Box::new(key().into_direction()));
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
        records.write = Some(Box::new(write.into_direction()));
        assert_eq!(
            records.send_application_data(b"x"),
            Err(Error::WriteRefused(WriteLimit::Records(23_726_565)))
        );
        assert_eq!(records.io.write_tls().len(), full);
        assert_eq!(
            records.send_application_data(b"x"),
            Err(Error::WriteRefused(WriteLimit::Records(23_726_565)))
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
            let mut records = Records12::new(Role::Client, RecordBuffers::default());
            records.write = Some(Box::new(write.into_direction()));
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
        let mut records = Records12::new(Role::Client, RecordBuffers::default());
        records.write = Some(Box::new(write.into_direction()));

        let full = Err(Error::Limit(crate::tls::TlsLimit::WriteKeyRecords(
            23_726_565,
        )));
        for _ in 0..2 {
            assert_eq!(records.send_close_notify(), full);
            assert_eq!(records.check_write_error(), full);
            assert!(!records.sent_close_notify());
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
            let mut records = Records12::new(Role::Client, RecordBuffers::default());
            records.read = read;
            records.io.feed(before);
            records.io.feed(&[20, 3, 3, 0, 1, body]);
            let done = records.next_message(at).map(|message| {
                assert!(message.is_none());
            });
            (done, records.check_changed().is_ok())
        };
        let refused = |rule: RecordRule| Err(rule.into());

        for (read, wrong, right) in [
            (ReadEpoch12::Plaintext, Content, Turn),
            (
                ReadEpoch12::Application(Box::new(key().into_direction())),
                Turn,
                Turn,
            ),
        ] {
            let again = match &read {
                ReadEpoch12::Application(_) => {
                    ReadEpoch12::Application(Box::new(key().into_direction()))
                }
                ReadEpoch12::Plaintext => ReadEpoch12::Plaintext,
                _ => panic!("not one of the two above"),
            };
            assert_eq!(outcome(read, &[], 2), (refused(wrong), false));
            assert_eq!(outcome(again, &[], 1), (refused(right), false));
        }
        let finishing = || ReadEpoch12::Finishing(Box::new(key().into_direction()));
        assert_eq!(outcome(finishing(), &[], 2), (refused(Content), true));
        assert_eq!(outcome(finishing(), &[], 1), (refused(Twice), true));

        let due = || ReadEpoch12::ChangeDue(Box::new(key().into_direction()));
        assert_eq!(outcome(due(), &[], 2), (refused(Content), false));
        assert_eq!(outcome(due(), &[], 1), (Ok(()), true));
        let half = [22, 3, 3, 0, 1, 20];
        let part = outcome(due(), &half, 1);
        assert_eq!(part, (refused(HandshakeInterrupted), false));
    }

    /// Half an alert is not a message that is passed over, so it cannot span the change either.
    #[test]
    fn an_alert_does_not_span_the_change_of_keys() {
        let mut records = Records12::new(Role::Client, RecordBuffers::default());
        records.read = ReadEpoch12::ChangeDue(Box::new(key().into_direction()));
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
        let mut records = Records12::new(Role::Client, RecordBuffers::default());

        assert_eq!(records.open_application(), state);
        assert_eq!(records.expect_change(key()), Ok(()));
        assert_eq!(records.expect_change(key()), state);
        assert_eq!(records.open_application(), state);
        assert!(records.check_changed().is_err());
        assert!(!records.reads_application());
    }

    /// Ours would begin again with the same nonces.
    #[test]
    fn our_key_changes_once() {
        let mut records = Records12::new(Role::Client, RecordBuffers::default());
        assert_eq!(records.change_write_key(key()), Ok(()));
        records.emit_handshake(&[20, 0, 0, 0]).unwrap();
        assert!(!records.io.write_tls().is_empty());
        let state = Err(Error::Internal(InternalFault::RecordEpoch));
        assert_eq!(records.change_write_key(key()), state);
        assert!(records.io.write_tls().is_empty());
        assert_eq!(records.write.as_ref().unwrap().seq().0, 1);
        records.check_write_error().unwrap();
    }
}
