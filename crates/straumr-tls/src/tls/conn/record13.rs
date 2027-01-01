//! The TLS 1.3 record layer, one for both roles.
//!
//! [`ConnectionCore`] owns the framing, the keys of each direction with the `KeyUpdate`s
//! ([`Protection`]), and the inbound and outbound byte buffers.
//! It never touches a socket, and knows nothing of the handshake but when that moves it on.

use super::completion::PeerFinished;
use super::input::{Inbound, Received};
use super::records::{Incoming, KeyUpdates, Output, RecordBuffers, RecordLayer, Writer};
use crate::tls::InternalFault;
use crate::tls::codec::{
    AlertAction, InboundAlertPolicy, KeyUpdate, MAX_PLAINTEXT_FRAGMENT, ParsedRecord,
    RECORD_HEADER_LEN, RecordHeader, fragments, read_record,
};
use crate::tls::crypto::{AEAD_TAG_LEN, TrafficSecret};
use crate::tls::limits::MAX_SENT_KEY_UPDATES;
use crate::tls::{
    Alert, ContentType, Error, HandshakeMessage, ProtocolVersion, RecordRule, RecordSizeLimit,
};
use alloc::boxed::Box;

use crate::tls::Role;
use epoch::Protection;
use straumr_crypto::cipher::{Aead, AeadLengthError, AeadTag, SealNonce};

mod epoch;

/// What [`Aead::seal_with_nonce`] does. No record of TLS can make it fail, so tests put another in its
/// place.
trait Seal: Fn(&Aead, SealNonce, &[u8], &mut [u8]) -> Result<AeadTag, AeadLengthError> {}
impl<F: Fn(&Aead, SealNonce, &[u8], &mut [u8]) -> Result<AeadTag, AeadLengthError>> Seal for F {}

/// The TLS 1.3 record layer of one connection.
pub(crate) struct ConnectionCore {
    pub(super) io: RecordBuffers,
    protection: Protection,
    sent_ccs: bool,
    /// Peer-advertised `record_size_limit` (RFC 8449), bounding the
    /// plaintext fragment we may send them. `None` means "unbounded" (default
    /// TLS 1.3 cap of 2¹⁴).
    peer_record_size_limit: Option<crate::tls::limits::PeerLimit>,
}

impl ConnectionCore {
    pub(super) fn new(role: Role, io: RecordBuffers) -> Self {
        Self {
            io,
            protection: Protection::new(role),
            sent_ccs: false,
            peer_record_size_limit: None,
        }
    }

    /// The current handshake's RFC 8449 limits (peer, local).
    pub(crate) fn record_size_limits(&self) -> crate::tls::limits::RecordLimits {
        crate::tls::limits::RecordLimits {
            send: self.peer_record_size_limit,
            receive: self.protection.inbound_limit(),
        }
    }

    /// Arms the RFC 8446 §4.2.10 "skip rejected early data" mode with a
    /// byte budget: records that cannot be opened are discarded instead of
    /// killing the connection until either the client's real flight arrives or
    /// the budget runs out. Without this every client that offers early data
    /// would fail hard instead of falling back to 1-RTT. After a
    /// HelloRetryRequest the first byte of the second ClientHello ends it. Only a server does
    /// this, before it has a key.
    pub(crate) fn skip_rejected_early_data(&mut self, budget: usize) -> Result<(), Error> {
        self.protection.skip_early_data(budget)
    }

    /// Puts the handshake traffic keys of both directions to use: `read` opens the next record,
    /// with any skip budget carried over, and `write` seals ours.
    ///
    /// RFC 8446 §5.1: handshake messages MUST NOT span a key change, and an
    /// implementation that receives a key change with an unfinished (or
    /// unconsumed) handshake fragment MUST abort with `unexpected_message`.
    /// See [`Self::require_handshake_boundary`]. `hello` is the message that changes the key. The
    /// alert of a client for that is in plaintext, since it has no key then. A server has asked
    /// before it began its flight.
    pub(crate) fn enter_handshake(
        &mut self,
        hello: HandshakeMessage,
        read: &TrafficSecret,
        write: &TrafficSecret,
        inbound_limit: Option<RecordSizeLimit>,
    ) -> Result<(), Error> {
        self.require_handshake_boundary(hello)?;
        self.protection.enter_handshake(read, write, inbound_limit)
    }

    /// The server echoed our offer. RFC 8449 section 4 applies to the
    /// complete protected flight, even records preceding this decision.
    pub(super) fn confirm_record_limit(&mut self, limit: RecordSizeLimit) -> Result<(), Error> {
        self.protection.confirm_record_limit(limit)
    }

    /// The peer's Finished was verified, which moves the read side to the
    /// application epoch: `read` opens the peer's next record, application
    /// plaintext is taken in from now on, no `change_cipher_spec` is (RFC 8446
    /// §5), and `KeyUpdate`s are followed. Our negotiated RFC 8449 limit is carried
    /// across. The server keeps its live application writer and sequence number.
    /// The client still owes its Finished under the handshake writer.
    pub(super) fn install_application<P>(
        &mut self,
        _finished: &PeerFinished<P>,
        read: Box<TrafficSecret>,
    ) -> Result<(), Error> {
        self.require_handshake_boundary(HandshakeMessage::Finished)?;
        self.protection.read_application(read)
    }

    /// Our Finished is queued: everything of ours that follows goes out under `secret`, first
    /// of all the answer to a `KeyUpdate` that asked for
    /// one in the meantime, unless [`hold_replies`](Self::hold_replies) keeps it. The read
    /// side has its own time and stays as it is,
    /// half a message of the peer included. This happens once, since the key
    /// would start again with the same nonces.
    pub(super) fn open_application_write(
        &mut self,
        secret: Box<TrafficSecret>,
    ) -> Result<(), Error> {
        self.protection.finish_client_flight(secret)?;
        self.discharge_key_update_reply()?;
        self.check_write_error()
    }

    /// A flight that waited for a signature is followed by no answer to a
    /// `KeyUpdate` until application data is sent (RFC 9846 §4.7.3 asks for no
    /// more). A driver that listens during the wait would otherwise have to
    /// deliver the answer too before its handshake is done, and the peer may
    /// have room for the flight alone until somebody reads what it sent.
    pub(super) fn hold_replies(&mut self) -> Result<(), Error> {
        self.protection.hold_replies()
    }

    /// Whether data of the peer has a reader: the handshake is complete, or can
    /// still be.
    fn delivers(&self) -> bool {
        !self.sent_close_notify() || self.protection.is_open()
    }

    /// Sets the peer-advertised record-size limit (RFC 8449); subsequent
    /// protected records - application data and handshake messages alike -
    /// carry at most `limit - 1` plaintext bytes (the extra byte is the
    /// inner content type); see [`Self::outbound_fragment_cap`].
    pub(crate) fn set_peer_record_size_limit(&mut self, limit: crate::tls::limits::PeerLimit) {
        self.peer_record_size_limit = Some(limit);
    }

    /// The record that carried the message preceding a key change ends with
    /// it (RFC 8446 §5.1). The record layer pops one complete message at a
    /// time before reading the next record, so anything still in
    /// `hs_pending` when the state machine rotates the read key is trailing
    /// data from the record that carried the message which triggered the
    /// rotation - bytes that were read under the *old* epoch (e.g. plaintext
    /// coalesced behind a ServerHello, or a NewSessionTicket riding behind
    /// Finished under the handshake key). Letting them through would process
    /// them as if they had been protected under the new key. Refuse instead.
    ///
    /// `message` is the one that has to end its record.
    pub(super) fn require_handshake_boundary(
        &self,
        message: HandshakeMessage,
    ) -> Result<(), Error> {
        if self.io.hs_pending.is_empty() {
            Ok(())
        } else {
            Err(RecordRule::BehindMessage(message).into())
        }
    }

    /// The Finished of a server is queued, and what follows goes out under `secret`. It may not be
    /// application data before the Finished of the client was verified.
    pub(super) fn finish_write(&mut self, secret: Box<TrafficSecret>) -> Result<(), Error> {
        self.protection.finish_server_flight(secret)
    }

    /// Send at most one plaintext compatibility CCS, even if both the retry
    /// and ServerHello paths request it. RFC 8446 §5 requires plaintext
    /// even when the handshake write key is installed.
    pub(crate) fn emit_ccs(&mut self) -> Result<(), Error> {
        if !self.sent_ccs && self.check_write_error().is_ok() {
            self.io
                .output
                .plain_fragment(ContentType::ChangeCipherSpec, &[1])?;
            self.sent_ccs = true;
        }
        self.check_write_error()
    }

    /// Answers, with one `KeyUpdate`, every request of the drain that just
    /// ended, unless our own Finished is still to come or replies wait for our next
    /// application record, which the answer then precedes.
    pub(super) fn discharge_key_update_reply(&mut self) -> Result<(), Error> {
        if self.protection.reply_is_due() {
            self.reply_to_key_update()
        } else {
            Ok(())
        }
    }

    /// The update that is owed. A sender that has no more of them ignores that
    /// it was asked (RFC 9846 §4.7.3).
    fn reply_to_key_update(&mut self) -> Result<(), Error> {
        if self.protection.application_write()?.updates_sent() >= MAX_SENT_KEY_UPDATES.max() {
            self.protection.drop_reply();
            return Ok(());
        }
        self.emit_key_update(KeyUpdate::NotRequested)
    }

    /// Emits a `KeyUpdate` under the *current* write key, then steps the
    /// write side (RFC 8446 §4.6.3: "after sending a KeyUpdate, the sender
    /// SHALL send all its traffic using the next generation of keys"). The
    /// new key is installed only once the message is queued.
    fn emit_key_update(&mut self, ku: KeyUpdate) -> Result<(), Error> {
        let sent = self.protection.application_write()?.updates_sent();
        MAX_SENT_KEY_UPDATES.check_next(sent)?;
        self.check_write_error()?;

        self.emit_record(ContentType::Handshake, &ku.encode());
        self.check_write_error()?;
        self.protection.application_write()?.update_queued(ku);
        Ok(())
    }

    /// Processes the peer's `KeyUpdate` (post-handshake only): steps its
    /// traffic secret and the read key, and, when it asked for one, owes it
    /// a `KeyUpdate` of ours.
    ///
    /// Flood-guarded by `MAX_CONSECUTIVE_KEY_UPDATES`: each inbound
    /// `KeyUpdate` costs us two HKDF-Expand-Label pairs and an AEAD key
    /// schedule, and a peer that never reads can stream them back to back.
    /// Requests are not answered one by one, see
    /// [`discharge_key_update_reply`](Self::discharge_key_update_reply), so they
    /// cost no more output than the first one. A `KeyUpdate` that was the only
    /// record under the key it retires extends the run; any other traffic
    /// under that key resets it. Past the limit the connection is failed.
    ///
    /// The run is told from the read sequence number alone, so an update split
    /// over two records, or one behind an empty data record, never extends it.
    /// That needs no closer count: [`next_message`](Self::next_message) charges
    /// every completed message to `MAX_QUIET_MESSAGES`, whatever it asks for and
    /// whoever drives this, and only application data clears that. So the run is
    /// the earlier end of the plain flood, and that budget the end of any other.
    ///
    /// One update that may be the answer to a request of ours counts in neither.
    /// A stream in one direction can rekey for as long as it lasts, with nothing
    /// but answers from the peer.
    fn receive_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        let decoded = KeyUpdate::decode(body);
        // Charge malformed messages and simultaneous requests before any
        // state transition. A refund at the limit would come too late.
        let reply = decoded
            .as_ref()
            .is_ok_and(|ku| *ku == KeyUpdate::NotRequested)
            && self.protection.asked();
        if !reply {
            self.io.budget.control()?;
        }
        let ku = decoded?;
        self.protection.count_update(reply)?;
        if !self.io.hs_pending.is_empty() {
            return Err(RecordRule::BehindMessage(HandshakeMessage::KeyUpdate).into());
        }
        // Owe the peer our own KeyUpdate (not_requested - RFC 9846 §4.7.3
        // permits only one round of request). A half-closed sender has no
        // next application record: accept the peer's new read epoch
        // without reopening the write side.
        let asks = ku == KeyUpdate::Requested && !self.io.sent_close_notify();
        self.protection.follow_update(asks)
    }

    /// The most plaintext one outbound record may carry right now.
    ///
    /// The protocol caps a record's plaintext at 2¹⁴ bytes (RFC 8446 §5.1).
    /// A peer that advertised `record_size_limit` (RFC 8449 §4) lowers that
    /// for *protected* records: its limit counts the whole
    /// `TLSInnerPlaintext`, so one byte is reserved for the inner content
    /// type. Unprotected records are not subject to the limit (§4:
    /// "Unprotected messages are not subject to this limit"), and a limit
    /// above the protocol maximum is clamped. The parser rejects limits
    /// below 64, so the cap is never zero.
    fn outbound_fragment_cap(&self) -> usize {
        match self.peer_record_size_limit {
            Some(limit) if self.protection.is_keyed() => limit.send_cap(ProtocolVersion::TLSv1_3),
            _ => MAX_PLAINTEXT_FRAGMENT,
        }
    }

    /// What an alert of the peer means. One that changes nothing is charged. After a
    /// `close_notify` our own write side stays open, unlike in TLS 1.2.
    fn receive_alert(
        &mut self,
        body: &[u8],
        phase: crate::tls::codec::ReceivePhase,
    ) -> Result<Incoming, Error> {
        let action =
            self.io
                .budget
                .alert(InboundAlertPolicy::Tls13, Alert::decode(body)?, phase)?;
        match action {
            AlertAction::Continue => {}
            AlertAction::Close => self.io.received_close_notify = true,
            AlertAction::Fatal(_) => {}
        }
        Ok(Incoming::Alerts(action))
    }

    /// Frames `payload` as one or more records of content type `ct`
    /// (protected once write keys are installed, plaintext before), each
    /// carrying at most [`Self::outbound_fragment_cap`] bytes. Every sender
    /// path funnels through here, so a handshake message or application
    /// write of any length is fragmented as RFC 8446 §5.1 requires - the
    /// crypter would otherwise refuse anything past 2¹⁴ as a fault of ours
    /// and the message would never reach the wire. Alerts are two bytes and
    /// never split.
    pub(crate) fn emit_record(&mut self, ct: ContentType, payload: &[u8]) {
        self.emit_record_with(ct, payload, Aead::seal_with_nonce);
    }

    fn emit_record_with(&mut self, ct: ContentType, payload: &[u8], seal: impl Seal) {
        // Stop at the first
        // gap, even if the next message would use a fresh key.
        for chunk in fragments(payload, self.outbound_fragment_cap()) {
            if self.check_write_error().is_err() {
                break;
            }
            self.emit_one_record_with(ct, chunk, &seal);
        }
    }

    /// Frames exactly one record carrying all of `payload`; the caller has
    /// already bounded it (see [`Self::emit_record`]).
    fn emit_one_record(&mut self, ct: ContentType, payload: &[u8]) {
        self.emit_one_record_with(ct, payload, Aead::seal_with_nonce);
    }

    fn emit_one_record_with(&mut self, ct: ContentType, payload: &[u8], seal: impl Seal) {
        let result = match self.protection.writer() {
            Some(crypter) => self
                .io
                .output
                .append(|out| crypter.encrypt_with(ct, payload, out, seal)),
            None => self.io.output.plain_fragment(ct, payload),
        };
        // A gap in a flight makes all later records unusable, including
        // those that would be sent under a fresh key.
        if let Err(error) = result {
            self.io.output.fail(error);
        }
    }

    /// Handles one record read by [`Self::next_message`]: `Ok(None)` when
    /// it yields no message and the next record should be read.
    fn process_record(
        &mut self,
        content_type: ContentType,
        header: &RecordHeader,
        fragment: &mut [u8],
        phase: crate::tls::codec::ReceivePhase,
    ) -> Result<Option<Incoming>, Error> {
        let keyed = self.protection.is_keyed();
        match content_type {
            ContentType::ChangeCipherSpec => {
                // RFC 8446 §5: must be exactly `[0x01]`, and only inside
                // the middlebox-compat window. Reject anything else as
                // `unexpected_message`.
                self.io.budget.control()?;
                if !self.protection.ccs_allowed() {
                    return Err(RecordRule::ChangeCipherSpecTurn.into());
                }
                if *fragment != [0x01] {
                    return Err(RecordRule::ChangeCipherSpecContent.into());
                }
                return Ok(None);
            }
            ContentType::ApplicationData if keyed => {
                // Early data comes under the suite of the session it resumes,
                // and a tag there can be shorter than any of ours (CCM_8). Too
                // short to open is as good as not opened while skipping.
                if fragment.len() < AEAD_TAG_LEN && self.protection.skip_record(fragment.len())? {
                    return Ok(None);
                }
                let opened = self
                    .protection
                    .reader()
                    .ok_or(InternalFault::RecordEpoch)?
                    .decrypt_in_place(header, fragment);
                match opened {
                    Ok((inner_ct, end)) => {
                        // A record that deprotects ends the RFC 8446
                        // §4.2.10 skip window: we have reached the
                        // client's real flight under the handshake key.
                        self.protection.end_skip();
                        // RFC 8449 §4: the negotiated limit counts the
                        // whole TLSInnerPlaintext - content, the type
                        // byte and any padding - i.e. the ciphertext
                        // minus the AEAD tag. Receipt of a larger record
                        // "MUST be treated as a fatal error" with
                        // `record_overflow`.
                        self.protection
                            .check_record_size(fragment.len().saturating_sub(AEAD_TAG_LEN))?;
                        if let Some(msg) = self.dispatch_inner(inner_ct, &fragment[..end], phase)? {
                            return Ok(Some(msg));
                        }
                    }
                    // RFC 8446 §4.2.10: a server that rejects early data
                    // skips past it, discarding records that fail to
                    // deprotect under the handshake key. `decrypt` peeks
                    // the nonce, so the read sequence number has NOT
                    // advanced - the next record is tried at the same seq,
                    // which is exactly what the client's real flight
                    // expects. Past the budget the connection fails.
                    Err(Error::BadRecordMac) => {
                        if !self.protection.skip_record(fragment.len())? {
                            return Err(Error::BadRecordMac);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            ContentType::ApplicationData => {
                // No read key at all, yet a protected record arrived: if
                // the skip window is armed the server answered a 0-RTT
                // ClientHello with a HelloRetryRequest and the client's
                // early-data records were already in flight (RFC 8446
                // §4.2.10 / §4.1.4). They can never be deprotected, so
                // discard them against the budget.
                if !self.protection.skip_record(fragment.len())? {
                    return Err(RecordRule::ApplicationDataWithoutKey.into());
                }
            }
            ContentType::Handshake => {
                // RFC 8446 §5: once read keys are installed, every
                // record except CCS (in the middlebox-compat window) and
                // the alert of a client without a key
                // MUST be `application_data` (ciphertext). A plaintext
                // Handshake record at this point is an injection
                // attempt - refuse rather than feed it into the
                // reassembly buffer.
                if keyed {
                    return Err(RecordRule::PlaintextHandshake.into());
                }
                // RFC 8446 §5.1: zero-length handshake fragments MUST
                // NOT be sent. Same treatment as the protected case in
                // `dispatch_inner` (§5.4): `unexpected_message`.
                if fragment.is_empty() {
                    return Err(RecordRule::EmptyHandshake.into());
                }
                // The second ClientHello has begun, and the early data ended
                // with it. A record of another kind inside it interrupts a
                // handshake message (RFC 8446 §5.1).
                self.protection.end_skip();
                self.io.hs_pending.push(fragment);
            }
            ContentType::Alert => {
                // Asked before the alert is looked at: one that may not be
                // here is an unexpected record, whatever is in it.
                if !self.protection.takes_plain_alert() {
                    return Err(RecordRule::PlaintextAlert.into());
                }
                return self.receive_alert(fragment, phase).map(Some);
            }
            ContentType::Unknown(_) => return Err(RecordRule::UnknownType.into()),
        }
        Ok(None)
    }

    /// Routes the plaintext recovered from a protected record. RFC 8446 §5.4
    /// forbids zero-length inner `Handshake` and `Alert` records (only empty
    /// `ApplicationData` is permitted, as a traffic-analysis countermeasure).
    fn dispatch_inner(
        &mut self,
        inner_ct: ContentType,
        content: &[u8],
        phase: crate::tls::codec::ReceivePhase,
    ) -> Result<Option<Incoming>, Error> {
        // RFC 8446 §5.1 interleaving rule, for protected records (see the
        // plaintext check in `next_message`): while a handshake message is
        // only partly received, the next record must continue it. Without
        // this an application-data or alert record slipped between the
        // fragments was delivered as if the message boundary were intact.
        self.io.hs_pending.allow_record(inner_ct)?;
        match inner_ct {
            ContentType::Handshake => {
                if content.is_empty() {
                    return Err(RecordRule::EmptyHandshake.into());
                }
                self.io.budget.handshake_fragment();
                self.io.hs_pending.push(content);
                Ok(None)
            }
            ContentType::ApplicationData => {
                // Until its Finished has been verified the peer is not
                // authenticated (under mTLS it may not have sent
                // `Certificate`/`CertificateVerify` yet), so the
                // plaintext is refused, never buffered - an
                // application draining plaintext on the error path can
                // never see these bytes.
                if !self.protection.reads_application() {
                    return Err(RecordRule::EarlyApplicationData.into());
                }
                self.io
                    .budget
                    .account(self.io.app_in.len(), content.len())?;
                // A handshake that we closed never completes, so
                // nobody will ever collect this.
                if self.delivers() {
                    self.io.app_in.extend_from_slice(content);
                }
                Ok(Some(Incoming::ApplicationData))
            }
            ContentType::Alert => {
                if content.is_empty() {
                    return Err(RecordRule::EmptyProtectedAlert.into());
                }
                self.receive_alert(content, phase).map(Some)
            }
            ContentType::ChangeCipherSpec => Err(RecordRule::ProtectedChangeCipherSpec.into()),
            ContentType::Unknown(_) => Err(RecordRule::UnknownType.into()),
        }
    }
}

impl Writer for ConnectionCore {
    fn output(&self) -> &Output {
        &self.io.output
    }
    fn output_mut(&mut self) -> &mut Output {
        &mut self.io.output
    }
    fn write_alert(&mut self, alert: Alert) -> Result<(), Error> {
        self.emit_record(ContentType::Alert, &alert.encode());
        self.check_write_error()
    }
    fn closed(&mut self) {
        if !self.delivers() {
            self.io.app_in = Default::default();
        }
        self.protection.drop_reply();
    }
}

impl RecordLayer for ConnectionCore {
    fn io(&self) -> &RecordBuffers {
        &self.io
    }

    fn io_mut(&mut self) -> &mut RecordBuffers {
        &mut self.io
    }

    fn accounts_for_update(&self, name: HandshakeMessage) -> bool {
        name == HandshakeMessage::KeyUpdate
    }

    fn post_handshake(&mut self, message: Received<'_>) -> Result<(), Error> {
        // KeyUpdate accounts for its own quiet budget, exempting only
        // the first reply to an outstanding request of ours.
        if self.accounts_for_update(message.name()) {
            return self.receive_key_update(message.body());
        }
        match (self.protection.role(), message.name()) {
            (Role::Client, HandshakeMessage::NewSessionTicket) => {
                crate::tls::codec::validate_new_session_ticket(message.body())
            }
            (_, other) => Err(crate::tls::ProtocolFault::AfterFinished(other).into()),
        }
    }

    fn reads_application(&self) -> bool {
        self.protection.reads_application()
    }

    fn end_drain(&mut self) -> Result<(), Error> {
        self.discharge_key_update_reply()?;
        self.check_write_error()
    }

    /// A message longer than one record's plaintext cap - a certificate
    /// chain of a few large certificates runs past 2¹⁴ bytes - spans as
    /// many records as it takes (RFC 8446 §5.1); the peer reassembles.
    fn emit_handshake(&mut self, message: &[u8]) -> Result<(), Error> {
        self.emit_record(ContentType::Handshake, message);
        self.check_write_error()
    }

    const VERSION: ProtocolVersion = ProtocolVersion::TLSv1_3;

    fn record_size_limit_negotiated(&self) -> bool {
        self.record_size_limits().receive.is_some()
    }

    fn key_updates(&self) -> KeyUpdates {
        self.protection.key_updates()
    }

    /// Sends application data under the application write key, one record
    /// per fragment of the peer's limit (or the protocol's 2¹⁴). Check
    /// both the record budget and the output queue for the whole write,
    /// including all required key updates, before emitting its first byte.
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        self.application_writable()?;
        let chunks = fragments(data, self.outbound_fragment_cap());
        let mut updates = self
            .protection
            .application_write()?
            .updates_for_write(chunks.len())
            .map_err(Error::before_write)?
            .peekable();
        const OVERHEAD: usize = crate::tls::limits::unpadded_wire(0);
        let wire_bytes = data
            .len()
            .saturating_add(chunks.len().saturating_mul(OVERHEAD))
            .saturating_add(
                updates
                    .len()
                    .saturating_mul(crate::tls::limits::unpadded_wire(KeyUpdate::ENCODED_LEN)),
            );
        self.io.check_output(wire_bytes)?;
        for (index, fragment) in chunks.enumerate() {
            if updates.next_if_eq(&index).is_some() {
                self.emit_key_update(KeyUpdate::NotRequested)?;
            }
            self.emit_one_record(ContentType::ApplicationData, fragment);
            self.check_write_error()?;
        }
        self.protection.application_write()?.data_queued();
        Ok(())
    }

    /// Rolls our write key forward now, and asks the peer for the same unless an
    /// earlier request is still unanswered. The engine checks handshake completion.
    /// Our own `close_notify` still forbids a write.
    fn request_key_update(&mut self) -> Result<(), Error> {
        self.io.output.writable()?;
        let sent = self.protection.application_write()?.updates_sent();
        MAX_SENT_KEY_UPDATES
            .check_next(sent)
            .map_err(Error::before_write)?;
        let asked = self.protection.asked();
        self.emit_key_update(if asked {
            KeyUpdate::NotRequested
        } else {
            KeyUpdate::Requested
        })
    }

    /// Pulls the next decoded message, or `Ok(None)` if more bytes are needed.
    ///
    /// Reassembles handshake messages across records, decrypts protected
    /// records once read keys are installed, and silently drops the middlebox
    /// ChangeCipherSpec records.
    fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error> {
        loop {
            if let Some(incoming) = self.take_message(at)? {
                return Ok(Some(incoming));
            }

            let Some(ParsedRecord {
                header,
                content_type,
                version: _,
                fragment,
                len,
            }) = read_record(&self.io.inbuf[self.io.in_off..])?
            else {
                return Ok(None);
            };
            // RFC 8446 §§5.1-5.2: ignore legacy_record_version for
            // negotiation but authenticate the exact received header.
            // RFC 8446 §5.1: a TLSPlaintext fragment is capped at 2^14 bytes
            // (only protected TLSCiphertext records get the extra 256 bytes
            // of AEAD expansion, checked after decryption). Anything longer
            // is a `record_overflow`.
            if !matches!(content_type, ContentType::ApplicationData)
                && fragment.len() > MAX_PLAINTEXT_FRAGMENT
            {
                return Err(RecordRule::PlaintextLength.into());
            }
            let frag_start = self.io.in_off + RECORD_HEADER_LEN;
            let frag_end = frag_start + fragment.len();
            self.io.in_off += len;

            // For protected records dispatch_inner checks the authenticated type.
            if content_type != ContentType::ApplicationData {
                self.io.hs_pending.allow_record(content_type)?;
            }

            // The fragment is processed (and, if protected, decrypted) in
            // place. `inbuf` is moved out for the call so the record can be
            // borrowed mutably alongside `self`; nothing below reads it.
            let mut inbuf = core::mem::take(&mut self.io.inbuf);
            let fragment = &mut inbuf[frag_start..frag_end];
            let r = self.process_record(content_type, &header, fragment, at.phase);
            self.io.inbuf = inbuf;
            if let Some(msg) = r? {
                return Ok(Some(msg));
            }
        }
    }
}

/// What a peer may not do and ours does not.
#[cfg(test)]
impl ConnectionCore {
    /// Asks for an update whether or not an earlier request was answered.
    pub(crate) fn insist_on_key_update(&mut self) -> Result<(), Error> {
        self.emit_key_update(KeyUpdate::Requested)
    }
    /// One record of application data, whatever the state is.
    pub(crate) fn send_early(&mut self, data: &[u8]) -> Result<(), Error> {
        self.emit_one_record(ContentType::ApplicationData, data);
        self.check_write_error()
    }
}

#[cfg(test)]
mod tests;
