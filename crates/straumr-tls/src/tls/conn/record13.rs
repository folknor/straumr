//! The TLS 1.3 record layer, one for both roles.
//!
//! [`ConnectionCore`] owns the framing, the AEAD protection of each direction, the application
//! traffic secrets with the `KeyUpdate`s over them, and the inbound and outbound byte buffers.
//! It never touches a socket, and knows nothing of the handshake but when that moves it on.

use super::completion::PeerFinished;
use super::engine::{Inbound, Incoming, KeyUpdates, RecordLayer, refuse_begun};
use super::records::RecordBuffers;
use crate::tls::AlertOutcome;
use crate::tls::InternalFault;
use crate::tls::codec::{
    AlertAction, InboundAlertPolicy, KeyUpdate, MAX_PLAINTEXT_FRAGMENT, ParsedRecord,
    RECORD_HEADER_LEN, RecordHeader, fragments, read_record, write_record,
};
use crate::tls::crypto::{AEAD_TAG_LEN, RecordCrypter, TrafficSecret};
use crate::tls::limits::{
    KEY_UPDATE_SOFT_LIMIT, MAX_CONSECUTIVE_KEY_UPDATES, MAX_SENT_KEY_UPDATES,
};
use crate::tls::{
    Alert, AlertDescription, ContentType, Error, HandshakeMessage, ProtocolVersion, RecordRule,
    RecordSizeLimit, TlsLimit,
};
use alloc::boxed::Box;
#[cfg(test)]
use alloc::vec::Vec;

use crate::tls::Role;

/// Which key opens the peer's records, and so what those records may carry.
///
/// Every receive rule of TLS 1.3 is a function of this one state, and one of the
/// [`Role`] as well (see [`takes_plain_alert`](Self::takes_plain_alert)): the RFC
/// 8446 §5 middlebox `change_cipher_spec` window, whether decrypted
/// application plaintext may reach the application (only once the peer is
/// authenticated), the RFC 8446 §4.2.10 budget for skipping early data, and
/// the RFC 8449 limit we enforce on inbound records. The engines move it forward with the
/// `ConnectionCore` transitions as the handshake selects keys and limits.
enum ReadEpoch {
    /// A server before the first ClientHello: plaintext, and a
    /// `change_cipher_spec` "before the first ClientHello message" is an
    /// unexpected record (RFC 8446 §5).
    AwaitingHello,
    /// Plaintext after a hello was sent or received. `skip` is armed by a
    /// server whose client offered early data, which is always declined: its
    /// records are discarded within the budget (RFC 8446 §4.2.10). After a
    /// HelloRetryRequest the window ends with the first byte of the second
    /// ClientHello, which the client sends when its early data is out.
    /// Otherwise what is left of the budget goes on into the handshake epoch.
    Plaintext { skip: Option<usize> },
    /// The peer's handshake traffic key. Application data is refused: the
    /// peer is not authenticated. Its verified Finished ends this epoch.
    Handshake {
        crypter: RecordCrypter,
        skip: Option<usize>,
        inbound_limit: Option<RecordSizeLimit>,
        // The client learns the result only inside EncryptedExtensions.
        // Cover every record used to reassemble it, including padding.
        largest: usize,
    },
    /// The peer's application traffic key, stepped by each `KeyUpdate`. The
    /// peer uses it right behind its Finished, wherever our own flight is.
    /// `inbound_limit` is the `record_size_limit` we advertised and the peer
    /// acknowledged: the largest `TLSInnerPlaintext` (content + type byte +
    /// padding) a record may carry. It survives `KeyUpdate`.
    Application {
        secret: Box<TrafficSecret>,
        crypter: RecordCrypter,
        inbound_limit: Option<RecordSizeLimit>,
    },
}

impl ReadEpoch {
    fn check_record_size(&mut self, len: usize) -> Result<(), Error> {
        let limit = match self {
            Self::Handshake {
                largest,
                inbound_limit,
                ..
            } => {
                *largest = (*largest).max(len);
                *inbound_limit
            }
            Self::Application { inbound_limit, .. } => *inbound_limit,
            Self::AwaitingHello | Self::Plaintext { .. } => {
                return Err(Error::Internal(InternalFault::RecordEpoch));
            }
        };
        if limit.is_some_and(|limit| !limit.accepts_inbound(ProtocolVersion::TLSv1_3, len)) {
            return Err(RecordRule::NegotiatedLength.into());
        }
        Ok(())
    }

    fn crypter(&self) -> Option<&RecordCrypter> {
        match self {
            ReadEpoch::AwaitingHello | ReadEpoch::Plaintext { .. } => None,
            ReadEpoch::Handshake { crypter, .. } | ReadEpoch::Application { crypter, .. } => {
                Some(crypter)
            }
        }
    }

    fn crypter_mut(&mut self) -> Option<&mut RecordCrypter> {
        match self {
            ReadEpoch::AwaitingHello | ReadEpoch::Plaintext { .. } => None,
            ReadEpoch::Handshake { crypter, .. } | ReadEpoch::Application { crypter, .. } => {
                Some(crypter)
            }
        }
    }

    /// RFC 8446 §5: a `change_cipher_spec` record may arrive "at any time
    /// after the first ClientHello message has been sent or received and
    /// before the peer's Finished message has been received".
    fn ccs_allowed(&self) -> bool {
        matches!(
            self,
            ReadEpoch::Plaintext { .. } | ReadEpoch::Handshake { .. }
        )
    }

    /// Whether an alert may come in plaintext, which is how a peer sends it that has
    /// no key of its own in use yet (RFC 8446 §6). A server has one before the first
    /// alert that can follow its ServerHello. A client may have none long after we have
    /// the key for its records: it has not got our ServerHello or cannot use it, or it
    /// puts its key to use only for its last flight and refuses our certificate before
    /// that, as OpenSSL does. The first record that opens shows that it has one. Until
    /// then anybody on the path can end the handshake with a reason of his choice, as he
    /// could before the hello. Records that do not open, such as early data, show
    /// nothing, and do not count in `seq`.
    fn takes_plain_alert(&self, role: Role) -> bool {
        match (self, role) {
            (ReadEpoch::AwaitingHello | ReadEpoch::Plaintext { .. }, _) => true,
            (ReadEpoch::Handshake { crypter, .. }, Role::Server) => crypter.seq() == 0,
            (ReadEpoch::Handshake { .. }, Role::Client) | (ReadEpoch::Application { .. }, _) => {
                false
            }
        }
    }

    /// Spends a record of `len` fragment bytes that could not be opened, with
    /// its header, from the budget for skipping early data, or fails once that
    /// cannot cover it. `Ok(false)` when no skip window is open. What is
    /// skipped need not be early data: nobody can tell.
    fn skip_record(&mut self, len: usize) -> Result<bool, Error> {
        let (skip, limit) = match self {
            // The hello of a client that gets no retry leads to the next epoch at once.
            Self::Plaintext { skip } => (skip, TlsLimit::EarlyDataSkipAfterRetry),
            Self::Handshake { skip, .. } => (skip, TlsLimit::EarlyDataSkip),
            Self::AwaitingHello | Self::Application { .. } => return Ok(false),
        };
        let Some(budget) = *skip else {
            return Ok(false);
        };
        *skip = budget.checked_sub(RECORD_HEADER_LEN + len);
        if skip.is_none() {
            return Err(Error::Limit(limit));
        }
        Ok(true)
    }

    /// The rejected-early-data skip budget, where one can be armed.
    fn skip_mut(&mut self) -> Option<&mut Option<usize>> {
        match self {
            ReadEpoch::Plaintext { skip } | ReadEpoch::Handshake { skip, .. } => Some(skip),
            _ => None,
        }
    }
}

enum WriteEpoch {
    Plaintext,
    Handshake(RecordCrypter),
    Application {
        secret: Box<TrafficSecret>,
        crypter: RecordCrypter,
    },
}
impl WriteEpoch {
    fn application(secret: Box<TrafficSecret>) -> Self {
        Self::Application {
            crypter: secret.crypter(),
            secret,
        }
    }
    fn installed(&self) -> Result<&TrafficSecret, Error> {
        match self {
            Self::Application { secret, .. } => Ok(secret),
            _ => Err(Error::Internal(InternalFault::RecordEpoch)),
        }
    }
    fn seq(&self) -> Option<u64> {
        match self {
            Self::Plaintext => None,
            Self::Handshake(c) | Self::Application { crypter: c, .. } => Some(c.seq()),
        }
    }
    fn crypter(&mut self) -> Option<&mut RecordCrypter> {
        match self {
            Self::Plaintext => None,
            Self::Handshake(c) | Self::Application { crypter: c, .. } => Some(c),
        }
    }
}

/// Update accounting begins when we can receive updates, even before our Finished.
#[derive(Default)]
pub(crate) struct UpdateState {
    /// Length of the current run of back-to-back `KeyUpdate`s from the
    /// peer (see `MAX_CONSECUTIVE_KEY_UPDATES`); reset by any other record
    /// under the key an update retires.
    consecutive: u32,
    /// `KeyUpdate`s received from / sent to the peer.
    received: u64,
    sent: u64,
    /// RFC 9846 §4.7.3: the peer sent `KeyUpdate(update_requested)` and we
    /// owe it a `KeyUpdate` of our own "prior to sending [our] next
    /// Application Data record", one however many requests arrived. It goes out
    /// at the end of the processing drain, at a client not before its own
    /// Finished, or, while `replies_wait`, only right before our next
    /// application record. So whoever is silent answers once. With an answer for each request a peer could make
    /// us queue output without bound while it never reads, and our updates,
    /// with nothing between them, would look like a flood to it. Cleared, and
    /// never set again, once our `close_notify` is queued: a closed write side
    /// sends nothing more.
    reply_pending: bool,
    /// No reply goes out before our next application record, since we have
    /// answered already since the last one, or since our own Finished had to wait
    /// for a signature: see [`ConnectionCore::hold_replies`].
    replies_wait: bool,
    /// We asked the peer for an update and have received none since. We may not
    /// ask again before (RFC 9846 §4.7.3).
    asked: bool,
}

impl UpdateState {
    /// The engine admits application writes and updates only after this
    /// state is installed. Borrow just the slot so the epochs stay accessible.
    fn required(slot: &mut Option<Self>) -> Result<&mut Self, InternalFault> {
        slot.as_mut().ok_or(InternalFault::MissingTrafficSecrets)
    }

    /// Indices of the application fragments that need a KeyUpdate first.
    /// Use the same schedule to size the write and to emit it. A reply
    /// starts a fresh key immediately, otherwise the current one runs to
    /// the soft limit. The last permitted key runs to its hard limit.
    fn updates_for_write(
        &mut self,
        epoch: &WriteEpoch,
        seq: u64,
        records: usize,
    ) -> Result<impl ExactSizeIterator<Item = usize> + use<>, Error> {
        // The same for every key: an update keeps the AEAD.
        let cap = crate::tls::limits::write_records_per_key(epoch.installed()?.aead());
        let first = if self.reply_pending {
            0
        } else {
            KEY_UPDATE_SOFT_LIMIT.saturating_sub(seq)
        };
        let available = MAX_SENT_KEY_UPDATES.max() - self.sent;
        // Anything beyond usize::MAX lies outside this write.
        let index = |n| usize::try_from(n).unwrap_or(usize::MAX);
        let updates = (index(first)..records)
            .step_by(index(KEY_UPDATE_SOFT_LIMIT))
            .take(index(available));

        // The current key must carry at least one record, even for
        // an immediate update. Every intermediate key has room for
        // the soft limit and the update itself. Check the final run
        // before committing any prefix of the caller's data. That
        // run is too long only if no more updates may be sent, but
        // what the write lacks is room under a key.
        match updates.clone().next_back() {
            Some(last) => {
                cap.check_next(seq)?;
                cap.check((records - last) as u64)?;
            }
            None => cap.check_add(seq, records as u64)?,
        }
        Ok(updates)
    }

    /// Whether an answer is owed that does not wait for application data.
    fn reply_is_due(&self) -> bool {
        self.reply_pending && !self.replies_wait
    }
}

/// The TLS 1.3 record layer of one connection.
pub(crate) struct ConnectionCore {
    pub(super) io: RecordBuffers,
    role: Role,
    read: ReadEpoch,
    write: WriteEpoch,
    /// The update counters, once the read side reached the
    /// application epoch.
    traffic: Option<UpdateState>,
    sent_ccs: bool,
    sent_close_notify: bool,
    /// The peer's `close_notify` was processed: nothing it sends afterwards
    /// is read (RFC 8446 §6.1). Lets callers tell a graceful shutdown from
    /// an abrupt transport close (truncation), which the engine's closed
    /// state alone cannot.
    received_close_notify: bool,
    /// Peer-advertised `record_size_limit` (RFC 8449), bounding the
    /// plaintext fragment we may send them. `None` means "unbounded" (default
    /// TLS 1.3 cap of 2¹⁴).
    peer_record_size_limit: Option<crate::tls::limits::PeerLimit>,
    /// By which rule an alert is judged. Each one is, since a hello before it in the same read
    /// can have settled the version.
    alerts: InboundAlertPolicy,
}

impl ConnectionCore {
    /// A client core: its ClientHello is the first thing it sends, so it
    /// reads plaintext with the middlebox window open.
    ///
    /// As long as a server can still choose TLS 1.2, which a client that `offers_tls12` leaves
    /// to it, an alert that would end that ends this.
    pub(crate) fn new_client(offers_tls12: bool) -> Self {
        let mut core = Self::with_read(Role::Client, ReadEpoch::Plaintext { skip: None });
        if offers_tls12 {
            core.alerts = InboundAlertPolicy::Unversioned;
        }
        core
    }

    /// A server core, waiting for the first ClientHello.
    pub(crate) fn new_server(io: RecordBuffers) -> Self {
        Self {
            io,
            ..Self::with_read(Role::Server, ReadEpoch::AwaitingHello)
        }
    }

    /// A ServerHello or a HelloRetryRequest has committed the server to TLS 1.3.
    pub(super) fn settle_version(&mut self) {
        self.alerts = InboundAlertPolicy::Tls13;
    }

    /// Replay is possible precisely while both alert policies apply.
    pub(crate) fn committed_to_tls13(&self) -> bool {
        self.alerts == InboundAlertPolicy::Tls13
    }

    fn with_read(role: Role, read: ReadEpoch) -> Self {
        ConnectionCore {
            io: RecordBuffers::default(),
            role,
            read,
            write: WriteEpoch::Plaintext,
            traffic: None,
            sent_ccs: false,
            sent_close_notify: false,
            received_close_notify: false,
            peer_record_size_limit: None,
            alerts: InboundAlertPolicy::Tls13,
        }
    }

    /// The number of records already emitted under the current write key, or
    /// `None` while the record layer is still in the clear. Drives the
    /// automatic `KeyUpdate` before the per-key cap (RFC 8446 §5.5).
    pub(crate) fn write_seq(&self) -> Option<u64> {
        self.write.seq()
    }

    /// The current handshake's RFC 8449 limits (peer, local).
    pub(crate) fn record_size_limits(&self) -> crate::tls::limits::RecordLimits {
        let inbound = match &self.read {
            ReadEpoch::Handshake { inbound_limit, .. }
            | ReadEpoch::Application { inbound_limit, .. } => *inbound_limit,
            _ => None,
        };
        crate::tls::limits::RecordLimits {
            send: self.peer_record_size_limit,
            receive: inbound,
        }
    }

    /// The update counters, once installed.
    #[cfg(test)]
    pub(crate) fn traffic(&self) -> Option<&UpdateState> {
        self.traffic.as_ref()
    }

    /// The server received a ClientHello: from now on the RFC 8446 §5
    /// middlebox window is open. A second hello (after HelloRetryRequest) also
    /// ends the skipping of early data that the first one armed.
    pub(crate) fn hello_received(&mut self) {
        if matches!(
            self.read,
            ReadEpoch::AwaitingHello | ReadEpoch::Plaintext { .. }
        ) {
            self.read = ReadEpoch::Plaintext { skip: None };
        }
    }

    /// Arms the RFC 8446 §4.2.10 "skip rejected early data" mode with a
    /// byte budget: records that cannot be opened are discarded instead of
    /// killing the connection until either the client's real flight arrives or
    /// the budget runs out. Without this every client that offers early data
    /// would fail hard instead of falling back to 1-RTT.
    pub(crate) fn skip_rejected_early_data(&mut self, budget: usize) {
        if let Some(skip) = self.read.skip_mut() {
            *skip = Some(budget);
        }
    }

    /// Installs the peer's handshake traffic key, which opens the next record,
    /// carrying any skip budget over.
    ///
    /// RFC 8446 §5.1: handshake messages MUST NOT span a key change, and an
    /// implementation that receives a key change with an unfinished (or
    /// unconsumed) handshake fragment MUST abort with `unexpected_message`.
    /// See [`Self::require_handshake_boundary`]. `hello` is the message that changes the key.
    pub(crate) fn install_handshake_read(
        &mut self,
        hello: HandshakeMessage,
        crypter: RecordCrypter,
        inbound_limit: Option<RecordSizeLimit>,
    ) -> Result<(), Error> {
        match &mut self.read {
            ReadEpoch::Plaintext { skip } => {
                let skip = *skip;
                self.require_handshake_boundary(hello)?;
                self.read = ReadEpoch::Handshake {
                    crypter,
                    skip,
                    largest: 0,
                    inbound_limit,
                };
                Ok(())
            }
            _ => Err(Error::Internal(InternalFault::RecordEpoch)),
        }
    }

    /// The server echoed our offer. RFC 8449 section 4 applies to the
    /// complete protected flight, even records preceding this decision.
    pub(super) fn confirm_record_limit(&mut self, limit: RecordSizeLimit) -> Result<(), Error> {
        let ReadEpoch::Handshake {
            largest,
            inbound_limit,
            ..
        } = &mut self.read
        else {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        };
        if !limit.accepts_inbound(ProtocolVersion::TLSv1_3, *largest) {
            return Err(RecordRule::NegotiatedLength.into());
        }
        *inbound_limit = Some(limit);
        Ok(())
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
        let ReadEpoch::Handshake { inbound_limit, .. } = self.read else {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        };
        if !matches!(
            (self.role, &self.write),
            (Role::Client, WriteEpoch::Handshake(_))
                | (Role::Server, WriteEpoch::Application { .. })
        ) {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        }
        self.read = ReadEpoch::Application {
            crypter: read.crypter(),
            secret: read,
            inbound_limit,
        };
        self.traffic = Some(UpdateState::default());
        Ok(())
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
        if self.traffic.is_none() {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        }
        self.finish_write(secret)?;
        self.discharge_key_update_reply()?;
        self.check_write_error()
    }

    /// A flight that waited for a signature is followed by no answer to a
    /// `KeyUpdate` until application data is sent (RFC 9846 §4.7.3 asks for no
    /// more). A driver that listens during the wait would otherwise have to
    /// deliver the answer too before its handshake is done, and the peer may
    /// have room for the flight alone until somebody reads what it sent.
    pub(super) fn hold_replies(&mut self) {
        if let Some(traffic) = &mut self.traffic {
            traffic.replies_wait = true;
        }
    }

    /// Whether data of the peer has a reader: the handshake is complete, or can
    /// still be.
    fn delivers(&self) -> bool {
        !self.sent_close_notify || (self.traffic.is_some() && self.write.installed().is_ok())
    }

    /// Whether the "skip rejected early data" window is still open (test and
    /// diagnostic hook).
    #[cfg(test)]
    pub(crate) fn skipping_early_data(&self) -> bool {
        match &self.read {
            ReadEpoch::Plaintext { skip } | ReadEpoch::Handshake { skip, .. } => skip.is_some(),
            _ => false,
        }
    }

    /// Test hook: fast-forward the write-side record sequence counter.
    #[cfg(test)]
    pub(crate) fn set_write_seq_for_test(&mut self, seq: u64) {
        if let Some(c) = self.write.crypter() {
            c.set_seq_for_test(seq);
        }
    }

    /// Sets the peer-advertised record-size limit (RFC 8449); subsequent
    /// protected records - application data and handshake messages alike -
    /// carry at most `limit - 1` plaintext bytes (the extra byte is the
    /// inner content type); see [`Self::outbound_fragment_cap`].
    pub(crate) fn set_peer_record_size_limit(&mut self, limit: crate::tls::limits::PeerLimit) {
        self.peer_record_size_limit = Some(limit);
    }

    #[cfg(test)]
    pub(crate) fn read_tls(&mut self, bytes: &[u8]) {
        self.io.feed(bytes);
    }

    #[cfg(test)]
    pub(crate) fn write_tls(&mut self) -> Vec<u8> {
        self.io.write_tls()
    }

    #[cfg(test)]
    pub(crate) fn pending_output(&self) -> usize {
        self.io.pending_output()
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

    pub(crate) fn set_write(&mut self, crypter: RecordCrypter) {
        self.write = WriteEpoch::Handshake(crypter);
    }

    pub(super) fn finish_write(&mut self, secret: Box<TrafficSecret>) -> Result<(), Error> {
        if !matches!(self.write, WriteEpoch::Handshake(_)) {
            return Err(Error::Internal(InternalFault::RecordEpoch));
        }
        self.write = WriteEpoch::application(secret);
        Ok(())
    }

    /// Drains any received application plaintext.
    #[cfg(test)]
    pub(crate) fn take_received(&mut self) -> Vec<u8> {
        self.io.take_received()
    }

    /// Send at most one plaintext compatibility CCS, even if both the retry
    /// and ServerHello paths request it. RFC 8446 §5 requires plaintext
    /// even when the handshake write key is installed.
    pub(crate) fn emit_ccs(&mut self) -> Result<(), Error> {
        if !self.sent_ccs && self.check_write_error().is_ok() {
            self.emit_plaintext_record(ContentType::ChangeCipherSpec, &[1]);
            self.sent_ccs = true;
        }
        self.check_write_error()
    }

    /// Test hook: emits `data` as a single protected `application_data`
    /// record without the `record_size_limit` fragmentation of
    /// [`Self::send_application_data`], to exercise the peer's receive-side
    /// enforcement.
    #[cfg(test)]
    pub(crate) fn emit_unfragmented_application_data_for_test(&mut self, data: &[u8]) {
        self.emit_one_record(ContentType::ApplicationData, data);
    }

    /// Answers, with one `KeyUpdate`, every request of the drain that just
    /// ended, unless our own Finished is still to come or replies wait for our next
    /// application record, which the answer then precedes.
    pub(super) fn discharge_key_update_reply(&mut self) -> Result<(), Error> {
        if self.traffic.as_ref().is_some_and(UpdateState::reply_is_due)
            && self.write.installed().is_ok()
        {
            self.reply_to_key_update()
        } else {
            Ok(())
        }
    }

    /// The update that is owed. A sender that has no more of them ignores that
    /// it was asked (RFC 9846 §4.7.3).
    fn reply_to_key_update(&mut self) -> Result<(), Error> {
        if let Some(traffic) = self.traffic.as_mut()
            && traffic.sent >= MAX_SENT_KEY_UPDATES.max()
        {
            traffic.reply_pending = false;
            return Ok(());
        }
        self.emit_key_update(KeyUpdate::NotRequested)
    }

    /// Test hook: a `KeyUpdate(update_requested)` with none of the sender-side
    /// checks, for a peer that asks again and again, or after its goodbye.
    #[cfg(test)]
    pub(crate) fn emit_key_update_for_test(&mut self) -> Result<(), Error> {
        self.emit_key_update(KeyUpdate::Requested)
    }

    #[cfg(test)]
    pub(crate) fn emit_eager_key_update_for_test(&mut self) {
        self.emit_key_update(KeyUpdate::NotRequested).unwrap();
    }

    /// Emits a `KeyUpdate` under the *current* write key, then steps the
    /// write side (RFC 8446 §4.6.3: "after sending a KeyUpdate, the sender
    /// SHALL send all its traffic using the next generation of keys"). The
    /// new key is installed only once the message is queued.
    fn emit_key_update(&mut self, ku: KeyUpdate) -> Result<(), Error> {
        let traffic = UpdateState::required(&mut self.traffic)?;
        self.write.installed()?;
        MAX_SENT_KEY_UPDATES.check_next(traffic.sent)?;
        self.check_write_error()?;

        self.emit_record(ContentType::Handshake, &ku.encode());
        self.check_write_error()?;
        let traffic = UpdateState::required(&mut self.traffic)?;
        let next = Box::new(self.write.installed()?.next());
        self.write = WriteEpoch::application(next);
        traffic.sent += 1;
        if ku == KeyUpdate::Requested {
            traffic.asked = true;
        } else {
            // Whatever it was sent for, it answers.
            traffic.reply_pending = false;
            traffic.replies_wait = true;
        }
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
            && self.traffic.as_ref().is_some_and(|traffic| traffic.asked);
        if !reply {
            self.io.budget.control()?;
        }
        let ku = decoded?;
        let under_retired_key = self.read.crypter().map_or(0, RecordCrypter::seq);
        let traffic = UpdateState::required(&mut self.traffic)?;
        if under_retired_key > 1 {
            traffic.consecutive = 0;
        }
        traffic.asked = false;
        if !reply {
            traffic.consecutive = traffic.consecutive.saturating_add(1);
        }
        MAX_CONSECUTIVE_KEY_UPDATES.check(traffic.consecutive)?;
        traffic.received = traffic.received.saturating_add(1);

        if !self.io.hs_pending.is_empty() {
            return Err(RecordRule::BehindMessage(HandshakeMessage::KeyUpdate).into());
        }
        let ReadEpoch::Application {
            crypter: read,
            secret,
            ..
        } = &mut self.read
        else {
            return Err(Error::Internal(InternalFault::MissingApplicationEpoch));
        };
        **secret = secret.next();
        *read = secret.crypter();
        // Owe the peer our own KeyUpdate (not_requested - RFC 9846 §4.7.3
        // permits only one round of request). A half-closed sender has no
        // next application record: accept the peer's new read epoch
        // without reopening the write side.
        if ku == KeyUpdate::Requested && !self.sent_close_notify {
            traffic.reply_pending = true;
        }
        Ok(())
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
            Some(limit) if !matches!(self.write, WriteEpoch::Plaintext) => {
                limit.send_cap(ProtocolVersion::TLSv1_3)
            }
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
        let action = self
            .io
            .budget
            .alert(self.alerts, Alert::decode(body)?, phase)?;
        match action {
            AlertAction::Continue => {}
            AlertAction::Close => self.received_close_notify = true,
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
        // Stop at the first
        // gap, even if the next message would use a fresh key.
        for chunk in fragments(payload, self.outbound_fragment_cap()) {
            if self.check_write_error().is_err() {
                break;
            }
            self.emit_one_record(ct, chunk);
        }
    }

    /// Frames exactly one record carrying all of `payload`; the caller has
    /// already bounded it (see [`Self::emit_record`]).
    fn emit_one_record(&mut self, ct: ContentType, payload: &[u8]) {
        match self.write.crypter() {
            Some(crypter) => match self
                .io
                .output
                .append(|out| crypter.encrypt_into(ct, payload, out))
            {
                Ok(()) => {}
                Err(e) => {
                    // The only failures here are the per-key sequence cap
                    // (the engines pre-empt it with an automatic `KeyUpdate`,
                    // but not once the last one is spent) and an
                    // `InternalFault` (a caller bypassed `emit_record`'s
                    // fragmentation, or the cipher did not seal). The
                    // record is NOT on the wire, so silently returning
                    // would leave `send_application_data` /
                    // `send_close_notify` as no-ops that still report
                    // success. Latch the error so the engines can surface
                    // it.
                    self.io.output.fail(e);
                }
            },
            None => self.emit_plaintext_record(ct, payload),
        }
    }

    /// Frames one unprotected record. `write_record` only refuses a
    /// fragment past the largest legal record, which a payload bounded by
    /// [`Self::outbound_fragment_cap`] never is; should it ever happen the
    /// failure latches like a protection failure rather than vanishing.
    fn emit_plaintext_record(&mut self, ct: ContentType, payload: &[u8]) {
        if let Err(e) = self
            .io
            .output
            .append(|out| write_record(out, ct, ProtocolVersion::TLSv1_2, payload))
        {
            self.io.output.fail(e);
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
        let keyed = self.read.crypter().is_some();
        match content_type {
            ContentType::ChangeCipherSpec => {
                // RFC 8446 §5: must be exactly `[0x01]`, and only inside
                // the middlebox-compat window. Reject anything else as
                // `unexpected_message`.
                self.io.budget.control()?;
                if !self.read.ccs_allowed() {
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
                if fragment.len() < AEAD_TAG_LEN && self.read.skip_record(fragment.len())? {
                    return Ok(None);
                }
                let opened = self
                    .read
                    .crypter_mut()
                    .ok_or(InternalFault::RecordEpoch)?
                    .decrypt_in_place(header, fragment);
                match opened {
                    Ok((inner_ct, end)) => {
                        // A record that deprotects ends the RFC 8446
                        // §4.2.10 skip window: we have reached the
                        // client's real flight under the handshake key.
                        if let Some(skip) = self.read.skip_mut() {
                            *skip = None;
                        }
                        // RFC 8449 §4: the negotiated limit counts the
                        // whole TLSInnerPlaintext - content, the type
                        // byte and any padding - i.e. the ciphertext
                        // minus the AEAD tag. Receipt of a larger record
                        // "MUST be treated as a fatal error" with
                        // `record_overflow`.
                        self.read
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
                        if !self.read.skip_record(fragment.len())? {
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
                if !self.read.skip_record(fragment.len())? {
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
                if let Some(skip) = self.read.skip_mut() {
                    *skip = None;
                }
                self.io.hs_pending.push(fragment);
            }
            ContentType::Alert => {
                // Asked before the alert is looked at: one that may not be
                // here is an unexpected record, whatever is in it.
                if !self.read.takes_plain_alert(self.role) {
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
        if !self.io.hs_pending.is_empty() && inner_ct != ContentType::Handshake {
            return Err(RecordRule::HandshakeInterrupted.into());
        }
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
                match &mut self.read {
                    ReadEpoch::Application { .. } => {
                        self.io
                            .budget
                            .account(self.io.app_in.len(), content.len())?;
                        // A handshake that we closed never completes, so
                        // nobody will ever collect this.
                        if self.delivers() {
                            self.io.app_in.extend_from_slice(content);
                        }
                    }
                    // The handshake has not completed: the peer is not
                    // authenticated (under mTLS it may not have sent
                    // `Certificate`/`CertificateVerify` yet), so the
                    // plaintext is refused, never buffered - an
                    // application draining plaintext on the error path can
                    // never see these bytes.
                    _ => return Err(RecordRule::EarlyApplicationData.into()),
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

impl RecordLayer for ConnectionCore {
    fn io(&self) -> &RecordBuffers {
        &self.io
    }

    fn io_mut(&mut self) -> &mut RecordBuffers {
        &mut self.io
    }

    fn reads_application(&self) -> bool {
        matches!(self.read, ReadEpoch::Application { .. })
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

    fn send_alert(&mut self, description: AlertDescription) -> AlertOutcome {
        if self.sent_close_notify {
            return AlertOutcome::Suppressed;
        }
        let result = {
            self.emit_record(ContentType::Alert, &Alert::fatal(description).encode());
            self.check_write_error()
        };
        match result {
            Ok(()) => AlertOutcome::Queued,
            Err(_) => AlertOutcome::Failed,
        }
    }

    fn alert_for(error: &Error) -> AlertDescription {
        error.alert()
    }

    fn record_size_limit_negotiated(&self) -> bool {
        self.record_size_limits().receive.is_some()
    }

    fn key_updates(&self) -> KeyUpdates {
        let updates = |traffic: &UpdateState| KeyUpdates {
            received: traffic.received,
            sent: traffic.sent,
        };
        self.traffic.as_ref().map(updates).unwrap_or_default()
    }

    /// Sends application data under the application write key, one record
    /// per fragment of the peer's limit (or the protocol's 2¹⁴). Check
    /// both the record budget and the output queue for the whole write,
    /// including all required key updates, before emitting its first byte.
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.sent_close_notify {
            return Err(Error::InappropriateState);
        }
        self.check_write_error()?;
        let chunks = fragments(data, self.outbound_fragment_cap());
        let seq = self.write_seq().ok_or(InternalFault::RecordEpoch)?;
        let traffic = UpdateState::required(&mut self.traffic)?;
        let mut updates = traffic
            .updates_for_write(&self.write, seq, chunks.len())?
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
        let traffic = UpdateState::required(&mut self.traffic)?;
        traffic.replies_wait = false;
        traffic.reply_pending = false;
        Ok(())
    }

    /// Rolls our write key forward now, and asks the peer for the same unless an
    /// earlier request is still unanswered. The engine checks handshake completion.
    /// Our own `close_notify` still forbids a write.
    fn request_key_update(&mut self) -> Result<(), Error> {
        if self.sent_close_notify {
            return Err(Error::InappropriateState);
        }
        let asked = UpdateState::required(&mut self.traffic)?.asked;
        self.emit_key_update(if asked {
            KeyUpdate::NotRequested
        } else {
            KeyUpdate::Requested
        })
    }

    #[cfg(test)]
    fn insist_on_key_update(&mut self) -> Result<(), Error> {
        self.emit_key_update_for_test()
    }

    #[cfg(test)]
    fn send_early(&mut self, data: &[u8]) -> Result<(), Error> {
        self.emit_unfragmented_application_data_for_test(data);
        self.check_write_error()
    }

    /// Queues a `close_notify` (graceful shutdown, warning level). Any
    /// `KeyUpdate` reply still owed is dropped with the write side.
    fn send_close_notify(&mut self) -> Result<(), Error> {
        self.check_write_error()?;
        if !self.sent_close_notify {
            let body = Alert::warning(AlertDescription::CloseNotify).encode();
            self.emit_record(ContentType::Alert, &body);
            self.check_write_error()?;
            self.sent_close_notify = true;
            if !self.delivers() {
                // It would only be in the way of the peer's answer.
                self.io.app_in = Default::default();
            }
            if let Some(traffic) = self.traffic.as_mut() {
                traffic.reply_pending = false;
            }
        }
        Ok(())
    }

    /// True once [`Self::send_close_notify`] has queued our `close_notify`.
    /// RFC 8446 §6.1: "the sender MUST NOT send any more data" afterwards -
    /// application data, a `KeyUpdate` and the rest of a handshake flight are
    /// all refused once this is set. Only the write side is closed; reading continues until the peer's own
    /// `close_notify` (half-close).
    fn sent_close_notify(&self) -> bool {
        self.sent_close_notify
    }

    /// TLS 1.3 closes each direction independently (RFC 8446 §6.1).
    fn reply_required(&self) -> bool {
        false
    }

    /// True once the peer's `close_notify` has been processed.
    fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }

    /// Pulls the next decoded message, or `Ok(None)` if more bytes are needed.
    ///
    /// Reassembles handshake messages across records, decrypts protected
    /// records once read keys are installed, and silently drops the middlebox
    /// ChangeCipherSpec records.
    fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error> {
        loop {
            // A complete buffered handshake message takes priority.
            if let Some(msg) = self.io.hs_pending.pop(at.certificate)? {
                if self.reads_application()
                    && msg.first().copied().map(HandshakeMessage::of)
                        == Some(HandshakeMessage::KeyUpdate)
                {
                    self.receive_key_update(super::engine::Received::read(&msg)?.body())?;
                    return Ok(Some(Incoming::KeyUpdated));
                }
                self.io.budget.control()?;
                return Ok(Some(Incoming::Handshake(msg)));
            }
            if at.phase == crate::tls::codec::ReceivePhase::SigningServer {
                refuse_begun(&self.io.hs_pending)?;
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

            // RFC 8446 §5.1: "Handshake messages MUST NOT be interleaved
            // with other record types. That is, if a handshake message is
            // split over two or more records, there MUST NOT be any other
            // records between them." The `pop` above drains every
            // complete message first, so anything left in `hs_pending` is
            // an unfinished one; a plaintext record of another type here
            // (an alert, a middlebox CCS) is a protocol violation.
            // Protected records are checked on their inner type in
            // `dispatch_inner`.
            if !self.io.hs_pending.is_empty()
                && !matches!(
                    content_type,
                    ContentType::Handshake | ContentType::ApplicationData
                )
            {
                return Err(RecordRule::HandshakeInterrupted.into());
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

#[cfg(test)]
mod tests;
