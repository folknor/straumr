//! The transport-agnostic ("sans-I/O") connection core shared by both roles.
//!
//! [`ConnectionCore`] owns the record layer (framing, optional AEAD
//! protection), the handshake-message reassembly buffer, the transcript hash,
//! and the inbound/outbound byte buffers. It never touches a socket: callers
//! feed it received bytes with [`read_tls`](ConnectionCore::read_tls) and drain
//! bytes to transmit with [`write_tls`](ConnectionCore::write_tls). The
//! role-specific state machines (client/server) drive it through [`super::common::drive13`]
//! and supply only their handshake-message handlers.

use super::super::codec::{
    AlertAction, InboundAlertPolicy, KeyUpdate, MAX_PLAINTEXT_FRAGMENT, ParsedRecord,
    RECORD_HEADER_LEN, RecordHeader, fragments, read_record, write_record,
};
use super::super::crypto::{
    AEAD_TAG_LEN, KEY_UPDATE_SOFT_LIMIT, RecordCrypter, Secret, SuiteParams, Transcript,
    next_traffic_secret,
};
use crate::tls::{
    Alert, AlertDescription, ContentType, Error, HandshakeMessage, ProtocolVersion, RecordRule,
    TlsLimit,
};
use alloc::vec::Vec;

use super::records::RecordBuffers;
#[cfg(test)]
use crate::tls::limits::MAX_HANDSHAKE_REASSEMBLY;
use crate::tls::limits::{MAX_CONSECUTIVE_KEY_UPDATES, MAX_SENT_KEY_UPDATES, write_key_records};

/// A decoded inbound message handed to the state machine.
pub(crate) enum Incoming {
    /// A complete handshake message, including its 4-byte header.
    Handshake(Vec<u8>),
    /// Application data arrived and is buffered for the reader. The read
    /// epoch already decided it was allowed; see [`ReadEpoch`].
    ApplicationData,
    /// An alert from the peer.
    Alert(Alert),
}

/// Which end of the connection this is.
#[derive(Clone, Copy)]
enum Role {
    Client,
    Server,
}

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
        inbound_limit: Option<crate::tls::RecordSizeLimit>,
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
        crypter: RecordCrypter,
        inbound_limit: Option<crate::tls::RecordSizeLimit>,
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
            Self::AwaitingHello | Self::Plaintext { .. } => return Err(Error::InappropriateState),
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

/// The application traffic secrets of one connection and the `KeyUpdate`
/// machinery over them, the same for both roles (RFC 8446 §§4.6.3, 7.2).
/// `read` is the peer's `*_application_traffic_secret_N`, `write` ours; each
/// `KeyUpdate` steps one of them. Created when the read side reaches the
/// application epoch ([`ConnectionCore::install_application`]).
pub(crate) struct TrafficSecrets {
    suite: SuiteParams,
    read: Secret,
    write: Secret,
    /// Our Finished is out and the record layer writes under `write`. A client
    /// that waits for a signature reads in the application epoch already and
    /// still writes under its handshake key: until this is set there is no
    /// application data and no `KeyUpdate` of ours.
    write_installed: bool,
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

impl TrafficSecrets {
    /// For a server, which writes under `write` since its own Finished.
    pub(crate) fn new(suite: SuiteParams, read: Secret, write: Secret) -> Self {
        TrafficSecrets {
            write_installed: true,
            ..Self::before_our_finished(suite, read, write)
        }
    }

    /// For a client, whose Finished comes after that of its peer. See
    /// [`ConnectionCore::open_application_write`].
    pub(crate) fn before_our_finished(suite: SuiteParams, read: Secret, write: Secret) -> Self {
        TrafficSecrets {
            suite,
            read,
            write,
            write_installed: false,
            consecutive: 0,
            received: 0,
            sent: 0,
            reply_pending: false,
            replies_wait: false,
            asked: false,
        }
    }

    /// Indices of the application fragments that need a KeyUpdate first.
    /// Use the same schedule to size the write and to emit it. A reply
    /// starts a fresh key immediately, otherwise the current one runs to
    /// the soft limit. The last permitted key runs to its hard limit.
    fn updates_for_write(
        &self,
        seq: u64,
        records: usize,
    ) -> Result<impl ExactSizeIterator<Item = usize> + use<>, Error> {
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
        let cap = write_key_records(self.suite.aead.max_tls_write_records_per_key());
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
        self.write_installed && self.reply_pending && !self.replies_wait
    }

    #[cfg(test)]
    pub(super) fn write_secret(&self) -> &[u8] {
        self.write.as_slice()
    }

    pub(crate) fn received(&self) -> u64 {
        self.received
    }

    pub(crate) fn sent(&self) -> u64 {
        self.sent
    }
}

/// The shared record-layer / transcript / buffering core.
pub(crate) struct ConnectionCore {
    pub(super) io: RecordBuffers,
    role: Role,
    read: ReadEpoch,
    write: Option<RecordCrypter>,
    /// The application traffic secrets, once the read side reached the
    /// application epoch.
    traffic: Option<TrafficSecrets>,
    pub(crate) transcript: Transcript,
    sent_close_notify: bool,
    /// The peer's `close_notify` was processed: nothing it sends afterwards
    /// is read (RFC 8446 §6.1). Lets callers tell a graceful shutdown from
    /// an abrupt transport close (truncation), which the engine's closed
    /// state alone cannot.
    received_close_notify: bool,
    /// Peer-advertised `record_size_limit` (RFC 8449), bounding the
    /// plaintext fragment we may send them. `None` means "unbounded" (default
    /// TLS 1.3 cap of 2¹⁴).
    peer_record_size_limit: Option<crate::tls::RecordSizeLimit>,
    /// The first failed record write. A flight may emit several records
    /// before its caller checks the result. No later success can fill a gap.
    write_error: Option<Error>,
}

impl ConnectionCore {
    /// A client core: its ClientHello is the first thing it sends, so it
    /// reads plaintext with the middlebox window open.
    pub(crate) fn new_client() -> Self {
        Self::with_read(Role::Client, ReadEpoch::Plaintext { skip: None })
    }

    /// A server core, waiting for the first ClientHello.
    pub(crate) fn new_server() -> Self {
        Self::with_read(Role::Server, ReadEpoch::AwaitingHello)
    }

    fn with_read(role: Role, read: ReadEpoch) -> Self {
        ConnectionCore {
            io: RecordBuffers::default(),
            role,
            read,
            write: None,
            traffic: None,
            transcript: Transcript::new(),
            sent_close_notify: false,
            received_close_notify: false,
            peer_record_size_limit: None,
            write_error: None,
        }
    }

    /// `Err(..)` if a previous `emit_record` failed. Engines call this from
    /// `send_application_data` / `process_new_packets` so a caller learns the
    /// record was not transmitted instead of seeing a bogus `Ok(())`. The
    /// error is sticky: the record stream has a gap, so the connection cannot
    /// meaningfully continue.
    pub(crate) fn check_write_error(&self) -> Result<(), Error> {
        match &self.write_error {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// The number of records already emitted under the current write key, or
    /// `None` while the record layer is still in the clear. Drives the
    /// automatic `KeyUpdate` before the per-key cap (RFC 8446 §5.5).
    pub(crate) fn write_seq(&self) -> Option<u64> {
        self.write.as_ref().map(RecordCrypter::seq)
    }

    /// The current handshake's RFC 8449 limits (peer, local).
    pub(crate) fn record_size_limits(
        &self,
    ) -> (
        Option<crate::tls::RecordSizeLimit>,
        Option<crate::tls::RecordSizeLimit>,
    ) {
        let inbound = match &self.read {
            ReadEpoch::Handshake { inbound_limit, .. }
            | ReadEpoch::Application { inbound_limit, .. } => *inbound_limit,
            _ => None,
        };
        (self.peer_record_size_limit, inbound)
    }

    /// The application traffic secrets, once installed.
    pub(crate) fn traffic(&self) -> Option<&TrafficSecrets> {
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
        inbound_limit: Option<crate::tls::RecordSizeLimit>,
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
            _ => Err(Error::InappropriateState),
        }
    }

    /// The server echoed our offer. RFC 8449 section 4 applies to the
    /// complete protected flight, even records preceding this decision.
    pub(super) fn confirm_record_limit(
        &mut self,
        limit: crate::tls::RecordSizeLimit,
    ) -> Result<(), Error> {
        let ReadEpoch::Handshake {
            largest,
            inbound_limit,
            ..
        } = &mut self.read
        else {
            return Err(Error::InappropriateState);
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
    /// §5), `inbound_limit` (our negotiated RFC 8449 limit) is enforced, and
    /// `traffic` takes over `KeyUpdate`. The write side is not touched: the one
    /// of a server is there since its own Finished, with a sequence number that
    /// carries on, and a client gets to it in
    /// [`open_application_write`](Self::open_application_write).
    pub(crate) fn install_application(
        &mut self,
        read: RecordCrypter,
        inbound_limit: Option<crate::tls::RecordSizeLimit>,
        traffic: TrafficSecrets,
    ) -> Result<(), Error> {
        self.require_handshake_boundary(HandshakeMessage::Finished)?;
        if self.write.is_none() || !matches!(self.read, ReadEpoch::Handshake { .. }) {
            return Err(Error::InappropriateState);
        }
        self.read = ReadEpoch::Application {
            crypter: read,
            inbound_limit,
        };
        self.traffic = Some(traffic);
        Ok(())
    }

    /// Our Finished is queued: everything of ours that follows goes out under the
    /// application key, first of all the answer to a `KeyUpdate` that asked for
    /// one in the meantime, unless [`hold_replies`](Self::hold_replies) keeps it. The read side has its own time and stays as it is,
    /// half a message of the peer included. This happens once, since the key
    /// would start again with the same nonces.
    pub(crate) fn open_application_write(&mut self) -> Result<(), Error> {
        let traffic = self.traffic.as_mut().ok_or(Error::InappropriateState)?;
        if core::mem::replace(&mut traffic.write_installed, true) {
            return Err(Error::InappropriateState);
        }
        self.write = Some(traffic.suite.crypter(&traffic.write));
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

    /// Whether the peer's Finished was verified, so that what it sends is no
    /// longer about the handshake.
    pub(super) fn reads_application(&self) -> bool {
        matches!(self.read, ReadEpoch::Application { .. })
    }

    /// The handshake will not complete, so our application key is never installed. The
    /// secret of the peer stays: its key updates have to be followed as far as its last
    /// alert.
    pub(super) fn forget_unused_write_secret(&mut self) {
        if let Some(traffic) = &mut self.traffic
            && !traffic.write_installed
        {
            traffic.write = Secret::new(&[]);
        }
    }

    /// Whether data of the peer has a reader: the handshake is complete, or can
    /// still be.
    fn delivers(&self) -> bool {
        !self.sent_close_notify || self.traffic.as_ref().is_some_and(|t| t.write_installed)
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
        if let Some(c) = self.write.as_mut() {
            c.set_seq_for_test(seq);
        }
    }

    /// Sets the peer-advertised record-size limit (RFC 8449); subsequent
    /// protected records - application data and handshake messages alike -
    /// carry at most `limit - 1` plaintext bytes (the extra byte is the
    /// inner content type); see [`Self::outbound_fragment_cap`].
    pub(crate) fn set_peer_record_size_limit(&mut self, limit: crate::tls::RecordSizeLimit) {
        self.peer_record_size_limit = Some(limit);
    }

    /// Feeds received TLS bytes into the input buffer.
    pub(crate) fn read_tls(&mut self, bytes: &[u8]) {
        self.io.compact();
        self.io.feed(bytes);
    }

    /// Drops every received byte not yet handed to the state machine.
    /// RFC 8446 §6.1: "Any data received after a closure alert has been
    /// received MUST be ignored" - [`super::common::drive13`] calls this once the peer's
    /// `close_notify` has been processed, so records coalesced behind it
    /// (or fed later) are neither decrypted nor delivered.
    pub(crate) fn discard_input(&mut self) {
        self.io.discard_input();
    }

    /// Removes and returns all bytes queued for transmission.
    #[cfg(test)]
    pub(crate) fn write_tls(&mut self) -> Vec<u8> {
        self.io.write_tls()
    }

    /// [`write_tls`](Self::write_tls) appending to `out`, by [`super::records::drain_into`].
    pub(crate) fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.io.write_tls_into(out)
    }

    /// Whether there are bytes queued for transmission.
    pub(crate) fn wants_write(&self) -> bool {
        self.io.wants_write()
    }

    /// Bytes queued for transmission and not yet drained.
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
        self.write = Some(crypter);
    }

    /// Drains any received application plaintext.
    #[cfg(test)]
    pub(crate) fn take_received(&mut self) -> Vec<u8> {
        self.io.take_received()
    }

    /// [`take_received`](Self::take_received) appending to `out`, by
    /// [`super::records::drain_into`].
    pub(crate) fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.io.take_received_into(out)
    }

    /// Updates the transcript with a handshake message and frames it for
    /// sending (encrypted if write keys are installed, else as plaintext).
    /// A message longer than one record's plaintext cap - a certificate
    /// chain of a few large certificates runs past 2¹⁴ bytes - spans as
    /// many records as it takes (RFC 8446 §5.1); the peer reassembles.
    ///
    /// Once the transcript is sealed (see `Transcript::seal`, called at the
    /// `Connected` transition) the update is a no-op: post-handshake messages
    /// (`KeyUpdate`) are not part of any transcript hash this code computes,
    /// and appending them would let a peer grow our heap without bound, five
    /// bytes per `KeyUpdate`, for the life of the connection.
    pub(crate) fn emit_handshake(&mut self, message: &[u8]) {
        self.transcript.update(message);
        self.emit_record(ContentType::Handshake, message);
    }

    fn append_handshake_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.io.hs_pending.push(bytes)
    }

    /// Sends a (plaintext) ChangeCipherSpec for middlebox compatibility.
    /// Deliberately bypasses the write crypter: the engines emit it right
    /// after installing the handshake write key, and RFC 8446 §5 wants it
    /// unprotected.
    pub(crate) fn emit_ccs(&mut self) {
        self.emit_plaintext_record(ContentType::ChangeCipherSpec, &[1]);
    }

    /// Sends application data under the application write key, one record
    /// per fragment of the peer's limit (or the protocol's 2¹⁴). Check
    /// both the record budget and the output queue for the whole write,
    /// including all required key updates, before emitting its first byte.
    pub(crate) fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let traffic = self.traffic.as_ref().ok_or(Error::InappropriateState)?;
        if self.sent_close_notify || !traffic.write_installed {
            return Err(Error::InappropriateState);
        }
        self.check_write_error()?;
        let chunks = fragments(data, self.outbound_fragment_cap());
        let seq = self.write_seq().ok_or(Error::InappropriateState)?;
        let mut updates = traffic.updates_for_write(seq, chunks.len())?.peekable();
        const OVERHEAD: usize = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
        let wire_bytes = data
            .len()
            .saturating_add(chunks.len().saturating_mul(OVERHEAD))
            .saturating_add(
                updates
                    .len()
                    .saturating_mul(OVERHEAD + KeyUpdate::ENCODED_LEN),
            );
        self.io.check_output(wire_bytes)?;
        for (index, fragment) in chunks.enumerate() {
            if updates.next_if_eq(&index).is_some() {
                self.emit_key_update(false)?;
            }
            self.emit_one_record(ContentType::ApplicationData, fragment);
            self.check_write_error()?;
        }
        if let Some(traffic) = self.traffic.as_mut() {
            traffic.replies_wait = false;
            traffic.reply_pending = false;
        }
        Ok(())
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
        if self
            .traffic
            .as_ref()
            .is_some_and(TrafficSecrets::reply_is_due)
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
        self.emit_key_update(false)
    }

    /// Rolls our write key forward now, and asks the peer for the same unless an
    /// earlier request is still unanswered. `InappropriateState` before the
    /// application keys exist or once our `close_notify` is queued.
    pub(crate) fn request_key_update(&mut self) -> Result<(), Error> {
        if self.sent_close_notify {
            return Err(Error::InappropriateState);
        }
        let traffic = self.traffic.as_ref().ok_or(Error::InappropriateState)?;
        self.emit_key_update(!traffic.asked)
    }

    /// Test hook: a `KeyUpdate(update_requested)` with none of the sender-side
    /// checks, for a peer that asks again and again, or after its goodbye.
    #[cfg(test)]
    pub(crate) fn emit_key_update_for_test(&mut self) -> Result<(), Error> {
        self.emit_key_update(true)
    }

    #[cfg(test)]
    pub(crate) fn emit_eager_key_update_for_test(&mut self) {
        self.emit_key_update(false).unwrap();
    }

    /// Emits a `KeyUpdate` under the *current* write key, then steps the
    /// write side (RFC 8446 §4.6.3: "after sending a KeyUpdate, the sender
    /// SHALL send all its traffic using the next generation of keys"). The
    /// new key is installed only once the message is queued.
    fn emit_key_update(&mut self, request_peer_update: bool) -> Result<(), Error> {
        let traffic = self.traffic.as_ref().ok_or(Error::InappropriateState)?;
        if !traffic.write_installed {
            return Err(Error::InappropriateState);
        }
        MAX_SENT_KEY_UPDATES.check_next(traffic.sent)?;
        self.check_write_error()?;
        let ku = KeyUpdate {
            request_update: request_peer_update,
        };
        self.emit_handshake(&ku.encode());
        self.check_write_error()?;
        let traffic = self.traffic.as_mut().ok_or(Error::InappropriateState)?;
        let next = next_traffic_secret(traffic.suite.hash, &traffic.write);
        self.write = Some(traffic.suite.crypter(&next));
        traffic.write = next;
        traffic.sent += 1;
        if request_peer_update {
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
    pub(crate) fn receive_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        let ku = KeyUpdate::decode(body)?;
        let under_retired_key = self.read.crypter().map_or(0, RecordCrypter::seq);
        let traffic = self.traffic.as_mut().ok_or(Error::Internal(
            crate::tls::InternalFault::MissingTrafficSecrets,
        ))?;
        if under_retired_key > 1 {
            traffic.consecutive = 0;
        }
        if !core::mem::take(&mut traffic.asked) || ku.request_update {
            traffic.consecutive = traffic.consecutive.saturating_add(1);
        }
        MAX_CONSECUTIVE_KEY_UPDATES.check(traffic.consecutive)?;
        traffic.received = traffic.received.saturating_add(1);
        let next = next_traffic_secret(traffic.suite.hash, &traffic.read);
        let crypter = traffic.suite.crypter(&next);
        if !self.io.hs_pending.is_empty() {
            return Err(RecordRule::BehindMessage(HandshakeMessage::KeyUpdate).into());
        }
        let ReadEpoch::Application { crypter: read, .. } = &mut self.read else {
            return Err(Error::Internal(
                crate::tls::InternalFault::MissingApplicationEpoch,
            ));
        };
        *read = crypter;
        traffic.read = next;
        // Owe the peer our own KeyUpdate (not_requested - RFC 9846 §4.7.3
        // permits only one round of request). A half-closed sender has no
        // next application record: accept the peer's new read epoch
        // without reopening the write side.
        if ku.request_update && !self.sent_close_notify {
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
            Some(limit) if self.write.is_some() => limit.send_cap(ProtocolVersion::TLSv1_3),
            _ => MAX_PLAINTEXT_FRAGMENT,
        }
    }

    /// Returns whether the peer closed its write stream gracefully. The
    /// local write side stays open after a TLS 1.3 close_notify.
    pub(super) fn receive_alert(
        &mut self,
        alert: Alert,
        policy: InboundAlertPolicy,
        handshake_completed: bool,
    ) -> Result<bool, Error> {
        match policy.classify(alert, handshake_completed) {
            AlertAction::Continue => {
                if let Err(error) = self.io.budget.control() {
                    self.send_alert(error.alert());
                    return Err(error);
                }
                Ok(false)
            }
            AlertAction::Close => {
                // RFC 8446 §6.1 also covers bytes already buffered.
                self.discard_input();
                self.received_close_notify = true;
                Ok(true)
            }
            AlertAction::Fatal(description) => Err(Error::AlertReceived(description)),
        }
    }

    /// Sends a fatal alert.
    pub(crate) fn send_alert(&mut self, description: AlertDescription) {
        if self.sent_close_notify {
            return;
        }
        let body = Alert::fatal(description).encode();
        self.emit_record(ContentType::Alert, &body);
    }

    /// Queues a `close_notify` (graceful shutdown, warning level). Any
    /// `KeyUpdate` reply still owed is dropped with the write side.
    pub(crate) fn send_close_notify(&mut self) -> Result<(), Error> {
        self.check_write_error()?;
        if !self.sent_close_notify {
            let body = Alert::warning(AlertDescription::CloseNotify).encode();
            self.emit_record(ContentType::Alert, &body);
            self.check_write_error()?;
            self.sent_close_notify = true;
            if !self.delivers() {
                // It would only be in the way of the peer's answer.
                self.io.app_in = Vec::new();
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
    pub(crate) fn sent_close_notify(&self) -> bool {
        self.sent_close_notify
    }

    /// True once the peer's `close_notify` has been processed.
    pub(crate) fn received_close_notify(&self) -> bool {
        self.received_close_notify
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
        let cap = self.outbound_fragment_cap();
        if payload.len() <= cap {
            self.emit_one_record(ct, payload);
        } else {
            for chunk in fragments(payload, cap) {
                self.emit_one_record(ct, chunk);
            }
        }
    }

    /// Frames exactly one record carrying all of `payload`; the caller has
    /// already bounded it (see [`Self::emit_record`]).
    fn emit_one_record(&mut self, ct: ContentType, payload: &[u8]) {
        match &mut self.write {
            Some(crypter) => match crypter.encrypt_into(ct, payload, &mut self.io.outbuf) {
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
                    self.write_error.get_or_insert(e);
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
        if let Err(e) = write_record(&mut self.io.outbuf, ct, ProtocolVersion::TLSv1_2, payload) {
            self.write_error.get_or_insert(e);
        }
    }

    /// Pulls the next decoded message, or `Ok(None)` if more bytes are needed.
    ///
    /// Reassembles handshake messages across records, decrypts protected
    /// records once read keys are installed, and silently drops the middlebox
    /// ChangeCipherSpec records.
    pub(crate) fn next_message(&mut self) -> Result<Option<Incoming>, Error> {
        loop {
            // A complete buffered handshake message takes priority.
            if let Some(msg) = self.pop_handshake() {
                // A refund would come too late at the quiet limit. Match the
                // entire encoding so a request or malformed reply still counts.
                let answer = self.traffic.as_ref().is_some_and(|traffic| traffic.asked)
                    && msg.as_slice()
                        == (KeyUpdate {
                            request_update: false,
                        })
                        .encode();
                if !answer {
                    self.io.budget.control()?;
                }
                return Ok(Some(Incoming::Handshake(msg)));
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
            // records between them." `pop_handshake` above drains every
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
            let r = self.process_record(content_type, &header, &mut inbuf[frag_start..frag_end]);
            self.io.inbuf = inbuf;
            if self.io.in_off == self.io.inbuf.len() {
                self.io.inbuf.clear();
                self.io.in_off = 0;
            }
            if let Some(msg) = r? {
                return Ok(Some(msg));
            }
        }
    }

    /// Handles one record read by [`Self::next_message`]: `Ok(None)` when
    /// it yields no message and the next record should be read.
    fn process_record(
        &mut self,
        content_type: ContentType,
        header: &RecordHeader,
        fragment: &mut [u8],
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
                    .ok_or(Error::InappropriateState)?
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
                        if let Some(msg) = self.dispatch_inner(inner_ct, &fragment[..end])? {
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
                self.append_handshake_bytes(fragment)?;
            }
            ContentType::Alert => {
                // Asked before the alert is looked at: one that may not be
                // here is an unexpected record, whatever is in it.
                if !self.read.takes_plain_alert(self.role) {
                    return Err(RecordRule::PlaintextAlert.into());
                }
                return Ok(Some(Incoming::Alert(Alert::decode(fragment)?)));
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
                self.append_handshake_bytes(content)?;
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
                Ok(Some(Incoming::Alert(Alert::decode(content)?)))
            }
            ContentType::ChangeCipherSpec => Err(RecordRule::ProtectedChangeCipherSpec.into()),
            ContentType::Unknown(_) => Err(RecordRule::UnknownType.into()),
        }
    }

    /// Removes one complete handshake message (header + body) from the
    /// reassembly buffer, if present.
    fn pop_handshake(&mut self) -> Option<Vec<u8>> {
        self.io.hs_pending.pop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::crypto::{AeadAlg, HashAlg};
    use crate::tls::{FormRule, HandshakeField, ProtocolFault};

    const FULL: Error = Error::Limit(TlsLimit::WriteKeyRecords);
    /// The one before a change to a handshake key. Which it is shows only in the error.
    const HELLO: HandshakeMessage = HandshakeMessage::ServerHello;

    #[track_caller]
    fn breaks(core: &mut ConnectionCore, rule: RecordRule) {
        assert_eq!(core.next_message().err(), Some(rule.into()));
    }

    /// Both failures to build a record are ours, leave nothing behind and are kept: what fails
    /// later does not replace the first.
    #[test]
    fn a_record_that_was_not_built_is_the_first_failure() {
        use crate::tls::InternalFault as I;
        use straumr_crypto::cipher::AeadError;
        let length = Error::Internal(I::RecordLength);
        let seal = Error::Internal(I::RecordSeal(AeadError::InputTooLong));
        let long = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1];
        for seal_first in [false, true] {
            let mut core = application_core(&Secret::new(&[7; 32]));
            core.write.as_mut().unwrap().fail_seals_for_test();
            let first = if seal_first {
                assert_eq!(core.send_application_data(b"x"), Err(seal.clone()));
                core.emit_unfragmented_application_data_for_test(&long);
                &seal
            } else {
                core.emit_unfragmented_application_data_for_test(&long);
                core.emit_record(ContentType::ApplicationData, b"x");
                &length
            };
            assert_eq!(core.check_write_error().as_ref(), Err(first));
            assert_eq!(core.send_application_data(b"y").as_ref(), Err(first));
            assert_eq!(core.send_close_notify().as_ref(), Err(first));
            assert_eq!(core.pending_output(), 0);
        }
    }

    /// Room under the key is asked for before room in the queue. TLS 1.2 has it the other
    /// way round.
    #[test]
    fn a_write_that_no_key_carries_is_refused_before_the_queue() {
        let mut core = application_core(&Secret::new(&[8; 32]));
        core.traffic.as_mut().unwrap().sent = MAX_SENT_KEY_UPDATES.max();
        core.set_write_seq_for_test(AeadAlg::Aes128Gcm.max_tls_write_records_per_key());
        core.io
            .outbuf
            .resize(crate::tls::limits::MAX_PENDING_OUTPUT, 0);
        assert_eq!(core.send_application_data(b"x"), Err(FULL));
        core.set_write_seq_for_test(0);
        assert_eq!(
            core.send_application_data(b"x"),
            Err(Error::OutputBufferFull)
        );
    }

    fn crypter(secret: &Secret) -> RecordCrypter {
        RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, secret)
    }

    /// A client core whose read side is the handshake key under `secret`.
    fn handshake_reader(secret: &Secret) -> ConnectionCore {
        let mut core = ConnectionCore::new_client();
        core.install_handshake_read(HELLO, crypter(secret), None)
            .unwrap();
        core
    }

    /// A core in the application epoch, reading and writing under `secret`.
    fn application_core(secret: &Secret) -> ConnectionCore {
        let mut core = handshake_reader(secret);
        core.set_write(crypter(secret));
        let suite = crate::tls::crypto::lookup_suite(crate::tls::codec::CipherSuite(0x1301))
            .expect("TLS_AES_128_GCM_SHA256");
        core.install_application(
            crypter(secret),
            None,
            TrafficSecrets::new(suite, secret.clone(), secret.clone()),
        )
        .unwrap();
        core
    }

    #[test]
    fn key_update_checks_the_peer_before_the_epoch() {
        use crate::tls::InternalFault as I;
        let mut core = ConnectionCore::new_client();
        let body = HandshakeMessage::KeyUpdate.field(HandshakeField::Body);
        assert_eq!(
            core.receive_key_update(&[]),
            Err(body.breaks(FormRule::Short))
        );
        assert_eq!(
            core.receive_key_update(&[2]),
            Err(ProtocolFault::UpdateRequest.into())
        );
        assert_eq!(
            core.receive_key_update(&[0]),
            Err(Error::Internal(I::MissingTrafficSecrets))
        );
        let mut core = application_core(&Secret::new(&[7; 32]));
        core.read = ReadEpoch::AwaitingHello;
        assert_eq!(
            core.receive_key_update(&[0]),
            Err(Error::Internal(I::MissingApplicationEpoch))
        );
        core.io.hs_pending.push(&[0]).unwrap();
        let behind = RecordRule::BehindMessage(HandshakeMessage::KeyUpdate);
        assert_eq!(core.receive_key_update(&[0]), Err(behind.into()));
    }

    /// RFC 8446 sections 5.1 and 5.2: the legacy record version does not affect
    /// negotiation, but the received header is the additional data.
    #[test]
    fn legacy_record_version_is_ignored_but_authenticated() {
        let mut core = ConnectionCore::new_client();
        core.read_tls(&[22, 3, 0, 0, 4, 1, 0, 0, 0]);
        assert!(matches!(
            core.next_message(),
            Ok(Some(Incoming::Handshake(_)))
        ));
        let secret = Secret::new(&[7; 32]);
        core.install_handshake_read(HELLO, crypter(&secret), None)
            .unwrap();
        let mut wire = crypter(&secret)
            .encrypt(ContentType::ApplicationData, b"test")
            .unwrap();
        wire[2] = 1;
        core.read_tls(&wire);
        assert!(matches!(core.next_message(), Err(Error::BadRecordMac)));
    }

    /// `append_handshake_bytes` (and the record path it shares with) caps the
    /// reassembly buffer at `MAX_HANDSHAKE_REASSEMBLY`. A peer dripping
    /// fragments without ever completing a message can't grow it past that
    /// ceiling.
    #[test]
    fn handshake_reassembly_bound_enforces_ceiling() {
        let mut core = ConnectionCore::new_client();
        // Plausible chunk size matching a TLS record payload (~16 KiB).
        let chunk = alloc::vec![0u8; 16 * 1024];
        let chunks_to_fill = MAX_HANDSHAKE_REASSEMBLY.max() / chunk.len();
        for _ in 0..chunks_to_fill {
            core.append_handshake_bytes(&chunk).unwrap();
        }
        // One more chunk pushes us past the cap.
        assert!(matches!(
            core.append_handshake_bytes(&chunk),
            Err(Error::Limit(TlsLimit::HandshakeReassembly))
        ));
    }

    /// `emit_handshake` handed the whole message to the record
    /// crypter, which refuses anything past 2¹⁴ bytes, so a long
    /// `Certificate` latched a failure and never went out. Every
    /// emit path now splits at the record cap - the protocol's 2¹⁴, or the
    /// peer's `record_size_limit` (minus the inner type byte) for protected
    /// records - while unprotected records honour only the protocol cap
    /// (RFC 8449 §4: "Unprotected messages are not subject to this limit").
    #[test]
    fn emit_paths_fragment_at_the_record_cap() {
        use crate::tls::codec::{ParsedRecord, read_record};

        fn records(wire: &[u8]) -> Vec<(ContentType, usize)> {
            let mut out = Vec::new();
            let mut off = 0;
            while off < wire.len() {
                let ParsedRecord {
                    content_type,
                    fragment,
                    len,
                    ..
                } = read_record(&wire[off..]).unwrap().expect("whole records");
                out.push((content_type, fragment.len()));
                off += len;
            }
            out
        }

        // Plaintext: a 40 000-byte handshake message spans three records of
        // at most 2^14 bytes, and the peer's limit does not apply.
        let mut core = ConnectionCore::new_client();
        core.set_peer_record_size_limit(crate::tls::RecordSizeLimit::new(64).unwrap());
        core.emit_handshake(&alloc::vec![0u8; 40_000]);
        assert!(core.check_write_error().is_ok());
        let recs = records(&core.write_tls());
        assert_eq!(
            recs,
            [
                (ContentType::Handshake, MAX_PLAINTEXT_FRAGMENT),
                (ContentType::Handshake, MAX_PLAINTEXT_FRAGMENT),
                (ContentType::Handshake, 40_000 - 2 * MAX_PLAINTEXT_FRAGMENT),
            ]
        );

        // Protected: the same message under a peer limit of 100 goes out in
        // records whose content is at most 99 bytes (+ type byte + tag).
        let secret = Secret::new(&[0x77u8; 32]);
        core.set_write(crypter(&secret));
        core.set_peer_record_size_limit(crate::tls::RecordSizeLimit::new(100).unwrap());
        core.emit_handshake(&alloc::vec![0u8; 1000]);
        assert!(core.check_write_error().is_ok());
        let recs = records(&core.write_tls());
        assert_eq!(recs.len(), 1000_usize.div_ceil(99));
        assert!(
            recs.iter()
                .all(|(ct, len)| *ct == ContentType::ApplicationData && *len <= 100 + AEAD_TAG_LEN)
        );

        // And without a peer limit the protocol cap applies to protected
        // records too: 2^14 + 1 bytes is two records, not a latched
        // failure.
        let mut core = application_core(&secret);
        core.send_application_data(&alloc::vec![0u8; MAX_PLAINTEXT_FRAGMENT + 1])
            .unwrap();
        let recs = records(&core.write_tls());
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].1, MAX_PLAINTEXT_FRAGMENT + 1 + AEAD_TAG_LEN);
        assert_eq!(recs[1].1, 1 + 1 + AEAD_TAG_LEN);
        // An empty application-data record (traffic-analysis padding) is
        // still one record, not zero.
        core.send_application_data(&[]).unwrap();
        assert_eq!(records(&core.write_tls()).len(), 1);
    }

    /// RFC 8446 §5.1's interleaving rule was not enforced - while a
    /// handshake message was only partly received, an alert or
    /// application-data record was dispatched normally. Any record other
    /// than the message's continuation is now `unexpected_message`, on the
    /// plaintext and the protected path alike; the continuation itself
    /// still reassembles.
    #[test]
    fn records_interleaved_into_a_partial_handshake_message_are_refused() {
        // A handshake header claiming a 32-byte body, split 4 + 10 | 22.
        let mut msg = alloc::vec![0x08, 0x00, 0x00, 32];
        msg.extend_from_slice(&[0xabu8; 32]);
        let (first, rest) = msg.split_at(14);

        fn plain(ct: ContentType, body: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            write_record(&mut out, ct, ProtocolVersion::TLSv1_2, body).unwrap();
            out
        }

        // Positive control: the continuation completes the message.
        let mut core = ConnectionCore::new_client();
        core.read_tls(&plain(ContentType::Handshake, first));
        core.read_tls(&plain(ContentType::Handshake, rest));
        assert!(matches!(core.next_message(), Ok(Some(Incoming::Handshake(m))) if m == msg));

        // Only completion spends the last slot, even across two records.
        let mut limited = ConnectionCore::new_client();
        for _ in 1..crate::tls::limits::MAX_QUIET_MESSAGES.max() {
            limited.io.budget.control().unwrap();
        }
        limited.read_tls(&plain(ContentType::Handshake, first));
        assert!(matches!(limited.next_message(), Ok(None)));
        limited.read_tls(&plain(ContentType::Handshake, rest));
        assert!(matches!(
            limited.next_message(),
            Ok(Some(Incoming::Handshake(_)))
        ));
        limited.read_tls(&plain(ContentType::Handshake, &msg));
        assert!(matches!(
            limited.next_message(),
            Err(Error::Limit(TlsLimit::QuietMessages))
        ));

        // Plaintext alert, or a middlebox CCS, between the fragments.
        for (ct, body) in [
            (ContentType::Alert, &[2u8, 40][..]),
            (ContentType::ChangeCipherSpec, &[1u8][..]),
        ] {
            let mut core = ConnectionCore::new_client();
            core.read_tls(&plain(ContentType::Handshake, first));
            core.read_tls(&plain(ct, body));
            core.read_tls(&plain(ContentType::Handshake, rest));
            breaks(&mut core, RecordRule::HandshakeInterrupted);
        }

        // Protected: inner application data or an alert between the
        // fragments, in the handshake and the application epoch.
        let secret = Secret::new(&[0x44u8; 32]);
        for application in [false, true] {
            for (ct, body) in [
                (ContentType::ApplicationData, &b"sneaky"[..]),
                (ContentType::ApplicationData, &b""[..]),
                (ContentType::Alert, &[1u8, 0][..]),
            ] {
                let mut peer = crypter(&secret);
                let mut core = if application {
                    application_core(&secret)
                } else {
                    handshake_reader(&secret)
                };
                core.read_tls(&peer.encrypt(ContentType::Handshake, first).unwrap());
                core.read_tls(&peer.encrypt(ct, body).unwrap());
                core.read_tls(&peer.encrypt(ContentType::Handshake, rest).unwrap());
                breaks(&mut core, RecordRule::HandshakeInterrupted);
                assert!(
                    core.take_received().is_empty(),
                    "interleaved application data must not be delivered"
                );
            }
        }

        // Protected positive control.
        let mut peer = crypter(&secret);
        let mut core = handshake_reader(&secret);
        core.read_tls(&peer.encrypt(ContentType::Handshake, first).unwrap());
        core.read_tls(&peer.encrypt(ContentType::Handshake, rest).unwrap());
        assert!(matches!(core.next_message(), Ok(Some(Incoming::Handshake(m))) if m == msg));
    }

    /// The write side silently dropped records once the per-key
    /// record-sequence cap was reached - `send_application_data`,
    /// `send_alert` and `send_close_notify` all became no-ops while still
    /// reporting success. The failure must latch and be observable.
    #[test]
    fn write_side_cap_latches_instead_of_silently_dropping() {
        let mut core = ConnectionCore::new_client();
        let secret = Secret::new(&[0x5au8; 32]);
        let mut c = crypter(&secret);
        // Park the counter one record below the cap: the first record still
        // goes out, the second cannot be protected.
        c.set_seq_for_test(AeadAlg::Aes128Gcm.max_tls_write_records_per_key() - 1);
        core.set_write(c);

        core.emit_record(ContentType::ApplicationData, b"last one through");
        assert!(core.check_write_error().is_ok());
        let queued = core.write_tls().len();
        assert!(queued > 0, "the first record must reach the wire");

        core.emit_record(
            ContentType::ApplicationData,
            b"this one cannot be protected",
        );
        assert!(
            matches!(core.check_write_error(), Err(FULL)),
            "a dropped record must surface, not be swallowed"
        );
        assert!(
            core.write_tls().is_empty(),
            "nothing was queued for the failed record"
        );
        // The latch is sticky: a close_notify after the cap is equally lost,
        // and the caller must keep seeing the error.
        assert_eq!(core.send_close_notify(), Err(FULL));
        assert!(!core.sent_close_notify());
        assert!(matches!(core.check_write_error(), Err(FULL)));
    }

    /// Rejected 0-RTT killed the connection. RFC 8446 §4.2.10 wants
    /// the undecryptable early-data records skipped, and - because
    /// `RecordCrypter::decrypt` used to consume a sequence number before the
    /// AEAD check - the skip must NOT advance the read sequence number, or
    /// the peer's real flight would never line up again.
    #[test]
    fn skip_early_data_discards_records_without_burning_read_sequence_numbers() {
        // Two independent keys: `real` is the handshake key both sides agree
        // on, `stale` stands in for the 0-RTT key the server never installed.
        let real_secret = Secret::new(&[0x11u8; 32]);
        let stale_secret = Secret::new(&[0x22u8; 32]);
        let mut peer_writer = crypter(&real_secret);

        // The skip window is armed in plaintext (on the ClientHello) and
        // carries into the handshake epoch.
        let mut core = ConnectionCore::new_server();
        core.hello_received();
        core.skip_rejected_early_data(64 * 1024);
        core.install_handshake_read(HELLO, crypter(&real_secret), None)
            .unwrap();

        // Three records the reader cannot decrypt (the "early data"), then a
        // genuine handshake record at read sequence number 0.
        let mut wire = Vec::new();
        let mut stale = crypter(&stale_secret);
        for _ in 0..3 {
            wire.extend_from_slice(
                &stale
                    .encrypt(ContentType::ApplicationData, b"0-RTT bytes")
                    .unwrap(),
            );
        }
        wire.extend_from_slice(
            &peer_writer
                .encrypt(ContentType::Handshake, &[20, 0, 0, 1, 0xaa])
                .unwrap(),
        );
        core.read_tls(&wire);

        assert!(matches!(
            core.next_message(),
            Ok(Some(Incoming::Handshake(m))) if m == [20, 0, 0, 1, 0xaa]
        ));
        assert!(
            !core.skipping_early_data(),
            "the first record that deprotects closes the skip window"
        );

        // With the window closed, a bad record is fatal again.
        let mut junk = Vec::new();
        junk.extend_from_slice(
            &stale
                .encrypt(ContentType::ApplicationData, b"late junk")
                .unwrap(),
        );
        core.read_tls(&junk);
        assert!(matches!(core.next_message(), Err(Error::BadRecordMac)));
    }

    /// A client sends its alert in plaintext as long as it has put no key to use, which
    /// ends with the first of its records that opens, whatever that was. A server has a
    /// key as soon as its ServerHello is out.
    #[test]
    fn a_server_takes_a_plaintext_alert_until_a_record_opens() {
        let secret = Secret::new(&[0x11; 32]);
        let plain = |body: &[u8]| {
            let mut out = Vec::new();
            write_record(&mut out, ContentType::Alert, ProtocolVersion::TLSv1_2, body).unwrap();
            out
        };
        let fatal = plain(&[2, 40]);
        let canceled = plain(&[1, 90]);
        let ccs = [20, 3, 3, 0, 1, 1];
        // Under a key that nobody here has.
        let early = crypter(&Secret::new(&[0x22; 32]))
            .encrypt(ContentType::ApplicationData, b"0-RTT bytes")
            .unwrap();
        let server = |skip: Option<usize>| {
            let mut core = ConnectionCore::new_server();
            core.hello_received();
            if let Some(budget) = skip {
                core.skip_rejected_early_data(budget);
            }
            core.install_handshake_read(HELLO, crypter(&secret), None)
                .unwrap();
            core
        };
        let hears = |core: &mut ConnectionCore, code: u8| {
            let heard = core.next_message();
            assert!(matches!(heard, Ok(Some(Incoming::Alert(a))) if a.description.as_u8() == code));
        };

        let mut core = server(None);
        core.read_tls(&[&ccs[..], &canceled, &ccs, &fatal].concat());
        hears(&mut core, 90);
        hears(&mut core, 40);

        let mut core = server(Some(2 * early.len()));
        core.read_tls(&[&early[..], &early, &fatal].concat());
        hears(&mut core, 40);
        // What did not open ends the connection first where it is not to be skipped.
        for (budget, expected) in [
            (None, Error::BadRecordMac),
            (
                Some(2 * early.len() - 1),
                Error::Limit(TlsLimit::EarlyDataSkip),
            ),
        ] {
            let mut core = server(budget);
            core.read_tls(&[&early[..], &early, &fatal].concat());
            assert_eq!(core.next_message().err(), Some(expected));
        }

        // Not one that can be read, but one that may be there.
        for (body, rule) in [
            (&[][..], RecordRule::AlertLength),
            (&[2], RecordRule::AlertLength),
            (&[2, 40, 2, 40], RecordRule::AlertLength),
            (&[7, 40], RecordRule::AlertLevel),
        ] {
            let mut core = server(None);
            core.read_tls(&plain(body));
            breaks(&mut core, rule);
        }

        // Neither a cancellation nor a message of the handshake moves the epoch on.
        for (content_type, body) in [
            (ContentType::Alert, &[1, 90][..]),
            (ContentType::Handshake, &[11, 0, 0, 0]),
        ] {
            for late in [&fatal, &canceled, &plain(&[])] {
                let mut core = server(None);
                core.read_tls(&crypter(&secret).encrypt(content_type, body).unwrap());
                assert!(matches!(core.next_message(), Ok(Some(_))));
                core.read_tls(late);
                breaks(&mut core, RecordRule::PlaintextAlert);
            }
        }

        // A client takes none from its server, though it has opened nothing yet.
        let mut core = handshake_reader(&secret);
        core.read_tls(&fatal);
        breaks(&mut core, RecordRule::PlaintextAlert);
        // The key of the application starts to count again, and that changes nothing.
        for role in [Role::Client, Role::Server] {
            let mut core = application_core(&secret);
            core.role = role;
            core.read_tls(&fatal);
            breaks(&mut core, RecordRule::PlaintextAlert);
        }
    }

    /// The skip budget is finite: past it a record that does not open is fatal again,
    /// so an attacker cannot make us burn unbounded work discarding records.
    /// A record costs its header too, so empty ones do not go on forever.
    #[test]
    fn skip_early_data_budget_is_bounded() {
        let mut core = ConnectionCore::new_server();
        core.hello_received();
        core.skip_rejected_early_data(64);
        core.install_handshake_read(HELLO, crypter(&Secret::new(&[0x11u8; 32])), None)
            .unwrap();
        let mut stale = crypter(&Secret::new(&[0x22u8; 32]));
        let mut wire = Vec::new();
        for _ in 0..4 {
            wire.extend_from_slice(
                &stale
                    .encrypt(ContentType::ApplicationData, b"0-RTT bytes")
                    .unwrap(),
            );
        }
        core.read_tls(&wire);
        assert!(matches!(
            core.next_message(),
            Err(Error::Limit(TlsLimit::EarlyDataSkip))
        ));

        // Shorter than a tag too: a suite of another server can have an
        // eight-byte one.
        for (keyed, len) in [(false, 0u8), (true, 0), (true, 10), (true, 17)] {
            let mut record = alloc::vec![23, 3, 3, 0, len];
            record.resize(RECORD_HEADER_LEN + usize::from(len), 0);
            let mut core = ConnectionCore::new_server();
            core.hello_received();
            core.skip_rejected_early_data(3 * record.len());
            if keyed {
                core.install_handshake_read(HELLO, crypter(&Secret::new(&[0x11u8; 32])), None)
                    .unwrap();
            }
            for _ in 0..3 {
                core.read_tls(&record);
                assert!(matches!(core.next_message(), Ok(None)), "{keyed}");
            }
            assert!(core.skipping_early_data(), "an empty window is one");
            core.read_tls(&record);
            let (limit, code) = if keyed {
                (TlsLimit::EarlyDataSkip, 20)
            } else {
                (TlsLimit::EarlyDataSkipAfterRetry, 10)
            };
            let error = core.next_message().err().unwrap();
            assert_eq!(error, Error::Limit(limit), "{len}");
            assert_eq!(error.alert().as_u8(), code);
            assert!(!core.skipping_early_data());
        }
    }

    /// After a HelloRetryRequest the client's early data ends where its second
    /// ClientHello begins, not where that is complete.
    #[test]
    fn the_second_hello_ends_the_early_data() {
        let early = [23, 3, 3, 0, 4, 1, 2, 3, 4];
        for whole in [false, true] {
            let mut core = ConnectionCore::new_server();
            core.hello_received();
            core.skip_rejected_early_data(1024);
            core.read_tls(&early);
            assert!(matches!(core.next_message(), Ok(None)));
            let hello = [22, 3, 3, 0, 5, 1, 0, 0, 1, 7];
            if whole {
                core.read_tls(&hello);
                assert!(matches!(
                    core.next_message(),
                    Ok(Some(Incoming::Handshake(_)))
                ));
            } else {
                core.read_tls(&[22, 3, 3, 0, 2, 1, 0]);
                assert!(matches!(core.next_message(), Ok(None)));
            }
            assert!(!core.skipping_early_data());
            core.read_tls(&early);
            breaks(&mut core, RecordRule::ApplicationDataWithoutKey);
        }
    }

    /// Application plaintext must not be buffered before the handshake
    /// completes: under mTLS a peer that has completed key exchange but not
    /// yet authenticated could otherwise deposit bytes an application reads
    /// off the error path. The handshake epoch refuses the record outright.
    #[test]
    fn application_data_is_not_buffered_before_the_handshake_completes() {
        let secret = Secret::new(&[0x33u8; 32]);
        let mut peer = crypter(&secret);
        let mut core = handshake_reader(&secret);
        core.read_tls(
            &peer
                .encrypt(ContentType::ApplicationData, b"unauthenticated")
                .unwrap(),
        );
        breaks(&mut core, RecordRule::EarlyApplicationData);
        assert!(
            core.take_received().is_empty(),
            "plaintext must not be readable before the handshake completes"
        );
    }

    /// RFC 8446 §5: no `change_cipher_spec` after the peer's verified
    /// Finished.
    #[test]
    fn ccs_after_peer_finished_is_unexpected() {
        let secret = Secret::new(&[0x55u8; 32]);
        let mut core = handshake_reader(&secret);
        let ccs = [20u8, 3, 3, 0, 1, 1];
        core.read_tls(&ccs);
        assert!(matches!(core.next_message(), Ok(None)));
        let mut core = application_core(&secret);
        core.read_tls(&ccs);
        breaks(&mut core, RecordRule::ChangeCipherSpecTurn);
    }

    /// A protected alert that is empty is told apart from one with a wrong length, and is
    /// `unexpected_message` (RFC 8446 §5.4). So is what may not be in a protected record at all.
    #[test]
    fn what_a_protected_record_may_not_have() {
        let secret = Secret::new(&[0x55u8; 32]);
        for (content_type, content, rule, code) in [
            (
                ContentType::Alert,
                &[][..],
                RecordRule::EmptyProtectedAlert,
                10,
            ),
            (ContentType::Alert, &[2], RecordRule::AlertLength, 50),
            (ContentType::Handshake, &[], RecordRule::EmptyHandshake, 10),
            (
                ContentType::ChangeCipherSpec,
                &[1],
                RecordRule::ProtectedChangeCipherSpec,
                10,
            ),
            (ContentType::Unknown(99), &[1], RecordRule::UnknownType, 10),
        ] {
            for mut core in [handshake_reader(&secret), application_core(&secret)] {
                core.read_tls(&crypter(&secret).encrypt(content_type, content).unwrap());
                let error = core.next_message().err().unwrap();
                assert_eq!(error, rule.into());
                assert_eq!(error.alert().as_u8(), code);
            }
        }
    }

    /// A `KeyUpdate` reply owed when our `close_notify` is queued is dropped
    /// with the write side: nothing follows our `close_notify`.
    #[test]
    fn key_update_reply_is_not_sent_after_close_notify() {
        let secret = Secret::new(&[0x99u8; 32]);
        let mut core = application_core(&secret);
        core.traffic.as_mut().unwrap().reply_pending = true;
        core.send_close_notify().unwrap();
        let queued = core.write_tls();
        core.discharge_key_update_reply().unwrap();
        assert!(core.write_tls().is_empty());
        assert!(!queued.is_empty());
        assert_eq!(core.traffic().unwrap().sent(), 0);
    }

    #[test]
    fn sealed_output_plans_multiple_updates_and_the_final_key() {
        let mut core = application_core(&Secret::new(&[16; 32]));
        let traffic = core.traffic.as_mut().unwrap();
        let interval = usize::try_from(KEY_UPDATE_SOFT_LIMIT).unwrap();
        let hard = usize::try_from(traffic.suite.aead.max_tls_write_records_per_key()).unwrap();
        let seq = KEY_UPDATE_SOFT_LIMIT - 1;
        traffic.sent = MAX_SENT_KEY_UPDATES.max() - 2;
        let count = 1 + interval + hard;
        let updates = traffic.updates_for_write(seq, count).unwrap();
        assert_eq!(updates.len(), 2);
        assert!(updates.eq([1, 1 + interval]));
        assert!(matches!(
            traffic.updates_for_write(seq, count + 1),
            Err(FULL)
        ));
        traffic.reply_pending = true;
        let updates = traffic.updates_for_write(seq, count - 1).unwrap();
        assert!(updates.eq([0, interval]));
        assert!(matches!(traffic.updates_for_write(seq, count), Err(FULL)));
    }

    #[test]
    fn sealed_output_includes_a_key_update_even_between_fragments() {
        use crate::tls::limits::MAX_PENDING_OUTPUT;
        for reply in [false, true] {
            let mut core = application_core(&Secret::new(&[17; 32]));
            core.set_peer_record_size_limit(crate::tls::RecordSizeLimit::new(64).unwrap());
            core.traffic.as_mut().unwrap().reply_pending = reply;
            let seq = if reply { 0 } else { KEY_UPDATE_SOFT_LIMIT - 1 };
            core.set_write_seq_for_test(seq);
            // Two records of 63 and 1 bytes, plus one five-byte KeyUpdate.
            let overhead = RECORD_HEADER_LEN + 1 + AEAD_TAG_LEN;
            let pending = MAX_PENDING_OUTPUT - (64 + KeyUpdate::ENCODED_LEN + 3 * overhead);
            core.io.outbuf.resize(pending, 0);
            assert_eq!(
                core.send_application_data(&[0; 65]),
                Err(Error::OutputBufferFull)
            );
            assert_eq!(core.pending_output(), pending);
            assert_eq!(core.write_seq(), Some(seq));
            assert_eq!(core.traffic().unwrap().sent(), 0);
            core.send_application_data(&[0; 64]).unwrap();
            assert_eq!(core.pending_output(), MAX_PENDING_OUTPUT);
            assert_eq!(core.traffic().unwrap().sent(), 1);
            assert_eq!(core.write_seq(), Some(if reply { 2 } else { 1 }));
        }
    }

    #[test]
    fn sealed_output_at_the_last_key_refuses_a_whole_write() {
        let mut core = application_core(&Secret::new(&[18; 32]));
        core.traffic.as_mut().unwrap().sent = MAX_SENT_KEY_UPDATES.max();
        let seq = AeadAlg::Aes128Gcm.max_tls_write_records_per_key() - 1;
        core.set_write_seq_for_test(seq);
        let data = alloc::vec![0; MAX_PLAINTEXT_FRAGMENT + 1];
        assert_eq!(core.send_application_data(&data), Err(FULL));
        assert_eq!(core.pending_output(), 0);
        assert_eq!(core.write_seq(), Some(seq));
        core.send_close_notify().unwrap();
        core.check_write_error().unwrap();
        assert!(!core.write_tls().is_empty());
    }

    /// RFC 9846 §4.7.3: a sender has 2^48-1 updates. With none left it cannot
    /// rekey, and passes over a request, but goes on sending.
    #[test]
    fn there_is_a_last_key_update() {
        let secret = Secret::new(&[0x9au8; 32]);
        let mut core = application_core(&secret);
        core.traffic.as_mut().unwrap().sent = MAX_SENT_KEY_UPDATES.max() - 1;
        core.request_key_update().unwrap();
        let spent = Err(Error::Limit(TlsLimit::SentKeyUpdates));
        assert_eq!(core.request_key_update(), spent);
        // Even a write that has failed before does not come first.
        core.write_error = Some(FULL);
        assert_eq!(core.request_key_update(), spent);
        core.write_error = None;
        assert_eq!(core.traffic().unwrap().sent(), MAX_SENT_KEY_UPDATES.max());
        core.write_tls();
        for _ in 0..2 {
            core.traffic.as_mut().unwrap().reply_pending = true;
            core.discharge_key_update_reply().unwrap();
            assert!(core.write_tls().is_empty());
            core.send_application_data(b"x").unwrap();
            assert!(!core.write_tls().is_empty());
        }
        // The key it is left with has its whole budget, and a write of several
        // records does not stop within it.
        core.set_write_seq_for_test(KEY_UPDATE_SOFT_LIMIT);
        let data = alloc::vec![7; 3 * MAX_PLAINTEXT_FRAGMENT];
        core.send_application_data(&data).unwrap();
        assert_eq!(core.write_seq(), Some(KEY_UPDATE_SOFT_LIMIT + 3));
    }

    /// An update split over two records is not the only one under the key it
    /// retires, so it extends no run. Whatever it asks for, the budget for messages
    /// without data ends a stream of them, and data begins that again. The
    /// answers to our own requests are not charged.
    #[test]
    fn split_key_updates_end_at_the_quiet_budget() {
        use crate::tls::limits::{MAX_CONSECUTIVE_KEY_UPDATES, MAX_QUIET_MESSAGES};

        struct Peer {
            secret: Secret,
            write: RecordCrypter,
        }
        impl Peer {
            fn update(&mut self, request_update: bool) -> Vec<u8> {
                let message = KeyUpdate { request_update }.encode();
                let (first, rest) = message.split_at(2);
                let mut wire = self.write.encrypt(ContentType::Handshake, first).unwrap();
                wire.extend(self.write.encrypt(ContentType::Handshake, rest).unwrap());
                self.secret = next_traffic_secret(HashAlg::Sha256, &self.secret);
                self.write = crypter(&self.secret);
                wire
            }
        }
        fn take(core: &mut ConnectionCore, wire: &[u8]) -> Result<(), Error> {
            core.read_tls(wire);
            match core.next_message()? {
                Some(Incoming::Handshake(message)) => core.receive_key_update(&message[4..]),
                _ => panic!("a whole update"),
            }
        }

        let secret = Secret::new(&[0x46u8; 32]);
        for request_update in [false, true] {
            let mut core = application_core(&secret);
            let mut peer = Peer {
                secret: secret.clone(),
                write: crypter(&secret),
            };
            for _ in 0..2 {
                for _ in 0..MAX_QUIET_MESSAGES.max() {
                    take(&mut core, &peer.update(request_update)).unwrap();
                }
                core.read_tls(
                    &peer
                        .write
                        .encrypt(ContentType::ApplicationData, b"x")
                        .unwrap(),
                );
                assert!(matches!(
                    core.next_message(),
                    Ok(Some(Incoming::ApplicationData))
                ));
            }
            for _ in 0..MAX_QUIET_MESSAGES.max() {
                take(&mut core, &peer.update(request_update)).unwrap();
            }
            core.traffic.as_mut().unwrap().asked = true;
            take(&mut core, &peer.update(false)).unwrap();
            assert!(
                core.traffic.as_ref().unwrap().consecutive <= MAX_CONSECUTIVE_KEY_UPDATES.max()
            );
            assert_eq!(
                take(&mut core, &peer.update(request_update)),
                Err(Error::Limit(TlsLimit::QuietMessages))
            );
        }

        let mut core = application_core(&secret);
        let mut peer = Peer {
            secret: secret.clone(),
            write: crypter(&secret),
        };
        for _ in 0..2 * MAX_QUIET_MESSAGES.max() {
            core.traffic.as_mut().unwrap().asked = true;
            take(&mut core, &peer.update(false)).unwrap();
        }
    }

    /// RFC 8446 §5.1: a plaintext record longer than 2^14 bytes is a
    /// `record_overflow` even though the record layer's framing allows the
    /// ciphertext ceiling of 2^14 + 256.
    #[test]
    fn oversized_plaintext_record_is_record_overflow() {
        let mut core = ConnectionCore::new_client();
        let mut wire = alloc::vec![22u8, 0x03, 0x03];
        let length = u16::try_from(MAX_PLAINTEXT_FRAGMENT + 1).unwrap();
        wire.extend_from_slice(&length.to_be_bytes());
        wire.extend(core::iter::repeat_n(0u8, MAX_PLAINTEXT_FRAGMENT + 1));
        core.read_tls(&wire);
        breaks(&mut core, RecordRule::PlaintextLength);
    }

    /// A single fragment claiming to be larger than the cap is rejected
    /// outright (we never start accumulating it).
    #[test]
    fn handshake_reassembly_bound_rejects_oversize_fragment() {
        let mut core = ConnectionCore::new_client();
        let too_big = alloc::vec![0u8; MAX_HANDSHAKE_REASSEMBLY.max() + 1];
        assert!(matches!(
            core.append_handshake_bytes(&too_big),
            Err(Error::Limit(TlsLimit::HandshakeReassembly))
        ));
    }
}
