//! The transport-agnostic ("sans-I/O") connection core shared by both roles.
//!
//! [`ConnectionCore`] owns the record layer (framing, optional AEAD
//! protection), the handshake-message reassembly buffer, the transcript hash,
//! and the inbound/outbound byte buffers. It never touches a socket: callers
//! feed it received bytes with [`read_tls`](ConnectionCore::read_tls) and drain
//! bytes to transmit with [`write_tls`](ConnectionCore::write_tls). The
//! role-specific state machines (client/server) drive it through [`drive13`]
//! and supply only their handshake-message handlers.

use super::super::codec::{
    AlertAction, InboundAlertPolicy, KeyUpdate, MAX_PLAINTEXT_FRAGMENT, ParsedRecord, fragments,
    read_record, write_record,
};
use super::super::crypto::{
    AEAD_TAG_LEN, KEY_UPDATE_SOFT_LIMIT, RecordCrypter, Secret, SuiteParams, Transcript,
    next_traffic_secret,
};
use crate::tls::{Alert, AlertDescription, ContentType, Error, ProtocolVersion};
use alloc::boxed::Box;
use alloc::vec::Vec;

pub(crate) use crate::tls::limits::MAX_HANDSHAKE_REASSEMBLY;
use crate::tls::limits::{
    MAX_CONSECUTIVE_KEY_UPDATES, MAX_EMPTY_RECORDS, MAX_PENDING_PLAINTEXT, MAX_QUIET_MESSAGES,
};

/// Bound consecutive empty records separately from the bytes awaiting
/// collection by the application. Reading must not reset the empty count.
/// The other quiet-peer bounds, and how they relate, are in `tls::limits`.
#[derive(Default)]
pub(super) struct ReceiveBudget {
    empty: u8,
    quiet: u16,
}

impl ReceiveBudget {
    // Count messages, not fragments, so a fragmented certificate counts once.
    pub(super) fn control(&mut self) -> Result<(), Error> {
        if self.quiet >= MAX_QUIET_MESSAGES {
            return Err(Error::PeerMisbehaved);
        }
        self.quiet += 1;
        Ok(())
    }
    pub(super) fn handshake_fragment(&mut self) {
        self.empty = 0;
    }

    pub(super) fn account(&mut self, pending: usize, incoming: usize) -> Result<(), Error> {
        if incoming == 0 {
            self.control()?;
            if self.empty >= MAX_EMPTY_RECORDS {
                return Err(Error::PeerMisbehaved);
            }
            self.empty += 1;
        } else {
            self.empty = 0;
            self.quiet = 0;
        }
        if pending.saturating_add(incoming) > MAX_PENDING_PLAINTEXT {
            return Err(Error::PlaintextBufferFull);
        }
        Ok(())
    }
}

/// The `server_name` extension's host name for a connection to
/// `server_name`, or `None` when the ClientHello must omit the extension.
///
/// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
/// HostName", so an IP-literal reference identity - still verified against
/// the certificate's iPAddress SAN entries - is never sent. An empty name
/// (no identity, verification off) is omitted as well.
pub(crate) fn sni_host_name(server_name: &str) -> Option<&str> {
    (!server_name.is_empty() && !crate::tls::pki::is_ip_literal(server_name)).then_some(server_name)
}

/// Moves every byte of `from` to the end of `out` and returns how many.
/// Both keep their allocations: into an empty `out` the two buffers trade
/// places, so the engine's buffer and the caller's alternate and neither is
/// freed or allocated again; otherwise the bytes are copied.
pub(crate) fn drain_into(from: &mut Vec<u8>, out: &mut Vec<u8>) -> usize {
    let n = from.len();
    if out.is_empty() {
        core::mem::swap(from, out);
    } else {
        out.extend_from_slice(from);
    }
    from.clear();
    n
}

/// A decoded inbound message handed to the state machine.
pub(crate) enum Incoming {
    /// A complete handshake message, including its 4-byte header.
    Handshake(Vec<u8>),
    /// Application data arrived and is buffered for the reader (or, under
    /// accepted 0-RTT, quarantined as early data). The read epoch already
    /// decided it was allowed; see [`ReadEpoch`].
    ApplicationData,
    /// An alert from the peer.
    Alert(Alert),
}

/// The byte side of the record layer, the same for every engine: received
/// bytes not yet parsed, bytes queued for the wire, handshake bytes waiting
/// for the rest of their message, decrypted application data waiting for the
/// application, and the quiet-peer budget. [`ConnectionCore`] (TLS 1.3) and
/// `Records12` (TLS 1.2) each own one and differ only in how a record is
/// protected and what a record type means.
#[derive(Default)]
pub(crate) struct RecordBuffers {
    pub(super) inbuf: Vec<u8>,
    /// Read cursor into `inbuf`: the bytes before it are consumed records.
    /// Records are parsed (and decrypted in place) at the cursor and the
    /// consumed prefix is dropped by [`Self::compact`], so a burst of
    /// records costs one memmove rather than one per record.
    pub(super) in_off: usize,
    pub(super) outbuf: Vec<u8>,
    /// Reassembly buffer for handshake-message bytes spanning records.
    pub(super) hs_pending: HandshakeReassembly,
    /// Decrypted application data awaiting the application.
    pub(super) app_in: Vec<u8>,
    pub(super) budget: ReceiveBudget,
}

impl RecordBuffers {
    /// Appends received bytes behind the unread ones.
    pub(super) fn feed(&mut self, bytes: &[u8]) {
        self.inbuf.extend_from_slice(bytes);
    }

    /// Drops the consumed prefix of `inbuf`.
    pub(super) fn compact(&mut self) {
        if self.in_off > 0 {
            self.inbuf.drain(..self.in_off);
            self.in_off = 0;
        }
    }

    /// Drops every received byte not yet handed to the state machine.
    pub(super) fn discard_input(&mut self) {
        self.inbuf.clear();
        self.in_off = 0;
        self.hs_pending.clear();
    }

    pub(super) fn write_tls(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outbuf)
    }

    pub(super) fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.outbuf, out)
    }

    pub(super) fn wants_write(&self) -> bool {
        !self.outbuf.is_empty()
    }

    pub(super) fn pending_output(&self) -> usize {
        self.outbuf.len()
    }

    pub(super) fn take_received(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.app_in)
    }

    pub(super) fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.app_in, out)
    }

    /// Nothing half-read, half-written or undelivered.
    pub(super) fn is_drained(&self) -> bool {
        self.in_off == self.inbuf.len()
            && self.hs_pending.is_empty()
            && self.outbuf.is_empty()
            && self.app_in.is_empty()
    }
}

/// Which key opens the peer's records, and so what those records may carry.
///
/// Every receive rule of TLS 1.3 is a function of this one state: the RFC
/// 8446 §5 middlebox `change_cipher_spec` window, whether decrypted
/// application plaintext may reach the application (only once the peer is
/// authenticated), whether it is replayable 0-RTT to quarantine, the RFC 8446
/// §4.2.10 budget for skipping rejected early data, and the RFC 8449 limit we
/// enforce on inbound records. The engines move it forward with the
/// `ConnectionCore` transitions as the handshake selects keys and limits.
enum ReadEpoch {
    /// A server before the first ClientHello: plaintext, and a
    /// `change_cipher_spec` "before the first ClientHello message" is an
    /// unexpected record (RFC 8446 §5).
    AwaitingHello,
    /// Plaintext after a hello was sent or received. `skip` is armed by a
    /// server that answered a 0-RTT ClientHello with HelloRetryRequest or
    /// declined its early data: those records are discarded within the
    /// budget (RFC 8446 §4.2.10), and the budget carries into the handshake
    /// epoch without being replenished.
    Plaintext { skip: Option<usize> },
    /// The server accepted 0-RTT: records open under
    /// `client_early_traffic_secret`, their plaintext is quarantined from
    /// the 1-RTT stream and debited from `remaining` (`max_early_data_size`).
    /// `inbound_limit` belongs to the ticket. `EndOfEarlyData` installs
    /// both the staged client handshake key and its new limit from `next`.
    EarlyData {
        crypter: RecordCrypter,
        remaining: u32,
        inbound_limit: Option<u16>,
        next: Option<Box<(RecordCrypter, Option<u16>)>>,
    },
    /// The peer's handshake traffic key. Application data is refused: the
    /// peer is not authenticated. `peer_finished` is set once its Finished
    /// was verified, after which no `change_cipher_spec` may arrive.
    Handshake {
        crypter: RecordCrypter,
        skip: Option<usize>,
        peer_finished: bool,
        inbound_limit: Option<u16>,
        // The client learns the result only inside EncryptedExtensions.
        // Cover every record used to reassemble it, including padding.
        largest: usize,
    },
    /// The peer's application traffic key, stepped by each `KeyUpdate`.
    /// `inbound_limit` is the `record_size_limit` we advertised and the peer
    /// acknowledged: the largest `TLSInnerPlaintext` (content + type byte +
    /// padding) a record may carry. It survives `KeyUpdate`.
    Application {
        crypter: RecordCrypter,
        inbound_limit: Option<u16>,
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
            Self::EarlyData { inbound_limit, .. } | Self::Application { inbound_limit, .. } => {
                *inbound_limit
            }
            Self::AwaitingHello | Self::Plaintext { .. } => return Err(Error::InappropriateState),
        };
        if limit.is_some_and(|limit| len > usize::from(limit)) {
            return Err(Error::RecordOverflow);
        }
        Ok(())
    }

    fn crypter(&self) -> Option<&RecordCrypter> {
        match self {
            ReadEpoch::AwaitingHello | ReadEpoch::Plaintext { .. } => None,
            ReadEpoch::EarlyData { crypter, .. }
            | ReadEpoch::Handshake { crypter, .. }
            | ReadEpoch::Application { crypter, .. } => Some(crypter),
        }
    }

    fn crypter_mut(&mut self) -> Option<&mut RecordCrypter> {
        match self {
            ReadEpoch::AwaitingHello | ReadEpoch::Plaintext { .. } => None,
            ReadEpoch::EarlyData { crypter, .. }
            | ReadEpoch::Handshake { crypter, .. }
            | ReadEpoch::Application { crypter, .. } => Some(crypter),
        }
    }

    /// RFC 8446 §5: a `change_cipher_spec` record may arrive "at any time
    /// after the first ClientHello message has been sent or received and
    /// before the peer's Finished message has been received".
    fn ccs_allowed(&self) -> bool {
        matches!(
            self,
            ReadEpoch::Plaintext { .. }
                | ReadEpoch::EarlyData { .. }
                | ReadEpoch::Handshake {
                    peer_finished: false,
                    ..
                }
        )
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
    /// Length of the current run of back-to-back `KeyUpdate`s from the
    /// peer (see `MAX_CONSECUTIVE_KEY_UPDATES`); reset by any other record
    /// under the key an update retires.
    consecutive: u32,
    /// `KeyUpdate`s received from / sent to the peer.
    received: u32,
    sent: u32,
    /// RFC 8446 §4.6.3: the peer sent `KeyUpdate(update_requested)` and we
    /// owe it a `KeyUpdate` of our own "prior to sending [our] next
    /// Application Data record". The obligation is discharged once -
    /// however many requests arrived - at the end of the processing drain
    /// or before the next application record. Replying per request let a
    /// peer interleaving `[empty application_data, KeyUpdate(update_requested)]`
    /// (which keeps resetting the flood guard) make us rotate our write key
    /// and queue one outbound record per inbound request, growing the output
    /// buffer without bound while it never reads. Cleared, and never set
    /// again, once our `close_notify` is queued: a closed write side sends
    /// nothing more.
    reply_pending: bool,
}

impl TrafficSecrets {
    pub(crate) fn new(suite: SuiteParams, read: Secret, write: Secret) -> Self {
        TrafficSecrets {
            suite,
            read,
            write,
            consecutive: 0,
            received: 0,
            sent: 0,
            reply_pending: false,
        }
    }

    /// The secrets and counters an exported session carried
    /// (`crate::tls::handover`).
    pub(crate) fn resumed(
        suite: SuiteParams,
        read: Secret,
        write: Secret,
        received: u32,
        sent: u32,
        consecutive: u32,
    ) -> Self {
        TrafficSecrets {
            received,
            sent,
            consecutive,
            ..Self::new(suite, read, write)
        }
    }

    pub(crate) fn read_secret(&self) -> &Secret {
        &self.read
    }

    pub(crate) fn write_secret(&self) -> &Secret {
        &self.write
    }

    pub(crate) fn received(&self) -> u32 {
        self.received
    }

    pub(crate) fn sent(&self) -> u32 {
        self.sent
    }

    pub(crate) fn consecutive(&self) -> u32 {
        self.consecutive
    }
}

/// The shared record-layer / transcript / buffering core.
pub(crate) struct ConnectionCore {
    pub(super) io: RecordBuffers,
    /// Decrypted 0-RTT early data awaiting the application, kept strictly
    /// separate from `app_in`: early data is replayable by an active
    /// attacker (RFC 8446 §8 / appendix E.5), so applications must be able
    /// to quarantine it. Filled only in [`ReadEpoch::EarlyData`].
    early_in: Vec<u8>,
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
    peer_record_size_limit: Option<u16>,
    /// Sticky write-side failure. `emit_record` cannot return a `Result`
    /// (`send_alert` / `send_close_notify` / `emit_handshake` are infallible
    /// by construction), so a record we failed to protect - in practice
    /// `TooManyRecords` once the per-key sequence cap is hit - latches here
    /// and the engines surface it instead of silently transmitting nothing.
    write_error: Option<Error>,
}

impl ConnectionCore {
    /// A client core: its ClientHello is the first thing it sends, so it
    /// reads plaintext with the middlebox window open.
    pub(crate) fn new_client() -> Self {
        Self::with_read(ReadEpoch::Plaintext { skip: None })
    }

    /// A server core, waiting for the first ClientHello.
    pub(crate) fn new_server() -> Self {
        Self::with_read(ReadEpoch::AwaitingHello)
    }

    fn with_read(read: ReadEpoch) -> Self {
        ConnectionCore {
            io: RecordBuffers::default(),
            early_in: Vec::new(),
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

    /// Whether the record layer is at a clean boundary for an established-
    /// state export (`crate::tls::handover`): the application epoch with
    /// both directions keyed, nothing half-read, half-written or
    /// undelivered, neither side closed, and no deferred obligation (a
    /// `KeyUpdate` reply, a latched write error).
    pub(crate) fn is_quiescent(&self) -> bool {
        matches!(self.read, ReadEpoch::Application { .. })
            && self.write.is_some()
            && self.io.is_drained()
            && self.early_in.is_empty()
            && !self.sent_close_notify
            && !self.received_close_notify
            && self.traffic.as_ref().is_some_and(|t| !t.reply_pending)
            && self.write_error.is_none()
    }

    /// `(read_seq, write_seq)`: the next record's sequence number under each
    /// installed key, or `None` while either direction is unkeyed.
    pub(crate) fn record_seqs(&self) -> Option<(u64, u64)> {
        Some((self.read.crypter()?.seq(), self.write.as_ref()?.seq()))
    }

    /// The current handshake's RFC 8449 limits (peer, local). While
    /// reading 0-RTT the local limit belongs to the staged handshake key.
    pub(crate) fn record_size_limits(&self) -> (Option<u16>, Option<u16>) {
        let inbound = match &self.read {
            ReadEpoch::EarlyData { next, .. } => next.as_ref().and_then(|key| key.1),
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
    /// middlebox window is open. A second hello (after HelloRetryRequest)
    /// changes nothing.
    pub(crate) fn hello_received(&mut self) {
        if matches!(self.read, ReadEpoch::AwaitingHello) {
            self.read = ReadEpoch::Plaintext { skip: None };
        }
    }

    /// Arms the RFC 8446 §4.2.10 "skip rejected early data" mode with a
    /// ciphertext-byte budget: records that fail to deprotect are discarded
    /// instead of killing the connection until either one deprotects
    /// (the client's real flight under the handshake key) or the budget runs
    /// out. Without this a server that declines a 0-RTT offer would hard-fail
    /// every intended 1-RTT fallback.
    pub(crate) fn skip_rejected_early_data(&mut self, budget: usize) {
        if let Some(skip) = self.read.skip_mut() {
            *skip = Some(budget);
        }
    }

    /// The server accepted 0-RTT: the peer's records now open under the
    /// early traffic key, and at most `max_early_data_size` bytes of
    /// plaintext may arrive under it (RFC 8446 §4.2.10).
    pub(crate) fn accept_early_data(
        &mut self,
        crypter: RecordCrypter,
        max_early_data_size: u32,
        inbound_limit: Option<u16>,
    ) -> Result<(), Error> {
        self.require_handshake_boundary()?;
        if !matches!(self.read, ReadEpoch::Plaintext { .. }) {
            return Err(Error::InappropriateState);
        }
        self.read = ReadEpoch::EarlyData {
            crypter,
            remaining: max_early_data_size,
            inbound_limit,
            next: None,
        };
        Ok(())
    }

    /// Installs the peer's handshake traffic key. Under accepted 0-RTT it
    /// waits for `EndOfEarlyData` ([`Self::end_early_data`]); otherwise it
    /// opens the next record, carrying any skip budget over.
    ///
    /// RFC 8446 §5.1: handshake messages MUST NOT span a key change, and an
    /// implementation that receives a key change with an unfinished (or
    /// unconsumed) handshake fragment MUST abort with `unexpected_message`.
    /// See [`Self::require_handshake_boundary`].
    pub(crate) fn install_handshake_read(
        &mut self,
        crypter: RecordCrypter,
        inbound_limit: Option<u16>,
    ) -> Result<(), Error> {
        match &mut self.read {
            ReadEpoch::EarlyData {
                next: next @ None, ..
            } => {
                *next = Some(Box::new((crypter, inbound_limit)));
                Ok(())
            }
            ReadEpoch::Plaintext { skip } => {
                let skip = *skip;
                self.require_handshake_boundary()?;
                self.read = ReadEpoch::Handshake {
                    crypter,
                    skip,
                    peer_finished: false,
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
    pub(super) fn confirm_record_limit(&mut self, limit: u16) -> Result<(), Error> {
        let ReadEpoch::Handshake {
            largest,
            inbound_limit,
            ..
        } = &mut self.read
        else {
            return Err(Error::InappropriateState);
        };
        if *largest > usize::from(limit) {
            return Err(Error::RecordOverflow);
        }
        *inbound_limit = Some(limit);
        Ok(())
    }

    /// Whether the peer's records open under the 0-RTT key, so the next
    /// handshake message must be `EndOfEarlyData`.
    pub(crate) fn in_early_data(&self) -> bool {
        matches!(self.read, ReadEpoch::EarlyData { .. })
    }

    /// `EndOfEarlyData` arrived (the caller checked its type and empty body):
    /// the 0-RTT window closes and the staged handshake key opens the
    /// client's next record.
    pub(crate) fn end_early_data(&mut self) -> Result<(), Error> {
        if !matches!(self.read, ReadEpoch::EarlyData { next: Some(_), .. }) {
            return Err(Error::UnexpectedMessage);
        }
        self.require_handshake_boundary()?;
        let ReadEpoch::EarlyData {
            next: Some(crypter),
            ..
        } = core::mem::replace(&mut self.read, ReadEpoch::Plaintext { skip: None })
        else {
            unreachable!("checked above");
        };
        let (crypter, inbound_limit) = *crypter;
        self.read = ReadEpoch::Handshake {
            crypter,
            largest: 0,
            inbound_limit,
            skip: None,
            peer_finished: false,
        };
        Ok(())
    }

    /// The peer's Finished was verified. RFC 8446 §5 ends the middlebox
    /// window here, and the next key change follows it, so the message must
    /// have ended its record (checked now, before any pause for an external
    /// signature).
    pub(crate) fn peer_finished(&mut self) -> Result<(), Error> {
        self.require_handshake_boundary()?;
        match &mut self.read {
            ReadEpoch::Handshake { peer_finished, .. } => {
                *peer_finished = true;
                Ok(())
            }
            _ => Err(Error::InappropriateState),
        }
    }

    /// Moves the read side to the application epoch: `read` opens the
    /// peer's next record, application plaintext is delivered from now on,
    /// `inbound_limit` (our negotiated RFC 8449 limit) is enforced, and
    /// `traffic` takes over `KeyUpdate`. The write key must already be the
    /// one `traffic.write` derives - the client installs it just before,
    /// the server at its own Finished - and is not reinstalled, so its
    /// sequence number carries on.
    pub(crate) fn install_application(
        &mut self,
        read: RecordCrypter,
        inbound_limit: Option<u16>,
        traffic: TrafficSecrets,
    ) -> Result<(), Error> {
        self.require_handshake_boundary()?;
        if self.write.is_none() {
            return Err(Error::InappropriateState);
        }
        self.read = ReadEpoch::Application {
            crypter: read,
            inbound_limit,
        };
        self.traffic = Some(traffic);
        Ok(())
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
    pub(crate) fn set_peer_record_size_limit(&mut self, limit: u16) {
        self.peer_record_size_limit = Some(limit);
    }

    /// Feeds received TLS bytes into the input buffer.
    pub(crate) fn read_tls(&mut self, bytes: &[u8]) {
        self.io.compact();
        self.io.feed(bytes);
    }

    /// Drops every received byte not yet handed to the state machine.
    /// RFC 8446 §6.1: "Any data received after a closure alert has been
    /// received MUST be ignored" - [`drive13`] calls this once the peer's
    /// `close_notify` has been processed, so records coalesced behind it
    /// (or fed later) are neither decrypted nor delivered.
    pub(crate) fn discard_input(&mut self) {
        self.io.discard_input();
    }

    /// Removes and returns all bytes queued for transmission.
    pub(crate) fn write_tls(&mut self) -> Vec<u8> {
        self.io.write_tls()
    }

    /// [`write_tls`](Self::write_tls) appending to `out`, by [`drain_into`].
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
    pub(super) fn require_handshake_boundary(&self) -> Result<(), Error> {
        if self.io.hs_pending.is_empty() {
            Ok(())
        } else {
            Err(Error::UnexpectedMessage)
        }
    }

    pub(crate) fn set_write(&mut self, crypter: RecordCrypter) {
        self.write = Some(crypter);
    }

    /// Drops the outbound record-protection keys, returning the write side
    /// to plaintext. Used by the client on HelloRetryRequest after a 0-RTT
    /// offer: the early-traffic write key installed at CH1 time must not
    /// protect CH2 (RFC 8446 §4.1.4 - CH2 is a plaintext handshake record),
    /// and no further early data may be sent (§4.2.10).
    pub(crate) fn clear_write(&mut self) {
        self.write = None;
    }

    /// Drains any received application plaintext. Never includes 0-RTT
    /// early data - that is quarantined in its own buffer (see
    /// [`Self::take_early_data`]).
    pub(crate) fn take_received(&mut self) -> Vec<u8> {
        self.io.take_received()
    }

    /// [`take_received`](Self::take_received) appending to `out`, by
    /// [`drain_into`].
    pub(crate) fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.io.take_received_into(out)
    }

    /// Drains any received (accepted) 0-RTT early-data plaintext. The bytes
    /// were protected under `client_early_traffic_secret` and are replayable
    /// by an active attacker; callers must treat them accordingly.
    pub(crate) fn take_early_data(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.early_in)
    }

    /// Updates the transcript with a handshake message and frames it for
    /// sending (encrypted if write keys are installed, else as plaintext).
    /// A message longer than one record's plaintext cap - a certificate
    /// chain of a few large certificates runs past 2¹⁴ bytes - spans as
    /// many records as it takes (RFC 8446 §5.1); the peer reassembles.
    ///
    /// Once the transcript is sealed (see `Transcript::seal`, called at the
    /// `Connected` transition) the update is a no-op: post-handshake messages
    /// - `KeyUpdate`, `NewSessionTicket` - are not part of any transcript
    ///   hash this code computes, and appending them would let a peer grow our
    ///   heap without bound, five bytes per `KeyUpdate`, for the life of the
    ///   connection.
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

    /// Sends 0-RTT application data under the early write key. Data longer
    /// than one record's plaintext cap spans several records.
    pub(crate) fn send_early_data(&mut self, data: &[u8], ticket_limit: Option<u16>) {
        for fragment in fragments(data, Self::protected_cap(ticket_limit)) {
            self.emit_one_record(ContentType::ApplicationData, fragment);
        }
    }

    /// Sends application data under the application write key, one record
    /// per fragment of the peer's limit (or the protocol's 2¹⁴). Before each
    /// record the `KeyUpdate` this side owes, or the automatic one the
    /// per-key budget calls for, goes out first, so one large write never
    /// overshoots the rekey point. `InappropriateState` once our
    /// `close_notify` is queued (RFC 8446 §6.1) or before the application
    /// keys exist; `Err(TooManyRecords)` if a record could not be protected
    /// - the bytes were NOT transmitted.
    pub(crate) fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.sent_close_notify || self.traffic.is_none() {
            return Err(Error::InappropriateState);
        }
        self.check_write_error()?;
        for fragment in fragments(data, self.outbound_fragment_cap()) {
            self.before_application_record()?;
            self.emit_one_record(ContentType::ApplicationData, fragment);
            self.check_write_error()?;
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

    /// The `KeyUpdate` that must precede the next application record: the
    /// reply owed to the peer's request (it rotates the write key, so the
    /// soft-limit check is moot), or the automatic one once the per-key
    /// record budget is nearly spent.
    fn before_application_record(&mut self) -> Result<(), Error> {
        let Some(traffic) = self.traffic.as_mut() else {
            return Ok(());
        };
        if core::mem::take(&mut traffic.reply_pending) {
            return self.emit_key_update(false);
        }
        if self
            .write_seq()
            .is_some_and(|seq| seq >= KEY_UPDATE_SOFT_LIMIT)
        {
            self.emit_key_update(false)?;
        }
        Ok(())
    }

    /// Answers, with one `KeyUpdate`, every request of the drain that just
    /// ended.
    fn discharge_key_update_reply(&mut self) -> Result<(), Error> {
        let owed = self
            .traffic
            .as_mut()
            .is_some_and(|traffic| core::mem::take(&mut traffic.reply_pending));
        if owed {
            self.emit_key_update(false)
        } else {
            Ok(())
        }
    }

    /// Sends `KeyUpdate(update_requested)`: our write key rolls forward now,
    /// the peer's when it answers. `InappropriateState` before the
    /// application keys exist or once our `close_notify` is queued.
    pub(crate) fn request_key_update(&mut self) -> Result<(), Error> {
        if self.sent_close_notify || self.traffic.is_none() {
            return Err(Error::InappropriateState);
        }
        self.emit_key_update(true)
    }

    /// Test hook: a `KeyUpdate` with none of the sender-side checks, to
    /// exercise the peer's handling of one it must ignore.
    #[cfg(test)]
    pub(crate) fn emit_key_update_for_test(&mut self) -> Result<(), Error> {
        self.emit_key_update(true)
    }

    /// Emits a `KeyUpdate` under the *current* write key, then steps the
    /// write side (RFC 8446 §4.6.3: "after sending a KeyUpdate, the sender
    /// SHALL send all its traffic using the next generation of keys"). The
    /// new key is installed only once the message is queued.
    fn emit_key_update(&mut self, request_peer_update: bool) -> Result<(), Error> {
        if self.traffic.is_none() {
            return Err(Error::InappropriateState);
        }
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
        traffic.sent = traffic.sent.saturating_add(1);
        Ok(())
    }

    /// Processes the peer's `KeyUpdate` (post-handshake only): steps its
    /// traffic secret and the read key, and, when it asked for one, owes it
    /// a `KeyUpdate` of ours.
    ///
    /// Flood-guarded by `MAX_CONSECUTIVE_KEY_UPDATES`: each inbound
    /// `KeyUpdate(update_requested)` costs us two HKDF-Expand-Label pairs,
    /// an AEAD key schedule and an outbound record, and a peer that never
    /// reads can stream them back to back. A `KeyUpdate` that was the only
    /// record under the key it retires extends the run; any other traffic
    /// under that key resets it. Past the limit the connection is failed as
    /// `PeerMisbehaved`.
    pub(crate) fn receive_key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        let ku = KeyUpdate::decode(body)?;
        if ku.request_update {
            self.io.budget.control()?;
        }
        let under_retired_key = self.read.crypter().map_or(0, RecordCrypter::seq);
        let traffic = self.traffic.as_mut().ok_or(Error::IllegalParameter)?;
        if under_retired_key > 1 {
            traffic.consecutive = 0;
        }
        traffic.consecutive = traffic.consecutive.saturating_add(1);
        if traffic.consecutive > MAX_CONSECUTIVE_KEY_UPDATES {
            return Err(Error::PeerMisbehaved);
        }
        traffic.received = traffic.received.saturating_add(1);
        let next = next_traffic_secret(traffic.suite.hash, &traffic.read);
        let crypter = traffic.suite.crypter(&next);
        if !self.io.hs_pending.is_empty() {
            return Err(Error::UnexpectedMessage);
        }
        let ReadEpoch::Application { crypter: read, .. } = &mut self.read else {
            return Err(Error::UnexpectedMessage);
        };
        *read = crypter;
        let traffic = self.traffic.as_mut().ok_or(Error::IllegalParameter)?;
        traffic.read = next;
        // Owe the peer our own KeyUpdate (not_requested - RFC 8446 §4.6.3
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
        Self::protected_cap(self.peer_record_size_limit.filter(|_| self.write.is_some()))
    }

    fn protected_cap(limit: Option<u16>) -> usize {
        match limit {
            Some(limit) => usize::from(limit)
                .saturating_sub(1)
                .clamp(1, MAX_PLAINTEXT_FRAGMENT),
            _ => MAX_PLAINTEXT_FRAGMENT,
        }
    }

    /// Returns whether the peer closed its write stream gracefully. The
    /// local write side stays open after a TLS 1.3 close_notify.
    pub(super) fn receive_alert(
        &mut self,
        alert: Alert,
        handshake_completed: bool,
    ) -> Result<bool, Error> {
        match InboundAlertPolicy::Tls13.classify(alert, handshake_completed) {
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
    pub(crate) fn send_close_notify(&mut self) {
        if !self.sent_close_notify {
            self.sent_close_notify = true;
            if let Some(traffic) = self.traffic.as_mut() {
                traffic.reply_pending = false;
            }
            let body = Alert::warning(AlertDescription::CloseNotify).encode();
            self.emit_record(ContentType::Alert, &body);
        }
    }

    /// True once [`Self::send_close_notify`] has queued our `close_notify`.
    /// RFC 8446 §6.1: "the sender MUST NOT send any more data" afterwards -
    /// application data, early data, a `KeyUpdate` and the rest of a
    /// handshake flight are all refused once this is set. Only the write
    /// side is closed; reading continues until the peer's own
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
    /// crypter would otherwise refuse anything past 2¹⁴ as `RecordOverflow`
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
                    // The only failures here are `TooManyRecords` (the
                    // per-key sequence cap - the engines pre-empt it with an
                    // automatic `KeyUpdate`, but a peer that never lets us
                    // rekey can still get here) and `RecordOverflow` (a
                    // caller bypassed `emit_record`'s fragmentation). The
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
                return Ok(Some(Incoming::Handshake(msg)));
            }

            let Some(ParsedRecord {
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
                return Err(Error::RecordOverflow);
            }
            let frag_start = self.io.in_off + 5;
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
                return Err(Error::UnexpectedMessage);
            }

            // The fragment is processed (and, if protected, decrypted) in
            // place. `inbuf` is moved out for the call so the record can be
            // borrowed mutably alongside `self`; nothing below reads it.
            let mut inbuf = core::mem::take(&mut self.io.inbuf);
            let mut header = [0; 5];
            header.copy_from_slice(&inbuf[frag_start - 5..frag_start]);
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

    /// Spends `len` bytes of the rejected-early-data skip budget on a
    /// record that could not be opened, or fails with `exhausted` once the
    /// budget cannot cover it. `Ok(false)` when no skip window is open.
    fn skip_record(&mut self, len: usize, exhausted: Error) -> Result<bool, Error> {
        let Some(skip) = self.read.skip_mut() else {
            return Ok(false);
        };
        let Some(budget) = *skip else {
            return Ok(false);
        };
        match budget.checked_sub(len) {
            Some(rest) => {
                *skip = Some(rest);
                Ok(true)
            }
            None => {
                *skip = None;
                Err(exhausted)
            }
        }
    }

    /// Handles one record read by [`Self::next_message`]: `Ok(None)` when
    /// it yields no message and the next record should be read.
    fn process_record(
        &mut self,
        content_type: ContentType,
        header: &[u8; 5],
        fragment: &mut [u8],
    ) -> Result<Option<Incoming>, Error> {
        let keyed = self.read.crypter().is_some();
        match content_type {
            ContentType::ChangeCipherSpec => {
                // RFC 8446 §5: must be exactly `[0x01]`, and only inside
                // the middlebox-compat window. Reject anything else as
                // `unexpected_message`.
                self.io.budget.control()?;
                if !self.read.ccs_allowed() || *fragment != [0x01] {
                    return Err(Error::UnexpectedMessage);
                }
                return Ok(None);
            }
            ContentType::ApplicationData if keyed => {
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
                    // expects. Past the budget this really is a bad record.
                    Err(Error::BadRecordMac) => {
                        if !self.skip_record(fragment.len(), Error::BadRecordMac)? {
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
                // §4.2.10 / §4.1.4). They can never be deprotected - no
                // early-traffic key was ever installed - so discard them
                // against the same byte budget the post-CH2 skip uses;
                // exhausting it is a real protocol violation.
                if !self.skip_record(fragment.len(), Error::UnexpectedMessage)? {
                    return Err(Error::UnexpectedMessage);
                }
            }
            ContentType::Handshake => {
                // RFC 8446 §5: once read keys are installed, every
                // record except CCS (in the middlebox-compat window)
                // MUST be `application_data` (ciphertext). A plaintext
                // Handshake record at this point is an injection
                // attempt - refuse rather than feed it into the
                // reassembly buffer.
                if keyed {
                    return Err(Error::UnexpectedMessage);
                }
                // RFC 8446 §5.1: zero-length handshake fragments MUST
                // NOT be sent. Same treatment as the protected case in
                // `dispatch_inner` (§5.4): `unexpected_message`.
                if fragment.is_empty() {
                    return Err(Error::UnexpectedMessage);
                }
                self.append_handshake_bytes(fragment)?;
            }
            ContentType::Alert => {
                // Same rule as Handshake above: plaintext Alert after
                // read keys are active is forbidden (RFC 8446 §5).
                if keyed {
                    return Err(Error::UnexpectedMessage);
                }
                return Ok(Some(Incoming::Alert(Alert::decode(fragment)?)));
            }
            _ => return Err(Error::UnexpectedMessage),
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
            return Err(Error::UnexpectedMessage);
        }
        match inner_ct {
            ContentType::Handshake => {
                if content.is_empty() {
                    return Err(Error::UnexpectedMessage);
                }
                self.io.budget.handshake_fragment();
                self.append_handshake_bytes(content)?;
                Ok(None)
            }
            ContentType::ApplicationData => {
                let pending = self.io.app_in.len() + self.early_in.len();
                match &mut self.read {
                    // RFC 8446 §4.2.10: accepted 0-RTT is bounded by
                    // `max_early_data_size`, debited before the bytes are
                    // quarantined; going past it is `unexpected_message`.
                    ReadEpoch::EarlyData { remaining, .. } => {
                        self.io.budget.account(pending, content.len())?;
                        let consumed = u32::try_from(content.len())
                            .ok()
                            .filter(|n| *n <= *remaining)
                            .ok_or(Error::UnexpectedMessage)?;
                        *remaining -= consumed;
                        // Replayable 0-RTT bytes: quarantine away from
                        // `app_in` so `take_received` never mixes them with
                        // 1-RTT data.
                        self.early_in.extend_from_slice(content);
                    }
                    ReadEpoch::Application { .. } => {
                        self.io.budget.account(pending, content.len())?;
                        self.io.app_in.extend_from_slice(content);
                    }
                    // The handshake has not completed: the peer is not
                    // authenticated (under mTLS it may not have sent
                    // `Certificate`/`CertificateVerify` yet), so the
                    // plaintext is refused, never buffered - an
                    // application draining plaintext on the error path can
                    // never see these bytes.
                    _ => return Err(Error::UnexpectedMessage),
                }
                Ok(Some(Incoming::ApplicationData))
            }
            ContentType::Alert => {
                if content.is_empty() {
                    return Err(Error::UnexpectedMessage);
                }
                Ok(Some(Incoming::Alert(Alert::decode(content)?)))
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }

    /// Removes one complete handshake message (header + body) from the
    /// reassembly buffer, if present.
    fn pop_handshake(&mut self) -> Option<Vec<u8>> {
        self.io.hs_pending.pop()
    }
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
                // can never complete.
                if engine.core().sent_close_notify() && !engine.handshake_completed() {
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
            // A latched write-side failure (see
            // `ConnectionCore::check_write_error`) means a record we
            // believed we sent is not on the wire; surface it rather than
            // reporting a clean drain.
            Ok(None) => {
                if let Err(e) = engine.core().discharge_key_update_reply() {
                    fail13(engine, &e);
                    return Err(e);
                }
                return engine.core().check_write_error();
            }
            Err(e) => {
                fail13(engine, &e);
                return Err(e);
            }
        };
        let completed = engine.handshake_completed();
        match engine.core().receive_alert(alert, completed) {
            Ok(false) => {}
            Ok(true) => {
                if engine.core().sent_close_notify() {
                    engine.close(CloseReason::Graceful);
                }
                return Ok(());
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
}

/// Handshake-message bytes waiting, across records, for the rest of their
/// message. Every engine reassembles through this one type, TLS 1.2 and
/// TLS 1.3 alike, so the bound and the framing rule exist once.
#[derive(Default)]
pub(crate) struct HandshakeReassembly(Vec<u8>);

impl HandshakeReassembly {
    /// Appends handshake-message bytes, enforcing
    /// [`MAX_HANDSHAKE_REASSEMBLY`]. A peer that streams a giant length-claim
    /// or fragments without ever completing a message would otherwise grow
    /// the buffer without bound (up to ~16 MiB per connection before
    /// authentication); refuse with `RecordOverflow` instead.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.0.len().saturating_add(bytes.len()) > MAX_HANDSHAKE_REASSEMBLY {
            return Err(Error::RecordOverflow);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    /// Removes one complete handshake message (`4 + u24` length), if one is
    /// buffered. A length-claim beyond the cap is still read here, but it
    /// never completes: [`push`](Self::push) refuses the bytes first.
    pub(crate) fn pop(&mut self) -> Option<Vec<u8>> {
        let [_, a, b, c, ..] = self.0[..] else {
            return None;
        };
        let total = 4 + ((usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c));
        if self.0.len() < total {
            return None;
        }
        Some(self.0.drain(..total).collect())
    }

    /// Whether part of a message is waiting. Records of another content
    /// type, and a key change, must not interleave with one (RFC 8446
    /// §5.1, RFC 5246 §6.2.1).
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

/// What a (D)TLS 1.3 client takes from a `CertificateRequest` (RFC 8446
/// §4.3.2), as parsed by [`parse_certificate_request_13`].
pub(crate) struct CertificateRequest13 {
    /// The `signature_algorithms` the client's `CertificateVerify` scheme is
    /// chosen from (§4.4.3).
    pub(crate) signature_algorithms: Vec<super::super::codec::SignatureScheme>,
}

/// Parses a TLS 1.3 `CertificateRequest` body received during the
/// handshake (RFC 8446 §4.3.2).
///
/// `certificate_request_context` MUST be empty in handshake authentication
/// (a non-empty one belongs to post-handshake authentication, which no
/// client of this crate opts into via `post_handshake_auth`), and "the
/// signature_algorithms extension MUST be specified"; a missing list is
/// [`Error::MissingExtension`]. "There MUST NOT be more than one extension
/// of the same type" (§4.2): a duplicated `signature_algorithms` or
/// `compress_certificate` is [`Error::IllegalParameter`]. Other extensions
/// (`certificate_authorities`, `oid_filters`, ...) are advisory and skipped.
pub(crate) fn parse_certificate_request_13(body: &[u8]) -> Result<CertificateRequest13, Error> {
    use super::super::codec::{ExtensionType, ReadCursor, extension as ext};
    let mut c = ReadCursor::new(body);
    if !c.vec_u8()?.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let exts = c.vec_u16()?;
    c.expect_empty()?;
    let mut sig_algs = None;
    for (ty, body) in crate::tls::codec::parse_extensions(exts)? {
        if ty == ExtensionType::SIGNATURE_ALGORITHMS {
            sig_algs = Some(ext::parse_signature_algorithms(&body)?);
        } else if ty == ExtensionType::SIGNATURE_ALGORITHMS_CERT {
            ext::parse_signature_algorithms(&body)?;
        }
    }
    Ok(CertificateRequest13 {
        signature_algorithms: sig_algs.ok_or(Error::MissingExtension)?,
    })
}

/// RFC 7250 trust decision for a peer's raw public key, shared by every
/// engine that negotiates `RawPublicKey`: `spki` is the bare
/// `SubjectPublicKeyInfo` DER the peer put in its `Certificate`, `allowlist`
/// the operator-configured pins. A raw key has no chain to validate, so the
/// allowlist is the entire trust root:
///
/// * a non-empty allowlist must contain `spki` - checked in constant time
///   over every entry so the match position does not leak (lengths are
///   public), and enforced whether or not X.509 verification is on, since a
///   configured pin is the out-of-band authentication that
///   `verify_certificates(false)` defers to;
/// * an empty allowlist with verification on has nothing to establish trust
///   against, so the key is refused;
/// * an empty allowlist with verification off accepts the key unverified,
///   exactly as an X.509 leaf is accepted in that mode.
///
/// Errors with [`Error::BadCertificate`].
pub(crate) fn check_raw_public_key(
    verify_certificates: bool,
    allowlist: &[Vec<u8>],
    spki: &[u8],
) -> Result<(), Error> {
    use crate::ct::ConstantTimeEq;
    if allowlist.is_empty() {
        return if verify_certificates {
            Err(Error::BadCertificate)
        } else {
            Ok(())
        };
    }
    let mut matched = crate::ct::Choice::from(0u8);
    for accepted in allowlist {
        if accepted.len() == spki.len() {
            matched |= accepted.as_slice().ct_eq(spki);
        }
    }
    if bool::from(matched) {
        Ok(())
    } else {
        Err(Error::BadCertificate)
    }
}

/// Runs the caller's [`CertificateVerifier`](crate::tls::CertificateVerifier)
/// (when one is installed) on the peer's X.509 `chain`; a rejection becomes
/// [`Error::CertificateRejected`], which the engines answer with the alert
/// the verifier chose unless it is a closure code (see `Error::alert`).
/// `verified` says whether the built-in chain
/// verification ran (and passed) before this call. `verification_time` is
/// the time the engine resolved with `pki::verification_time`.
pub(crate) fn run_certificate_verifier(
    verifier: &Option<alloc::sync::Arc<dyn crate::tls::CertificateVerifier>>,
    chain: &[Vec<u8>],
    server_name: Option<&str>,
    verified: bool,
    peer_is_server: bool,
    ocsp_response: Option<&[u8]>,
    verification_time: Option<&crate::x509::Time>,
) -> Result<(), Error> {
    let Some(verifier) = verifier else {
        return Ok(());
    };
    verifier.check(&crate::tls::PeerCertificates {
        chain,
        server_name,
        verified,
        peer_is_server,
        ocsp_response,
        verification_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::crypto::{AeadAlg, HashAlg};

    fn crypter(secret: &Secret) -> RecordCrypter {
        RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, secret)
    }

    /// A client core whose read side is the handshake key under `secret`.
    fn handshake_reader(secret: &Secret) -> ConnectionCore {
        let mut core = ConnectionCore::new_client();
        core.install_handshake_read(crypter(secret), None).unwrap();
        core
    }

    /// A core in the application epoch, reading and writing under `secret`.
    fn application_core(secret: &Secret) -> ConnectionCore {
        let mut core = ConnectionCore::new_client();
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
        core.install_handshake_read(crypter(&secret), None).unwrap();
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
    /// ceiling - the bounded extend returns `RecordOverflow`.
    #[test]
    fn handshake_reassembly_bound_enforces_ceiling() {
        let mut core = ConnectionCore::new_client();
        // Plausible chunk size matching a TLS record payload (~16 KiB).
        let chunk = alloc::vec![0u8; 16 * 1024];
        let chunks_to_fill = MAX_HANDSHAKE_REASSEMBLY / chunk.len();
        for _ in 0..chunks_to_fill {
            core.append_handshake_bytes(&chunk).unwrap();
        }
        // One more chunk pushes us past the cap → RecordOverflow.
        assert!(matches!(
            core.append_handshake_bytes(&chunk),
            Err(Error::RecordOverflow)
        ));
    }

    /// Finding: `emit_handshake` handed the whole message to the record
    /// crypter, which refuses anything past 2¹⁴ bytes, so a long
    /// `Certificate` latched `RecordOverflow` and never went out. Every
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
        core.set_peer_record_size_limit(64);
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
        core.set_peer_record_size_limit(100);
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
        // `RecordOverflow`.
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

    /// Finding: RFC 8446 §5.1's interleaving rule was not enforced - while a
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

        // Plaintext alert, or a middlebox CCS, between the fragments.
        for (ct, body) in [
            (ContentType::Alert, &[2u8, 40][..]),
            (ContentType::ChangeCipherSpec, &[1u8][..]),
        ] {
            let mut core = ConnectionCore::new_client();
            core.read_tls(&plain(ContentType::Handshake, first));
            core.read_tls(&plain(ct, body));
            core.read_tls(&plain(ContentType::Handshake, rest));
            assert!(
                matches!(core.next_message(), Err(Error::UnexpectedMessage)),
                "{ct:?} interleaved into a handshake message must be refused"
            );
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
                assert!(
                    matches!(core.next_message(), Err(Error::UnexpectedMessage)),
                    "protected {ct:?} interleaved into a handshake message must be refused"
                );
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

    /// Finding: the write side silently dropped records once the per-key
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

        core.send_early_data(b"last one through", None);
        assert!(core.check_write_error().is_ok());
        let queued = core.write_tls().len();
        assert!(queued > 0, "the first record must reach the wire");

        core.send_early_data(b"this one cannot be protected", None);
        assert!(
            matches!(core.check_write_error(), Err(Error::TooManyRecords)),
            "a dropped record must surface, not be swallowed"
        );
        assert!(
            core.write_tls().is_empty(),
            "nothing was queued for the failed record"
        );
        // The latch is sticky: a close_notify after the cap is equally lost,
        // and the caller must keep seeing the error.
        core.send_close_notify();
        assert!(matches!(
            core.check_write_error(),
            Err(Error::TooManyRecords)
        ));
    }

    /// Finding: rejected 0-RTT killed the connection. RFC 8446 §4.2.10 wants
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
        core.install_handshake_read(crypter(&real_secret), None)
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

    /// The skip budget is finite: past it a `bad_record_mac` is fatal again,
    /// so an attacker cannot make us burn unbounded work discarding records.
    #[test]
    fn skip_early_data_budget_is_bounded() {
        let mut core = ConnectionCore::new_server();
        core.hello_received();
        core.skip_rejected_early_data(64);
        core.install_handshake_read(crypter(&Secret::new(&[0x11u8; 32])), None)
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
        assert!(matches!(core.next_message(), Err(Error::BadRecordMac)));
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
        assert!(matches!(core.next_message(), Err(Error::UnexpectedMessage)));
        assert!(
            core.take_received().is_empty(),
            "plaintext must not be readable before the handshake completes"
        );
    }

    /// RFC 8446 §4.2.10: accepted 0-RTT plaintext is debited from
    /// `max_early_data_size` before it is quarantined, so the record that
    /// overshoots is refused and never reaches the early-data buffer.
    #[test]
    fn early_data_budget_is_debited_before_quarantine() {
        let secret = Secret::new(&[0x66u8; 32]);
        let mut peer = crypter(&secret);
        let mut core = ConnectionCore::new_server();
        core.hello_received();
        core.accept_early_data(crypter(&secret), 10, None).unwrap();
        core.read_tls(
            &peer
                .encrypt(ContentType::ApplicationData, b"0123456")
                .unwrap(),
        );
        assert!(matches!(
            core.next_message(),
            Ok(Some(Incoming::ApplicationData))
        ));
        core.read_tls(&peer.encrypt(ContentType::ApplicationData, b"7890").unwrap());
        assert!(matches!(core.next_message(), Err(Error::UnexpectedMessage)));
        assert_eq!(core.take_early_data(), b"0123456");
        assert!(core.take_received().is_empty());
    }

    /// RFC 8446 §5: no `change_cipher_spec` after the peer's verified
    /// Finished - also while the engine waits for its own external
    /// signature, before the application keys are in.
    #[test]
    fn ccs_after_peer_finished_is_unexpected() {
        let secret = Secret::new(&[0x55u8; 32]);
        let mut core = handshake_reader(&secret);
        let ccs = [20u8, 3, 3, 0, 1, 1];
        core.read_tls(&ccs);
        assert!(matches!(core.next_message(), Ok(None)));
        core.peer_finished().unwrap();
        core.read_tls(&ccs);
        assert!(matches!(core.next_message(), Err(Error::UnexpectedMessage)));
    }

    /// A `KeyUpdate` reply owed when our `close_notify` is queued is dropped
    /// with the write side: nothing follows our `close_notify`.
    #[test]
    fn key_update_reply_is_not_sent_after_close_notify() {
        let secret = Secret::new(&[0x99u8; 32]);
        let mut core = application_core(&secret);
        core.traffic.as_mut().unwrap().reply_pending = true;
        core.send_close_notify();
        let queued = core.write_tls();
        core.discharge_key_update_reply().unwrap();
        assert!(core.write_tls().is_empty());
        assert!(!queued.is_empty());
        assert_eq!(core.traffic().unwrap().sent(), 0);
    }

    /// RFC 8446 §5.1: a plaintext record longer than 2^14 bytes is a
    /// `record_overflow` even though the record layer's framing allows the
    /// ciphertext ceiling of 2^14 + 256.
    #[test]
    fn oversized_plaintext_record_is_record_overflow() {
        let mut core = ConnectionCore::new_client();
        let mut wire = alloc::vec![22u8, 0x03, 0x03];
        wire.extend_from_slice(&((1u16 << 14) + 1).to_be_bytes());
        wire.extend(core::iter::repeat_n(0u8, MAX_PLAINTEXT_FRAGMENT + 1));
        core.read_tls(&wire);
        assert!(matches!(core.next_message(), Err(Error::RecordOverflow)));
    }

    /// A single fragment claiming to be larger than the cap is rejected
    /// outright (we never start accumulating it).
    #[test]
    fn handshake_reassembly_bound_rejects_oversize_fragment() {
        let mut core = ConnectionCore::new_client();
        let too_big = alloc::vec![0u8; MAX_HANDSHAKE_REASSEMBLY + 1];
        assert!(matches!(
            core.append_handshake_bytes(&too_big),
            Err(Error::RecordOverflow)
        ));
    }
}
