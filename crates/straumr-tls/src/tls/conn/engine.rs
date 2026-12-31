//! The engine that all four handshakes run in: the drain over the record layer, how a
//! connection ends, and what can be asked of it.
//!
//! What a version and a role have of their own is a [`Side`]: the configuration that stays for
//! the life of the connection, a record layer, and a handshake whose states each hold what they
//! need. A state is moved into the step that handles the next message, and the step gives back
//! the next state or an [`Established`] connection. So nothing outlives the state it was for,
//! and no step can find something missing that an earlier one should have left.

use super::completion::Established;
use super::records::RecordBuffers;
use super::records::Writer;
use crate::signature_registry::SignatureScheme;
use crate::tls::InternalFault;
use crate::tls::codec::{AlertAction, ReceivePhase, read_handshake};
use crate::tls::crypto::Transcript;
use crate::tls::{
    AlertDescription, CertificateMessageLimit, Due, Error, HandshakeMessage, ProtocolFault,
    SupportedCipherSuite,
};
use alloc::boxed::Box;

use alloc::vec::Vec;

/// One decoded inbound message.
pub(crate) enum Incoming {
    /// A complete handshake message, including its 4-byte header.
    Handshake(Vec<u8>),
    /// A post-handshake message has been processed under the application keys.
    PostHandshake,
    /// Application data arrived and is buffered for the reader. The read
    /// epoch already decided it was allowed.
    ApplicationData,
    Alerts(AlertAction),
}

/// What the handshake says about the next records. The rest a record layer knows itself.
#[derive(Clone, Copy)]
pub(crate) struct Inbound {
    /// How long the peer's Certificate message may be, where one is due.
    pub(super) certificate: Option<CertificateMessageLimit>,
    pub(super) phase: ReceivePhase,
}

/// What an [`Engine`] needs of the record layer of its version.
pub(crate) trait RecordLayer: super::records::Writer {
    fn io(&self) -> &RecordBuffers;
    fn io_mut(&mut self) -> &mut RecordBuffers;
    /// The next message that the peer sent, or `None` if more bytes are needed. After the
    /// `close_notify` of the peer it is not asked again.
    fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error>;
    /// Whether the peer's Finished was verified and its records are under the key of the
    /// application, so that a handshake message of it is no longer about the handshake.
    fn reads_application(&self) -> bool;
    fn accounts_for_update(&self, _name: HandshakeMessage) -> bool {
        false
    }
    fn post_handshake(&mut self, message: Received<'_>) -> Result<(), Error>;

    /// Reassembly, admission while signing, and the transition to
    /// application traffic have the same order in both versions.
    fn take_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error> {
        at.admit_beginning(self.io().hs_pending.first_kind())?;
        let Some(raw) = self.io_mut().hs_pending.pop(at.certificate)? else {
            return Ok(None);
        };
        if self.reads_application() {
            let message = Received::read(&raw)?;
            if !self.accounts_for_update(message.name()) {
                self.io_mut().budget.control()?;
            }
            self.post_handshake(message)?;
            return Ok(Some(Incoming::PostHandshake));
        }
        self.io_mut().budget.control()?;
        Ok(Some(Incoming::Handshake(raw)))
    }
    /// What is left to do when there is nothing more to read for now. Reports a record that
    /// could not be built.
    fn end_drain(&mut self) -> Result<(), Error>;
    /// A flight can advance only after queueing the complete handshake message.
    fn emit_handshake(&mut self, message: &[u8]) -> Result<(), Error>;
    fn check_write_error(&self) -> Result<(), Error> {
        self.io().output.check()
    }
    fn application_writable(&self) -> Result<(), Error> {
        self.check_write_error()?;
        self.io().output.writable()?;
        if self.reply_required() {
            return Err(Error::InappropriateState);
        }
        Ok(())
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error>;
    const VERSION: crate::tls::ProtocolVersion;

    /// The peer has closed and we must close too. Closing is mutual in TLS 1.2.
    fn reply_required(&self) -> bool;
    /// A close before the handshake completes ends it with an error instead.
    fn received_close_notify(&self) -> bool;
    /// Both ends sent a `record_size_limit` (RFC 8449).
    fn record_size_limit_negotiated(&self) -> bool;
    fn key_updates(&self) -> KeyUpdates {
        KeyUpdates::default()
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    /// Asks for an update whether or not an earlier request was answered.
    #[cfg(test)]
    fn insist_on_key_update(&mut self) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    /// One record of application data, whatever the state is.
    #[cfg(test)]
    fn send_early(&mut self, data: &[u8]) -> Result<(), Error>;
}

/// How many `KeyUpdate`s there were. TLS 1.2 has none.
#[derive(Clone, Copy, Default)]
pub(crate) struct KeyUpdates {
    pub(crate) received: u64,
    pub(crate) sent: u64,
}

#[test]
fn received_covers_exactly_one_frame() {
    let pair = &[255, 0, 0, 1, 7, 20, 0, 0, 0];
    let first = Received::read(&pair[..5]).unwrap();
    assert_eq!(first.name(), HandshakeMessage::Unknown(255));
    assert_eq!(first.body(), &[7]);
    assert_eq!(first.raw(), &pair[..5]);
    assert!(Received::read(pair).is_err());
    assert!(Received::read(&pair[..4]).is_err());
}

/// A handshake message of the peer.
#[derive(Clone, Copy)]
pub(crate) struct Received<'a> {
    /// Exactly one framed message, including the bytes hashed by the transcript.
    name: HandshakeMessage,
    raw: &'a [u8],
}

impl<'a> Received<'a> {
    pub(super) fn read(raw: &'a [u8]) -> Result<Self, Error> {
        let (name, body) = read_handshake(raw)?;
        if body.len() + crate::tls::codec::HANDSHAKE_HEADER_LEN != raw.len() {
            return Err(name
                .field(crate::tls::HandshakeField::Body)
                .breaks(crate::tls::FormRule::Trailing));
        }
        Ok(Self { name, raw })
    }

    pub(super) fn body(self) -> &'a [u8] {
        &self.raw[crate::tls::codec::HANDSHAKE_HEADER_LEN..]
    }

    pub(super) fn raw(self) -> &'a [u8] {
        self.raw
    }

    pub(super) fn name(&self) -> HandshakeMessage {
        self.name
    }
}

/// Each turn determines both reassembly and the diagnostic on an unexpected message.
/// A signing client can hear post-handshake messages. A signing server cannot.
pub(crate) enum Input<'a> {
    Certificate(CertificateMessageLimit),
    CertificateAfterRequest(CertificateMessageLimit),
    CertificateOrRequest(CertificateMessageLimit),
    Message(Due),
    ClientSignature(&'a Unsigned),
    ServerSignature(&'a Unsigned),
}
impl<'a> Input<'a> {
    fn limit(&self) -> Option<CertificateMessageLimit> {
        match self {
            Self::Certificate(n)
            | Self::CertificateAfterRequest(n)
            | Self::CertificateOrRequest(n) => Some(*n),
            _ => None,
        }
    }
    fn unsigned(self) -> Option<&'a Unsigned> {
        match self {
            Self::ClientSignature(u) | Self::ServerSignature(u) => Some(u),
            _ => None,
        }
    }
    pub(super) fn accept(self, message: Received<'_>) -> Result<Branch, Error> {
        use HandshakeMessage as M;
        let m = message.name();
        let due = match self {
            Self::ServerSignature(_) | Self::ClientSignature(_) => {
                return Err(InternalFault::HandshakeState.into());
            }
            Self::CertificateAfterRequest(_) | Self::Message(Due::ServerHelloDone)
                if m == M::CertificateRequest =>
            {
                return Err(ProtocolFault::Repeated(m).into());
            }
            Self::Certificate(_) | Self::CertificateAfterRequest(_) => Due::Certificate,
            Self::CertificateOrRequest(_) => Due::CertificateOrRequest,
            Self::Message(due) => due,
        };
        due.accept(m)
    }
}

/// The optional message precedes the required one without displacing it.
#[derive(Clone, Copy)]
pub(crate) enum Branch {
    Required,
    Optional,
}

impl Due {
    pub(super) fn accept(self, m: HandshakeMessage) -> Result<Branch, Error> {
        use HandshakeMessage as M;
        let required = match self {
            Self::CertificateOrRequest | Self::HelloDoneOrRequest if m == M::CertificateRequest => {
                return Ok(Branch::Optional);
            }
            Self::StatusOrKeyExchange if m == M::CertificateStatus => return Ok(Branch::Optional),
            Self::CertificateOrRequest | Self::Certificate => M::Certificate,
            Self::StatusOrKeyExchange | Self::ServerKeyExchange => M::ServerKeyExchange,
            Self::HelloDoneOrRequest | Self::ServerHelloDone => M::ServerHelloDone,
            Self::ClientHello => M::ClientHello,
            Self::ServerHello => M::ServerHello,
            Self::EncryptedExtensions => M::EncryptedExtensions,
            Self::CertificateVerify => M::CertificateVerify,
            Self::ClientKeyExchange => M::ClientKeyExchange,
            Self::Finished => M::Finished,
        };
        if m == required {
            Ok(Branch::Required)
        } else {
            Err(ProtocolFault::OutOfTurn(m, self).into())
        }
    }
}

/// One of our messages that goes into the transcript and out.
pub(super) fn send(
    records: &mut impl RecordLayer,
    transcript: &mut Transcript,
    message: &[u8],
) -> Result<(), Error> {
    records.emit_handshake(message)?;
    transcript.update(message);
    Ok(())
}

/// What the peer and we have settled, from when each was. It is here to be told and for
/// nothing else: no step of a handshake reads it.
#[derive(Default)]
pub(crate) struct Observations {
    pub(crate) suite: Option<SupportedCipherSuite>,
    pub(crate) group: Option<crate::tls::NamedGroup>,
    pub(crate) alpn: Option<crate::tls::config::AlpnName>,
    /// The host name in the hello of a client.
    pub(crate) server_name: Option<crate::tls::OfferedName>,
    pub(crate) retried: bool,
    /// Under which the signature of the peer was verified.
    pub(crate) peer_signature_scheme: Option<SignatureScheme>,
}

/// What a step may use besides its state.
pub(crate) struct Cx<'a, S: Side> {
    pub(super) side: &'a mut S,
    pub(super) records: &'a mut S::Records,
    pub(super) observed: &'a mut Observations,
}

pub(crate) enum Progress<S: Side> {
    Continue(S::State),
    Complete(Established),
}

pub(crate) type Step<S> = Result<Progress<S>, Error>;

/// A signature that a handshake waits for.
pub(crate) struct Unsigned {
    pub(super) scheme: SignatureScheme,
    pub(super) content: Vec<u8>,
}

/// A role in a version. The value is what the engine keeps for its whole life. A step borrows
/// it, so nothing in it that the caller made is dropped in one.
pub(crate) trait Side: Sized {
    type Records: RecordLayer;
    /// Where the handshake is, with what it needs from there on.
    type State;
    /// A client's connection can go back into a pool.
    #[cfg(feature = "ureq")]
    const ROLE: crate::tls::Role;

    fn peer_alert(_state: &Self::State, alert: AlertDescription) -> Error {
        Error::AlertReceived(alert)
    }
    fn input<'a>(&self, state: &'a Self::State) -> Input<'a>;
    fn skip(_message: Received<'_>) -> Result<bool, Error> {
        Ok(false)
    }
    fn on_message(
        cx: &mut Cx<'_, Self>,
        state: Self::State,
        message: Received<'_>,
        branch: Branch,
    ) -> Step<Self>;
    /// Whether `state` could still derive application secrets.
    #[cfg(test)]
    fn holds_key_schedule(_state: &Self::State) -> bool {
        false
    }
    fn on_signature(_cx: &mut Cx<'_, Self>, _state: Self::State, _signature: &[u8]) -> Step<Self> {
        Err(Error::Internal(InternalFault::HandshakeState))
    }
}

/// How far a connection is.
pub(super) enum Phase<S: Side> {
    Handshaking(Box<S::State>),
    /// We said goodbye before the handshake was complete, and it never will be. What only
    /// served to complete it is gone. The keys of the record layer stay: that for the peer's
    /// records to hear how it ends, and ours because a record layer without one writes
    /// plaintext. A Certificate that was due then can still be on its way.
    Cancelled(Option<CertificateMessageLimit>),
    Established(Established),
    /// Over before the handshake was complete. This is also in place while a step runs, so it
    /// is what a step leaves behind that fails or panics. No operation that succeeds leaves it.
    /// The record layer is as it was and can still send the alert, which is all that this can
    /// do.
    Ended,
}

/// A TLS connection without a transport: feed it with [`read_tls`](Self::read_tls) and
/// [`process_new_packets`](Self::process_new_packets), and take what it wants to send.
pub(crate) struct Engine<S: Side> {
    pub(super) side: S,
    pub(super) records: S::Records,
    observed: Observations,

    pub(super) phase: Phase<S>,
    #[cfg(test)]
    fixture: Option<(crate::tls::Role, crate::tls::Versions, super::Opening)>,
}

impl<S: Side> Engine<S> {
    pub(super) fn at(side: S, records: S::Records, state: S::State) -> Self {
        Self {
            side,
            records,
            observed: Observations::default(),

            phase: Phase::Handshaking(Box::new(state)),
            #[cfg(test)]
            fixture: None,
        }
    }

    pub(crate) fn records(&self) -> &S::Records {
        &self.records
    }

    pub(crate) fn records_mut(&mut self) -> &mut S::Records {
        &mut self.records
    }

    pub(crate) fn observed(&self) -> &Observations {
        &self.observed
    }

    /// What a complete handshake led to, also when the connection has failed since.
    pub(crate) fn handshake_info(&self) -> Option<crate::tls::HandshakeInfo> {
        self.established().map(|established| established.info)
    }
    pub(crate) fn established(&self) -> Option<&Established> {
        match &self.phase {
            Phase::Established(established) => Some(established),
            _ => None,
        }
    }

    fn state(&self) -> Option<&S::State> {
        match &self.phase {
            Phase::Handshaking(state) => Some(state),
            _ => None,
        }
    }

    /// Whether the handshake is still in progress. After a goodbye of ours that is so until the
    /// peer has ended it.
    pub(crate) fn is_handshaking(&self) -> bool {
        matches!(self.phase, Phase::Handshaking(_) | Phase::Cancelled(_))
    }

    /// True once the handshake has actually completed (peer authenticated).
    /// Unlike `!is_handshaking()`, this stays `false` when the connection was
    /// closed - by an error or a peer alert - before completion.
    pub(crate) fn is_handshake_complete(&self) -> bool {
        self.established().is_some()
    }

    /// Feeds received TLS bytes.
    pub(crate) fn read_tls(&mut self, bytes: &[u8]) {
        self.records.io_mut().feed(bytes);
    }

    /// Moves received application plaintext to the end of `out` and returns how much. Into an
    /// empty `out` the buffers trade places.
    ///
    /// A server can send data right behind its Finished. It is kept back until
    /// the handshake has completed, for which a signature of ours can be missing.
    pub(crate) fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        if !self.is_handshake_complete() {
            return 0;
        }
        self.records.io_mut().take_received_into(out)
    }

    /// Sends application data, only valid once the handshake completes and until a goodbye:
    /// RFC 8446 §6.1 and RFC 5246 §7.2.1 forbid to send anything after our own. All or nothing
    /// of it is queued.
    pub(crate) fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if !self.is_handshake_complete() {
            return Err(Error::InappropriateState);
        }
        self.records.send_application_data(data)
    }

    /// Rolls our write key forward now, and asks the peer for the same unless an
    /// earlier request is unanswered.
    pub(crate) fn request_key_update(&mut self) -> Result<(), Error> {
        if !self.is_handshake_complete() {
            return Err(Error::InappropriateState);
        }
        self.records.request_key_update()
    }

    /// Keying material for the application (RFC 8446 §7.5, RFC 5705). There is none before the
    /// handshake is complete, although the secret can be there: that would be bound to a
    /// handshake that may still fail. The state comes before the arguments.
    pub(crate) fn tls_exporter(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        let established = self.established().ok_or_else(|| {
            use crate::tls::ExporterFault;
            Error::Exporter(if matches!(self.phase, Phase::Handshaking(_)) {
                ExporterFault::Handshaking
            } else {
                ExporterFault::Ended
            })
        })?;
        established.export(label, context, out)
    }

    /// Queues a `close_notify`, once. The read side stays open for what the peer still sends.
    pub(crate) fn send_close_notify(&mut self) -> Result<(), Error> {
        self.records
            .send_close_notify()
            .inspect_err(|_| self.end())?;
        // The rest of a flight could not follow it.
        if let Phase::Handshaking(state) = &self.phase {
            self.phase = Phase::Cancelled(self.side.input(state).limit());
        }
        Ok(())
    }

    /// Queues a fatal alert with `description` and ends the connection
    /// (see [`crate::tls::Connection::abort_with_alert`]).
    pub(crate) fn abort(&mut self, description: AlertDescription) {
        self.records.send_alert(description);
        self.end();
    }

    /// The secrets that a complete handshake left go with the engine, which a connection drops
    /// when it fails.
    fn end(&mut self) {
        if !self.is_handshake_complete() {
            self.phase = Phase::Ended;
        }
    }

    /// Processes all buffered records, advancing the handshake. On a protocol
    /// error it queues a fatal alert and returns the error.
    ///
    /// Once the peer's `close_notify` has been processed, everything received
    /// after it, coalesced behind it or fed later, is discarded unread (RFC 8446 §6.1: "Any
    /// data received after a closure alert has been received MUST be ignored").
    pub(crate) fn process_new_packets(&mut self) -> Result<(), Error> {
        if self.records.received_close_notify() {
            self.records.io_mut().discard_input();
            return Ok(());
        }
        if matches!(self.phase, Phase::Ended) {
            return Err(Error::InappropriateState);
        }
        let done = self.drain();
        // One compaction for a call, however it went, rather than one memmove for a record.
        if self.records.received_close_notify() {
            self.records.io_mut().discard_input();
        } else {
            self.records.io_mut().compact();
        }
        done
    }

    fn drain(&mut self) -> Result<(), Error> {
        #[cfg(test)]
        if !self.read_fixture()? {
            return Ok(());
        }
        loop {
            // Asked for each message, since the one before it can have changed the answer.
            let next = self.records.next_message(self.inbound());
            let Some(incoming) = next.map_err(|error| self.fail(error))? else {
                return self.records.end_drain().map_err(|error| self.fail(error));
            };
            match incoming {
                Incoming::Handshake(message) => {
                    let handled = self.on_handshake(&message);
                    handled.map_err(|error| self.fail(error))?;
                }
                Incoming::PostHandshake
                | Incoming::ApplicationData
                | Incoming::Alerts(AlertAction::Continue) => {}
                // An update requested just before it gets the same answer whether the records
                // arrived together or separately.
                Incoming::Alerts(AlertAction::Close) => {
                    return self.records.end_drain().map_err(|error| self.fail(error));
                }
                // An alert is not answered.
                Incoming::Alerts(AlertAction::Fatal(description)) => {
                    let error = self
                        .state()
                        .map_or(Error::AlertReceived(description), |state| {
                            S::peer_alert(state, description)
                        });
                    return Err(self.fail(error));
                }
            }
        }
    }

    fn inbound(&self) -> Inbound {
        let state = self.state();
        Inbound {
            certificate: match &self.phase {
                Phase::Cancelled(due) => *due,
                _ => state.and_then(|state| self.side.input(state).limit()),
            },
            phase: if self.is_handshake_complete() {
                ReceivePhase::Established
            } else if state.is_some_and(|s| matches!(self.side.input(s), Input::ServerSignature(_)))
            {
                ReceivePhase::SigningServer
            } else {
                ReceivePhase::Handshaking
            },
        }
    }

    /// Attempts the fatal alert for `error` and ends the connection.
    fn fail(&mut self, error: Error) -> Error {
        // Whoever gets it goes by its disposition, and this is the end of the connection.
        debug_assert_ne!(
            error.disposition(),
            crate::tls::Disposition::Unchanged,
            "{error:?} ends the connection"
        );
        if let Some(alert) = error.reply(S::Records::VERSION) {
            self.records.send_alert(alert);
        }
        self.end();
        error
    }

    /// Behind our goodbye a message of the handshake calls for a flight that cannot be sent any
    /// more, so it ends the connection. One behind the peer's Finished calls for none, and a
    /// KeyUpdate still has to be followed to read what the peer answers.
    fn on_handshake(&mut self, message: &[u8]) -> Result<(), Error> {
        let message = Received::read(message)?;
        self.step(|cx, state| {
            if S::skip(message)? {
                return Ok(Progress::Continue(state));
            }
            let branch = cx.side.input(&state).accept(message)?;
            S::on_message(cx, state, message, branch)
        })
    }

    fn step(
        &mut self,
        step: impl FnOnce(&mut Cx<'_, S>, S::State) -> Step<S>,
    ) -> Result<(), Error> {
        let state = match core::mem::replace(&mut self.phase, Phase::Ended) {
            Phase::Handshaking(state) => state,
            // A caller can close mid-handshake while a peer flight is still in transit.
            Phase::Cancelled(_) => return Err(Error::HandshakeCancelled),
            _ => return Err(Error::Internal(InternalFault::HandshakeState)),
        };
        let mut cx = Cx {
            side: &mut self.side,
            records: &mut self.records,
            observed: &mut self.observed,
        };
        self.phase = match step(&mut cx, *state)? {
            Progress::Continue(state) => Phase::Handshaking(Box::new(state)),
            Progress::Complete(established) => Phase::Established(established),
        };
        Ok(())
    }

    /// If a flight waits for an external signature, the scheme and the bytes to sign.
    pub(crate) fn pending_signature(&self) -> Option<(SignatureScheme, &[u8])> {
        let unsigned = self.side.input(self.state()?).unsigned()?;
        Some((unsigned.scheme, &unsigned.content))
    }

    /// The signature that the flight waits for. In any other state - notably after a fatal
    /// error, an alert or a goodbye - it is [`Error::InappropriateState`] and changes nothing.
    /// Any other error has consumed the flight, and the caller sends the alert.
    pub(crate) fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        if self
            .state()
            .and_then(|s| self.side.input(s).unsigned())
            .is_none()
        {
            return Err(Error::InappropriateState);
        }
        self.step(|cx, state| S::on_signature(cx, state, signature))
    }
}

impl Inbound {
    /// While the server signs, even a single byte of a new message is too early.
    fn admit_beginning(self, begun: Option<HandshakeMessage>) -> Result<(), Error> {
        if let (ReceivePhase::SigningServer, Some(kind)) = (self.phase, begun) {
            return Err(ProtocolFault::BeforeServerFinished(kind).into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod hooks;
