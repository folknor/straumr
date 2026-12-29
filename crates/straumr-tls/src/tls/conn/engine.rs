//! The engine that all four handshakes run in: the drain over the record layer, how a
//! connection ends, and what can be asked of it.
//!
//! What a version and a role have of their own is a [`Side`]: the configuration that stays for
//! the life of the connection, a record layer, and a handshake whose states each hold what they
//! need. A state is moved into the step that handles the next message, and the step gives back
//! the next state or an [`Established`] connection. So nothing outlives the state it was for,
//! and no step can find something missing that an earlier one should have left.

use super::completion::Established;
use super::records::{HandshakeReassembly, RecordBuffers};
use crate::signature_registry::SignatureScheme;
use crate::tls::AlertOutcome;
use crate::tls::InternalFault;
use crate::tls::codec::{AlertAction, NamedGroup, read_handshake};
use crate::tls::crypto::Transcript;
use crate::tls::{
    AlertDescription, CertificateMessageLimit, Due, Error, HandshakeMessage, ProtocolFault,
    RetryRequest, SupportedCipherSuite,
};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// One decoded inbound message.
pub(crate) enum Incoming {
    /// A complete handshake message, including its 4-byte header.
    Handshake(Vec<u8>),
    /// The record layer applied an authenticated application key change.
    KeyUpdated,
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
    /// A handshake message can be right now. If not, one that has begun is refused at once and
    /// not when it is complete, which can be after it would have been right.
    pub(super) handshake: bool,
    /// The handshake is over, so a peer that closes ends its data and not the handshake.
    pub(super) complete: bool,
}

/// What an [`Engine`] needs of the record layer of its version.
pub(crate) trait RecordLayer {
    fn io(&self) -> &RecordBuffers;
    fn io_mut(&mut self) -> &mut RecordBuffers;
    /// The next message that the peer sent, or `None` if more bytes are needed. After the
    /// `close_notify` of the peer it is not asked again.
    fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error>;
    /// Whether the peer's Finished was verified and its records are under the key of the
    /// application, so that a handshake message of it is no longer about the handshake.
    fn reads_application(&self) -> bool;
    /// What is left to do when there is nothing more to read for now. Reports a record that
    /// could not be built.
    fn end_drain(&mut self) -> Result<(), Error>;
    /// A flight can advance only after queueing the complete handshake message.
    fn emit_handshake(&mut self, message: &[u8]) -> Result<(), Error>;
    fn check_write_error(&self) -> Result<(), Error> {
        self.io().output.check()
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error>;
    fn send_close_notify(&mut self) -> Result<(), Error>;
    /// Queues a fatal alert, unless we have said goodbye.
    fn send_alert(&mut self, description: AlertDescription) -> AlertOutcome;
    /// By which alert this version tells the peer of `error`.
    fn alert_for(error: &Error) -> AlertDescription;
    fn sent_close_notify(&self) -> bool;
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
    raw: &'a [u8],
}

impl<'a> Received<'a> {
    pub(super) fn read(raw: &'a [u8]) -> Result<Self, Error> {
        let (kind, body) = read_handshake(raw)?;
        if body.len() + crate::tls::codec::HANDSHAKE_HEADER_LEN != raw.len() {
            return Err(HandshakeMessage::of(kind)
                .field(crate::tls::HandshakeField::Body)
                .breaks(crate::tls::FormRule::Trailing));
        }
        Ok(Self { raw })
    }

    pub(super) fn kind(self) -> u8 {
        self.raw[0]
    }

    pub(super) fn body(self) -> &'a [u8] {
        &self.raw[crate::tls::codec::HANDSHAKE_HEADER_LEN..]
    }

    pub(super) fn raw(self) -> &'a [u8] {
        self.raw
    }

    pub(super) fn name(&self) -> HandshakeMessage {
        HandshakeMessage::of(self.kind())
    }

    pub(super) fn out_of_turn(&self, due: Due) -> Error {
        ProtocolFault::OutOfTurn(self.name(), due).into()
    }
}

/// Each turn determines both reassembly and the diagnostic on an unexpected message.
/// A signing client can hear post-handshake messages. A signing server cannot.
pub(crate) enum Input<'a> {
    Certificate(CertificateMessageLimit),
    CertificateAfterRequest(CertificateMessageLimit),
    CertificateOrRequest(CertificateMessageLimit),
    StatusOrKeyExchange,
    HelloDoneOrRequest,
    ClientSignature(&'a Unsigned),
    ServerSignature(&'a Unsigned),
    ClientHello,
    ServerHello,
    EncryptedExtensions,
    CertificateVerify,
    ServerKeyExchange,
    ServerHelloDone,
    ClientKeyExchange,
    Finished,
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
    pub(super) fn accept(self, message: Received<'_>) -> Result<(), Error> {
        use HandshakeMessage as M;
        let m = message.name();
        let (due, accepted) = match self {
            Self::ClientSignature(_) => return Err(Error::Internal(InternalFault::HandshakeState)),
            Self::ServerSignature(_) => return Err(ProtocolFault::BeforeServerFinished(m).into()),
            Self::CertificateOrRequest(_) => (
                Due::CertificateOrRequest,
                matches!(m, M::Certificate | M::CertificateRequest),
            ),
            Self::CertificateAfterRequest(_) | Self::ServerHelloDone
                if m == M::CertificateRequest =>
            {
                return Err(ProtocolFault::Repeated(m).into());
            }
            Self::Certificate(_) | Self::CertificateAfterRequest(_) => {
                (Due::Certificate, m == M::Certificate)
            }
            Self::StatusOrKeyExchange => (
                Due::StatusOrKeyExchange,
                matches!(m, M::CertificateStatus | M::ServerKeyExchange),
            ),
            Self::HelloDoneOrRequest => (
                Due::HelloDoneOrRequest,
                matches!(m, M::ServerHelloDone | M::CertificateRequest),
            ),
            Self::ClientHello => (Due::ClientHello, m == M::ClientHello),
            Self::ServerHello => (Due::ServerHello, m == M::ServerHello),
            Self::EncryptedExtensions => (Due::EncryptedExtensions, m == M::EncryptedExtensions),
            Self::CertificateVerify => (Due::CertificateVerify, m == M::CertificateVerify),
            Self::ServerKeyExchange => (Due::ServerKeyExchange, m == M::ServerKeyExchange),
            Self::ServerHelloDone => (Due::ServerHelloDone, m == M::ServerHelloDone),
            Self::ClientKeyExchange => (Due::ClientKeyExchange, m == M::ClientKeyExchange),
            Self::Finished => (Due::Finished, m == M::Finished),
        };
        if accepted {
            Ok(())
        } else {
            Err(message.out_of_turn(due))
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
    pub(crate) group: Option<NamedGroup>,
    pub(crate) alpn: Option<Vec<u8>>,
    /// The host name in the hello of a client.
    pub(crate) server_name: Option<String>,
    pub(crate) retry: Option<Retry>,
    /// Under which the signature of the peer was verified.
    pub(crate) peer_signature_scheme: Option<SignatureScheme>,
}

/// The HelloRetryRequest that there was.
#[derive(Clone, Copy)]
pub(crate) enum Retry {
    Sent,
    Received(RetryRequest),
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
    /// Another engine goes on from here.
    HandOff(S::Handoff),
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
    /// What an engine that takes over gets. `Infallible` if there is none.
    type Handoff;
    /// A client's connection can go back into a pool.
    #[cfg(feature = "ureq")]
    const IS_CLIENT: bool;

    fn input<'a>(&self, state: &'a Self::State) -> Input<'a>;
    fn on_message(cx: &mut Cx<'_, Self>, state: Self::State, message: Received<'_>) -> Step<Self>;
    /// A message behind the peer's Finished, wherever our own flight is.
    fn on_post_handshake(records: &mut Self::Records, message: Received<'_>) -> Result<(), Error>;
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
    HandedOff(S::Handoff),
    /// We said goodbye before the handshake was complete, and it never will be. What only
    /// served to complete it is gone. The keys of the record layer stay: that for the peer's
    /// records to hear how it ends, and ours because a record layer without one writes
    /// plaintext. A Certificate that was due then can still be on its way.
    Cancelled(Option<CertificateMessageLimit>),
    Established(Established, crate::tls::HandshakeInfo),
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
    pub(crate) alert_outcome: AlertOutcome,
    pub(super) phase: Phase<S>,
}

impl<S: Side> Engine<S> {
    pub(super) fn at(side: S, records: S::Records, state: S::State) -> Self {
        Self {
            side,
            records,
            observed: Observations::default(),
            alert_outcome: AlertOutcome::None,
            phase: Phase::Handshaking(Box::new(state)),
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
        match &self.phase {
            Phase::Established(_, info) => Some(*info),
            _ => None,
        }
    }
    pub(crate) fn established(&self) -> Option<&Established> {
        match &self.phase {
            Phase::Established(established, _) => Some(established),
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
        matches!(
            self.phase,
            Phase::Handshaking(_) | Phase::HandedOff(_) | Phase::Cancelled(_)
        )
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
            Error::Exporter(
                if matches!(self.phase, Phase::Handshaking(_) | Phase::HandedOff(_)) {
                    ExporterFault::Handshaking
                } else {
                    ExporterFault::Ended
                },
            )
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
        self.try_alert(description);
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
        while !matches!(self.phase, Phase::HandedOff(_)) {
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
                Incoming::KeyUpdated
                | Incoming::ApplicationData
                | Incoming::Alerts(AlertAction::Continue) => {}
                // An update requested just before it gets the same answer whether the records
                // arrived together or separately.
                Incoming::Alerts(AlertAction::Close) => {
                    return self.records.end_drain().map_err(|error| self.fail(error));
                }
                // An alert is not answered.
                Incoming::Alerts(AlertAction::Fatal(description)) => {
                    self.end();
                    return Err(Error::AlertReceived(description));
                }
            }
        }
        Ok(())
    }

    fn inbound(&self) -> Inbound {
        let state = self.state();
        Inbound {
            certificate: match &self.phase {
                Phase::Cancelled(due) => *due,
                _ => state.and_then(|state| self.side.input(state).limit()),
            },
            handshake: state
                .is_none_or(|s| !matches!(self.side.input(s), Input::ServerSignature(_))),
            complete: self.is_handshake_complete(),
        }
    }

    fn try_alert(&mut self, description: AlertDescription) {
        if self.alert_outcome == AlertOutcome::None {
            self.alert_outcome = self.records.send_alert(description);
        }
    }

    /// Attempts the fatal alert for `error` and ends the connection.
    fn fail(&mut self, error: Error) -> Error {
        self.try_alert(S::Records::alert_for(&error));
        self.end();
        error
    }

    /// Behind our goodbye a message of the handshake calls for a flight that cannot be sent any
    /// more, so it ends the connection. One behind the peer's Finished calls for none, and a
    /// KeyUpdate still has to be followed to read what the peer answers.
    fn on_handshake(&mut self, message: &[u8]) -> Result<(), Error> {
        let message = Received::read(message)?;
        if self.records.reads_application() {
            return S::on_post_handshake(&mut self.records, message);
        }
        self.step(|cx, state| S::on_message(cx, state, message))
    }

    fn step(
        &mut self,
        step: impl FnOnce(&mut Cx<'_, S>, S::State) -> Step<S>,
    ) -> Result<(), Error> {
        let state = match core::mem::replace(&mut self.phase, Phase::Ended) {
            Phase::Handshaking(state) => state,
            // A caller can close mid-handshake while a peer flight is still in transit.
            Phase::Cancelled(_) => return Err(Error::InappropriateState),
            _ => return Err(Error::Internal(InternalFault::HandshakeState)),
        };
        let mut cx = Cx {
            side: &mut self.side,
            records: &mut self.records,
            observed: &mut self.observed,
        };
        self.phase = match step(&mut cx, *state)? {
            Progress::Continue(state) => Phase::Handshaking(Box::new(state)),
            Progress::Complete(established) => {
                let seen = &self.observed;
                let group = seen
                    .group
                    .and_then(crate::tls::NamedGroup::from_wire)
                    .ok_or(Error::Internal(InternalFault::UnsupportedGroup))?;
                let suite = seen.suite.ok_or(InternalFault::MissingSuite)?;
                let info = crate::tls::HandshakeInfo::settled(
                    suite,
                    group,
                    seen.retry.is_some(),
                    seen.peer_signature_scheme,
                );
                Phase::Established(established, info)
            }
            Progress::HandOff(handoff) => Phase::HandedOff(handoff),
        };
        Ok(())
    }

    /// What another engine goes on with, once, if this one has come to that. This one can then
    /// do nothing but tell the peer that the other could not be made.
    pub(crate) fn take_handoff(&mut self) -> Option<S::Handoff> {
        match core::mem::replace(&mut self.phase, Phase::Ended) {
            Phase::HandedOff(handoff) => Some(handoff),
            phase => {
                self.phase = phase;
                None
            }
        }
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

/// Refuses a message that has begun where none can be, by its first byte.
pub(super) fn refuse_begun(waiting: &HandshakeReassembly) -> Result<(), Error> {
    match waiting.first_kind() {
        Some(kind) => {
            let begun = HandshakeMessage::of(kind);
            Err(ProtocolFault::BeforeServerFinished(begun).into())
        }
        None => Ok(()),
    }
}

#[cfg(test)]
mod hooks;
