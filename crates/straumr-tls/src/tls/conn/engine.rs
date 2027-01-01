//! The engine that all four handshakes run in: the drain over the record layer, how a
//! connection ends, and what can be asked of it.
//!
//! What a version and a role have of their own is a [`Side`]: the configuration that stays for
//! the life of the connection, a record layer, and a handshake whose states each hold what they
//! need. A state is moved into the step that handles the next message, and the step gives back
//! the next state or an [`Established`] connection. So nothing outlives the state it was for,
//! and no step can find something missing that an earlier one should have left.

use super::completion::Established;
use super::input::{Branch, Inbound, Input, Received};
use super::records::{Incoming, RecordLayer, Writer};
use crate::signature_registry::SignatureScheme;
use crate::tls::InternalFault;
use crate::tls::codec::{AlertAction, ReceivePhase};
use crate::tls::{AlertDescription, CertificateMessageLimit, Error, SupportedCipherSuite};
use alloc::boxed::Box;

use alloc::vec::Vec;

/// What the peer and we have settled, from when each was. It is here to be told and for
/// nothing else: no step of a handshake reads it.
#[derive(Default)]
pub(crate) struct Observations {
    pub(crate) suite: Option<SupportedCipherSuite>,
    pub(crate) group: Option<crate::tls::NamedGroup>,
    pub(crate) alpn: Option<crate::tls::codec::extension::AlpnName>,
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
}

impl<S: Side> Engine<S> {
    pub(super) fn at(side: S, records: S::Records, state: S::State) -> Self {
        Self {
            side,
            records,
            observed: Observations::default(),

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
        if self.records.close_state().received {
            self.records.io_mut().discard_input();
            return Ok(());
        }
        if matches!(self.phase, Phase::Ended) {
            return Err(Error::InappropriateState);
        }
        let done = self.drain();
        // One compaction for a call, however it went, rather than one memmove for a record.
        if self.records.close_state().received {
            self.records.io_mut().discard_input();
        } else {
            self.records.io_mut().compact();
        }
        done
    }

    fn drain(&mut self) -> Result<(), Error> {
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
