//! Whether a connection can still go on, which is the same as whether it has an engine.
//!
//! RFC 8446 §6 has both sides forget the secrets of a connection that failed. They are all
//! in the engine, so a failure takes from it what the caller may still ask for and drops
//! the rest. Nothing here knows what the secrets are, and none can be forgotten when an
//! engine gets another one.

use crate::tls::AlertOutcome;
use alloc::boxed::Box;

use alloc::vec::Vec;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use straumr_base::ambient::foreign;
use straumr_base::panics::{contain, run_both};
use straumr_base::wipe::Bytes;

use super::super::conn::{CloseState, drain_into};
use super::super::error::{AlertDescription, Error, InternalFault};
use super::super::identity::Broker;
use super::super::signer::{SignOp, SignProgress};
use super::engine::{EngineReport, Observed, Running, SessionEngine};
use super::{ConfigRng, Step};

/// The engine, and beside it what else is of the application or calls it. All of that runs, and is
/// let go of, in [`Session::transition`] or in the drop of the session, and nowhere else.
struct Live {
    engine: Running,
    op: Option<Box<dyn SignOp>>,
    broker: Broker,
    /// The signer borrows this. It outlives even the server handshake settings.
    entropy: ConfigRng,
}

impl Live {
    /// Starts an operation of the signer or goes on with it, and applies the signature.
    fn sign(&mut self) -> Result<Option<Step>, Error> {
        if self.op.is_none() {
            let Broker::Device(signer) = &self.broker else {
                return Err(InternalFault::SigningMode.into());
            };
            let (scheme, message) = self
                .engine
                .get()
                .pending_signature()
                .ok_or(InternalFault::HandshakeState)?;
            self.op = Some(signer.start_sign(scheme, message, &self.entropy)?);
        }
        let device = self.op.as_mut().ok_or(InternalFault::HandshakeState)?;
        match device.resume()? {
            SignProgress::Pending => Ok(Some(Step::WantSigner(device.readiness()))),
            SignProgress::Done(signature) => {
                self.engine.get_mut().provide_signature(&signature)?;
                Ok(None)
            }
        }
    }

    /// The operation goes before the signer that it may still ask to take down a prompt.
    /// Shared callbacks contain their own drops. A panic from the operation can still go
    /// on after all the remaining state has been released.
    fn let_go(self) {
        let Self {
            engine,
            op,
            broker,
            entropy,
        } = self;
        run_both(
            || drop(engine),
            || run_both(|| drop(op), || run_both(|| drop(broker), || drop(entropy))),
        );
    }
}

/// What a step leaves behind.
enum After<T> {
    /// The session goes on.
    Live(T),
    /// It has ended.
    Over(T),
}
impl<T> After<Result<T, Error>> {
    /// An error ends the session.
    fn of(done: Result<T, Error>) -> Self {
        if done.is_ok() {
            Self::Live(done)
        } else {
            Self::Over(done)
        }
    }
}

pub(super) struct Session {
    /// The opening or the engine it selected. Taken away for good once
    /// the connection has failed, was aborted or was given up.
    state: Option<Live>,
    /// Only the completion flag can be set while the engine is live.
    remains: Remains,
}

impl Session {
    pub(super) fn new(start: crate::tls::conn::Start, broker: Broker, entropy: ConfigRng) -> Self {
        Self {
            state: Some(Live {
                engine: Running::Opening(Box::new(start)),
                op: None,
                broker,
                entropy,
            }),
            remains: Remains::default(),
        }
    }

    pub(super) fn is_live(&self) -> bool {
        self.state.is_some()
    }

    /// The engine, for what only a connection that has not failed does.
    pub(super) fn live(&self) -> Result<&dyn SessionEngine, Error> {
        self.state
            .as_ref()
            .map(|live| live.engine.get())
            .ok_or(Error::InappropriateState)
    }

    /// Whether the caller has to supply the signature, which [`sign`](Self::sign) cannot do.
    pub(super) fn signs_by_hand(&self) -> bool {
        self.state
            .as_ref()
            .is_some_and(|live| live.broker.automatic().is_err())
    }

    /// What can be asked in every state.
    pub(super) fn seen(&self) -> &dyn Observed {
        match &self.state {
            Some(live) => live.engine.get(),
            None => &self.remains,
        }
    }

    pub(super) fn seen_mut(&mut self) -> &mut dyn Observed {
        match &mut self.state {
            Some(live) => live.engine.get_mut(),
            None => &mut self.remains,
        }
    }

    /// The only way to change a live session. `None` if it has ended.
    ///
    /// The signer, the verifier, the key log and the source of randomness of the application run in
    /// here, and its destructors. An engine has nothing to do with a transport, so none of that is a
    /// part of the read or write that drives it: it has none of the bounds of that call, and what
    /// it says of another stream is not taken for this one.
    ///
    /// The state is out of the session meanwhile. After a panic it is dropped and not left half way
    /// for whoever catches that, and only the fact that the handshake was complete before the step
    /// survives. What remains of a session that ends is in its place before the state is dropped, and so
    /// is the engine of one that goes on before its operation is. What an engine drops in the middle of
    /// a step is a part of the step, with its panic.
    fn transition<T>(&mut self, step: impl FnOnce(&mut Live) -> After<T>) -> Option<T> {
        if !self.is_live() {
            return None;
        }
        foreign(|| {
            let mut live = self.state.take()?;
            self.remains.complete = live.engine.get().is_handshake_complete();
            // panic: goes on, once the session is over.
            let done = catch_unwind(AssertUnwindSafe(|| match step(&mut live) {
                After::Live(done) => {
                    // Nobody needs an operation whose signature was given or withdrawn.
                    let pending = live.engine.get().pending_signature().is_some();
                    let retired = if pending { None } else { live.op.take() };
                    (done, Ok(retired))
                }
                After::Over(done) => (done, Err(Remains::of(live.engine.get_mut()))),
            }));
            match done {
                Ok((done, Ok(retired))) => {
                    self.state = Some(live);
                    drop(retired);
                    Some(done)
                }
                Ok((done, Err(remains))) => {
                    self.remains = remains;
                    live.let_go();
                    Some(done)
                }
                Err(panic) => {
                    contain(|| live.let_go());
                    // panic: goes on.
                    resume_unwind(panic)
                }
            }
        })
    }

    /// Does what cannot be resumed if it fails part way. An error ends the session.
    pub(super) fn advance<T>(
        &mut self,
        step: impl FnOnce(&mut Running) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.transition(|live| After::of(step(&mut live.engine)))
            .ok_or(Error::InappropriateState)?
    }

    /// A refusal before sealing preserves both the engine and any pending signer.
    /// Anything else, including a panic while sealing, consumes the engine.
    pub(super) fn write(
        &mut self,
        write: impl FnOnce(&mut dyn SessionEngine) -> Result<(), Error>,
    ) -> Result<(), Error> {
        use crate::tls::Disposition;
        self.transition(|live| {
            let engine = live.engine.get_mut();
            match write(engine) {
                Err(error) if error.disposition() != Disposition::Unchanged => {
                    engine.abort(error.alert());
                    After::Over(Err(error))
                }
                refused_or_done => After::Live(refused_or_done),
            }
        })
        .ok_or(Error::InappropriateState)?
    }

    /// Asks the signer of the application, and applies what it signed. What the caller has to
    /// wait for, if the signature is not there yet.
    pub(super) fn sign(&mut self) -> Result<Option<Step>, Error> {
        self.signing(Live::sign)
    }

    /// Applies a signature that the caller supplies. An operation of the signer has nothing left
    /// to deliver then.
    pub(super) fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        self.signing(|live| live.engine.get_mut().provide_signature(signature))
    }

    /// On an error the peer gets one alert before the engine goes.
    fn signing<T>(&mut self, step: impl FnOnce(&mut Live) -> Result<T, Error>) -> Result<T, Error> {
        self.transition(|live| {
            let done = step(live);
            if let Err(error) = &done {
                live.engine.get_mut().abort(error.alert());
            }
            After::of(done)
        })
        .ok_or(Error::InappropriateState)?
    }

    /// Ends the session with a fatal alert. Nothing happens if it has ended.
    pub(super) fn abort(&mut self, description: AlertDescription) {
        self.transition(|live| {
            live.engine.get_mut().abort(description);
            After::Over(())
        });
    }

    /// Ends the session and tells nobody. What was queued stays. Nothing happens if it has ended.
    pub(super) fn forget(&mut self) {
        self.transition(|_| After::Over(()));
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(live) = self.state.take() {
            foreign(|| {
                if std::thread::panicking() {
                    contain(|| live.let_go());
                } else {
                    live.let_go();
                }
            });
        }
    }
}

#[cfg(test)]
impl Session {
    pub(super) fn signing_active(&self) -> bool {
        self.state.as_ref().is_some_and(|live| live.op.is_some())
    }

    /// The engine that the hello of the peer selected.
    pub(super) fn selected(&mut self) -> Result<&mut crate::tls::conn::Started, Error> {
        match &mut self.state {
            Some(Live {
                engine: Running::Selected(started),
                ..
            }) => Ok(started),
            _ => Err(Error::InappropriateState),
        }
    }
}

/// What a connection without an engine still answers for: the output that was
/// queued, the data that came after a complete handshake, and what was negotiated.
#[derive(Default)]
struct Remains {
    output: Vec<u8>,
    received: Bytes,
    settled: super::engine::Snapshot,
    alpn: Option<Vec<u8>>,
    peer_certificates: Option<crate::tls::CertChain>,
    peer_server_name: Option<crate::tls::OfferedName>,
    complete: bool,
    alert_outcome: AlertOutcome,
    close: CloseState,
}

impl Remains {
    fn of(engine: &mut dyn SessionEngine) -> Self {
        let mut remains = Self {
            complete: engine.is_handshake_complete(),
            alert_outcome: engine.fatal_alert_outcome(),
            close: engine.close_state(),
            peer_server_name: engine.peer_server_name().cloned(),
            ..Self::default()
        };
        engine.write_into(&mut remains.output);
        // An engine gives out what the peer sent, and tells what it showed, only after the end
        // of the handshake.
        let mut received = Vec::new();
        engine.take_received_into(&mut received);
        remains.received = received.into();
        let seen = engine.negotiated();
        remains.settled = seen.settled;
        remains.alpn = seen.alpn.map(<[u8]>::to_vec);
        remains.peer_certificates = seen.peer_certificates.cloned();
        remains
    }
}

impl Observed for Remains {
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.output, out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.received.drain_into(out)
    }
    fn pending_output(&self) -> usize {
        self.output.len()
    }
    fn is_handshake_complete(&self) -> bool {
        self.complete
    }
    fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.alert_outcome
    }
    fn close_state(&self) -> CloseState {
        self.close
    }
    fn negotiated(&self) -> EngineReport<'_> {
        EngineReport {
            alpn: self.alpn.as_deref(),
            peer_certificates: self.peer_certificates.as_ref(),
            settled: self.settled,
        }
    }
    fn peer_server_name(&self) -> Option<&crate::tls::OfferedName> {
        self.peer_server_name.as_ref()
    }
}
