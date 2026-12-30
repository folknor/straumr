//! Whether a connection can still go on, which is the same as whether it has an engine.
//!
//! RFC 8446 §6 has both sides forget the secrets of a connection that failed. They are all
//! in the engine, so a failure takes from it what the caller may still ask for and drops
//! the rest. Nothing here knows what the secrets are, and none can be forgotten when an
//! engine gets another one.

use crate::tls::AlertOutcome;
use alloc::boxed::Box;

use alloc::vec::Vec;
use straumr_base::wipe::Bytes;

use super::super::conn::drain_into;
use super::super::error::{AlertDescription, Error};
use super::engine::{EngineReport, Observed, SessionEngine};

type Operation = Option<Box<dyn crate::tls::signer::SignOp>>;

struct Live {
    engine: Box<dyn SessionEngine>,
    op: Operation,
}

pub(super) struct Session {
    /// The opening or the engine it selected. Taken away for good once
    /// the connection has failed, was aborted or was given up.
    state: Option<Live>,
    /// Only the completion flag can be set while the engine is live.
    remains: Remains,
}

impl Session {
    pub(super) fn new(engine: Box<dyn SessionEngine>) -> Self {
        Self {
            state: Some(Live { engine, op: None }),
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
            .map(|live| live.engine.as_ref())
            .ok_or(Error::InappropriateState)
    }

    #[cfg(test)]
    pub(super) fn live_mut(&mut self) -> Result<&mut Box<dyn SessionEngine>, Error> {
        self.state
            .as_mut()
            .map(|live| &mut live.engine)
            .ok_or(Error::InappropriateState)
    }

    pub(super) fn signing_active(&self) -> bool {
        self.state.as_ref().is_some_and(|live| live.op.is_some())
    }

    #[cfg(test)]
    pub(super) fn set_operation(&mut self, op: Operation) {
        self.state.as_mut().unwrap().op = op;
    }

    /// What can be asked in every state.
    pub(super) fn seen(&self) -> &dyn Observed {
        match &self.state {
            Some(live) => live.engine.as_ref(),
            None => &self.remains,
        }
    }

    pub(super) fn seen_mut(&mut self) -> &mut dyn Observed {
        match &mut self.state {
            Some(live) => live.engine.as_mut(),
            None => &mut self.remains,
        }
    }

    /// A panic can drop the engine without passing through end(). Remember only
    /// what was complete on entry, before the step can change the handshake.
    fn take(&mut self) -> Option<Live> {
        let live = self.state.take()?;
        self.remains.complete = live.engine.is_handshake_complete();
        Some(live)
    }

    /// Does what cannot be resumed if it fails part way. An error ends the session.
    ///
    /// The engine is out of the session meanwhile. The caller's verifier, key log and
    /// source of randomness run in here, and if one of them panics, the engine is dropped
    /// and not left half way for whoever catches that. Only prior handshake completion survives.
    pub(super) fn advance<T>(
        &mut self,
        step: impl FnOnce(
            Box<dyn SessionEngine>,
            &mut Operation,
        ) -> (Box<dyn SessionEngine>, Result<T, Error>),
    ) -> Result<T, Error> {
        let Live { engine, mut op } = self.take().ok_or(Error::InappropriateState)?;
        let (engine, done) = step(engine, &mut op);
        if done.is_ok() {
            // Restore the engine before dropping a completed or cancelled
            // operation. Its destructor can panic.
            let pending = engine.pending_signature().is_some();
            self.state = Some(Live {
                engine,
                op: if pending { op.take() } else { None },
            });
        } else {
            self.end(engine);
        }
        done
    }

    /// A refusal before sealing preserves both the engine and any pending signer.
    /// Anything else, including a panic while sealing, consumes the engine.
    pub(super) fn write(
        &mut self,
        write: impl FnOnce(&mut dyn SessionEngine) -> Result<(), Error>,
    ) -> Result<(), Error> {
        use crate::tls::Disposition;
        self.advance(|mut engine, _| {
            let result = write(engine.as_mut());
            let outcome = match result {
                Err(error) if error.disposition() != Disposition::Unchanged => {
                    engine.abort(error.alert());
                    Err(error)
                }
                refused_or_done => Ok(refused_or_done),
            };
            (engine, outcome)
        })?
    }

    /// Run the device callbacks and apply the signature with the engine out of the
    /// session. A panic in the caller's code cannot leave a half-run operation to
    /// resume. On an ordinary error the peer gets one alert before the engine goes.
    pub(super) fn signing<T>(
        &mut self,
        step: impl FnOnce(&mut dyn SessionEngine, &mut Operation) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.advance(|mut engine, op| {
            let result = step(engine.as_mut(), op);
            if let Err(error) = &result {
                engine.abort(error.alert());
            }
            (engine, result)
        })
    }

    /// Ends the session with a fatal alert. Nothing happens if it has ended.
    pub(super) fn abort(&mut self, description: AlertDescription) {
        if let Some(Live {
            mut engine,
            op: _op,
        }) = self.take()
        {
            engine.abort(description);
            self.end(engine);
        }
    }

    /// Ends the session and tells nobody. What was queued stays. Nothing happens if it has ended.
    pub(super) fn forget(&mut self) {
        if let Some(Live { engine, op: _op }) = self.take() {
            self.end(engine);
        }
    }

    /// What remains is in its place before the engine is dropped: that can run
    /// destructors of the caller, which may panic.
    fn end(&mut self, mut engine: Box<dyn SessionEngine>) {
        self.remains = Remains::of(engine.as_mut());
        drop(engine);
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
    sent_close_notify: bool,
    received_close_notify: bool,
    reply_required: bool,
}

impl Remains {
    fn of(engine: &mut dyn SessionEngine) -> Self {
        let mut remains = Self {
            complete: engine.is_handshake_complete(),
            alert_outcome: engine.fatal_alert_outcome(),
            sent_close_notify: engine.sent_close_notify(),
            received_close_notify: engine.received_close_notify(),
            reply_required: engine.reply_required(),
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
    fn wants_write(&self) -> bool {
        !self.output.is_empty()
    }
    fn is_handshake_complete(&self) -> bool {
        self.complete
    }
    fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.alert_outcome
    }
    fn sent_close_notify(&self) -> bool {
        self.sent_close_notify
    }
    fn reply_required(&self) -> bool {
        self.reply_required
    }
    fn received_close_notify(&self) -> bool {
        self.received_close_notify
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
