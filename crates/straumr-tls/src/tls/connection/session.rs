//! Whether a connection can still go on, which is the same as whether it has an engine.
//!
//! RFC 8446 §6 has both sides forget the secrets of a connection that failed. They are all
//! in the engine, so a failure takes from it what the caller may still ask for and drops
//! the rest. Nothing here knows what the secrets are, and none can be forgotten when an
//! engine gets another one.

use crate::tls::AlertOutcome;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use super::super::conn::drain_into;
use super::super::error::{AlertDescription, Error};
use super::engine::{EngineReport, Observed, SessionEngine};

pub(super) struct Session {
    /// The engine, or the version selector standing in for one. Taken away for good once
    /// the connection has failed, was aborted or was given up.
    engine: Option<Box<dyn SessionEngine>>,
    /// Empty as long as there is an engine.
    remains: Remains,
}

impl Session {
    pub(super) fn new(engine: Box<dyn SessionEngine>) -> Self {
        Self {
            engine: Some(engine),
            remains: Remains::default(),
        }
    }

    pub(super) fn is_live(&self) -> bool {
        self.engine.is_some()
    }

    /// The engine, for what only a connection that has not failed does.
    pub(super) fn live(&self) -> Result<&dyn SessionEngine, Error> {
        self.engine.as_deref().ok_or(Error::InappropriateState)
    }

    pub(super) fn live_mut(&mut self) -> Result<&mut Box<dyn SessionEngine>, Error> {
        self.engine.as_mut().ok_or(Error::InappropriateState)
    }

    /// What can be asked in every state.
    pub(super) fn seen(&self) -> &dyn Observed {
        match &self.engine {
            Some(engine) => engine.as_ref(),
            None => &self.remains,
        }
    }

    pub(super) fn seen_mut(&mut self) -> &mut dyn Observed {
        match &mut self.engine {
            Some(engine) => engine.as_mut(),
            None => &mut self.remains,
        }
    }

    /// Does what cannot be resumed if it fails part way. An error ends the session.
    ///
    /// The engine is out of the session meanwhile. The caller's verifier, key log and
    /// source of randomness run in here, and if one of them panics, the engine is dropped
    /// and not left half way for whoever catches that. Nothing remains to be asked then.
    pub(super) fn advance<T>(
        &mut self,
        step: impl FnOnce(Box<dyn SessionEngine>) -> (Box<dyn SessionEngine>, Result<T, Error>),
    ) -> Result<T, Error> {
        let engine = self.engine.take().ok_or(Error::InappropriateState)?;
        let (engine, done) = step(engine);
        if done.is_ok() {
            self.engine = Some(engine);
        } else {
            self.end(engine);
        }
        done
    }

    /// Run the device callbacks and apply the signature with the engine out of the
    /// session. A panic in the caller's code cannot leave a half-run operation to
    /// resume. On an ordinary error the peer gets one alert before the engine goes.
    pub(super) fn signing<T>(
        &mut self,
        step: impl FnOnce(&mut dyn SessionEngine) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.advance(|mut engine| {
            let result = step(engine.as_mut());
            if result.is_err() {
                engine.abort(AlertDescription::InternalError);
            }
            (engine, result)
        })
    }

    /// Ends the session with a fatal alert. Nothing happens if it has ended.
    pub(super) fn abort(&mut self, description: AlertDescription) {
        if let Some(mut engine) = self.engine.take() {
            engine.abort(description);
            self.end(engine);
        }
    }

    /// Ends the session and tells nobody. What was queued stays. Nothing happens if it has ended.
    pub(super) fn forget(&mut self) {
        if let Some(engine) = self.engine.take() {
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
    received: Vec<u8>,
    /// Without what it would borrow, which follows.
    settled: EngineReport<'static>,
    alpn: Option<Vec<u8>>,
    peer_certificates: Option<crate::tls::CertChain>,
    peer_ocsp_responses: Vec<Option<Vec<u8>>>,
    peer_server_name: Option<String>,
    complete: bool,
    alert_outcome: AlertOutcome,
    sent_close_notify: bool,
    received_close_notify: bool,
}

impl Remains {
    fn of(engine: &mut dyn SessionEngine) -> Self {
        let mut remains = Self {
            complete: engine.is_handshake_complete(),
            alert_outcome: engine.fatal_alert_outcome(),
            sent_close_notify: engine.sent_close_notify(),
            received_close_notify: engine.received_close_notify(),
            peer_server_name: engine.peer_server_name().map(String::from),
            ..Self::default()
        };
        engine.write_into(&mut remains.output);
        // An engine gives out what the peer sent, and tells what it showed, only after the end
        // of the handshake.
        engine.take_received_into(&mut remains.received);
        let EngineReport {
            cipher_suite,
            group,
            alpn,
            peer_certificates,
            peer_signature_scheme,
            retry,
            peer_key_updates,
            sent_key_updates,
            extended_master_secret,
            peer_ocsp_responses,
            record_size_limit,
        } = engine.negotiated();
        remains.alpn = alpn.map(<[u8]>::to_vec);
        remains.peer_certificates = peer_certificates.cloned();
        remains.peer_ocsp_responses = peer_ocsp_responses.to_vec();
        remains.settled = EngineReport {
            cipher_suite,
            group,
            alpn: None,
            peer_certificates: None,
            peer_signature_scheme,
            retry,
            peer_key_updates,
            sent_key_updates,
            extended_master_secret,
            peer_ocsp_responses: &[],
            record_size_limit,
        };
        remains
    }
}

impl Observed for Remains {
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.output, out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        drain_into(&mut self.received, out)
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
    fn received_close_notify(&self) -> bool {
        self.received_close_notify
    }
    fn negotiated(&self) -> EngineReport<'_> {
        EngineReport {
            alpn: self.alpn.as_deref(),
            peer_certificates: self.peer_certificates.as_ref(),
            peer_ocsp_responses: &self.peer_ocsp_responses,
            ..self.settled
        }
    }
    fn peer_server_name(&self) -> Option<&str> {
        self.peer_server_name.as_deref()
    }
}
