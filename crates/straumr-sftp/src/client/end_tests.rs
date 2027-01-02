use super::*;

use crate::model::OutputBytes;
use crate::session::{OutputLog, ReceiveError};
use std::collections::VecDeque;
use std::pin::pin;
use std::task::Waker;
use straumr_test_events::observed;

const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];

/// Gives one of `input` with each step, and then waits, or ends if it is `broken`.
#[derive(Default)]
struct Script {
    log: Option<OutputLog>,
    input: VecDeque<&'static [u8]>,
    broken: bool,
    /// The process takes its time to end.
    lingers: bool,
    failure: Failure,
}

impl Script {
    /// The writer takes all there is at once.
    fn write(&mut self, session: &mut Link<'_>) {
        let count = session.output().len();
        let log = self.log.as_mut().unwrap();
        log.offer(OutputBytes::new(count)).unwrap();
        log.settle(OutputBytes::new(count)).unwrap();
        session.consume(count);
    }

    fn read(&mut self, session: &mut Link<'_>, mut bytes: &[u8]) -> Result<(), ReceiveError> {
        session.receive(&mut bytes, &self.log.as_mut().unwrap().arrival())
    }
}

impl Transport for Script {
    fn messages(&self) -> crate::text::ForeignText {
        Default::default()
    }

    fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::Reading::system()
    }

    fn disarm(&mut self) {}

    fn poll_step(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Link<'_>,
        _: Deadline,
    ) -> Poll<std::result::Result<(), StepError>> {
        self.write(session);
        match self.input.pop_front() {
            Some(bytes) => Poll::Ready(self.read(session, bytes).map_err(Into::into)),
            None if self.broken => Poll::Ready(Err(StepError::End(TransportEnd::Ended))),
            None => Poll::Pending,
        }
    }

    fn pump(
        &mut self,
        _: &mut Context<'_>,
        _: &mut Link<'_>,
    ) -> std::result::Result<(), TransportEnd> {
        unreachable!()
    }

    fn poll_deadline(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<()> {
        unreachable!()
    }

    fn stop_output(&mut self, session: &mut Link<'_>) {
        session.end_output(self.log.as_mut().unwrap());
    }

    fn is_broken(&self) -> bool {
        self.broken
    }

    fn take_end(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        if !self.broken || session.awaits_reply() {
            return None;
        }
        let rest = std::mem::take(&mut self.input);
        let result = rest
            .into_iter()
            .try_for_each(|bytes| self.read(session, bytes));
        Some(result.map_or_else(Into::into, |()| TransportEnd::Ended))
    }

    fn bytes_written(&self) -> crate::session::OutputPosition {
        Default::default()
    }

    fn known_failure(&mut self) -> Failure {
        self.failure.clone()
    }

    fn poll_told(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }

    fn poll_failure(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<Failure> {
        if self.lingers {
            Poll::Pending
        } else {
            Poll::Ready(self.failure.clone())
        }
    }

    fn poll_close(
        &mut self,
        _: &mut Context<'_>,
        _: &mut Link<'_>,
        _: Deadline,
    ) -> Poll<std::result::Result<Wait, TransportEnd>> {
        unreachable!()
    }

    fn abort(&mut self) {}
}

/// Poll an opening once, and drop it if that was not enough.
fn open(mut script: Script, ssh: Option<&'static [u8]>) -> Option<Result<Client>> {
    if let Some(said) = ssh {
        let login = crate::ssh::login::Plan::marked(crate::ssh::HostKeyPolicy::AcceptNew)
            .bind(crate::process::ProcessId(7));

        let state = crate::locks::KnownLock::new(crate::process::ProcessRecord::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(login)),
        ));
        crate::process::record(&state, said, Ok(said.len()));
        script.failure = state.lock().last_words();
    }
    let options = SessionOptions::default();
    let (attempt, log) = Opening::new(Deadline::Never, options.connect_timeout);
    script.log = Some(log);
    let start = Client::start(Box::new(script), options, attempt);
    match pin!(start).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

/// Whether `work` tells that the session begins, and each end that it tells.
fn told(work: impl FnOnce()) -> (bool, Vec<SessionEnd>) {
    let ((), events) = observed(work);
    let mut began = false;
    let mut ends = Vec::new();
    for event in events
        .iter()
        .filter_map(straumr_diagnostics::Event::get::<Event>)
    {
        match event {
            Event::SftpStarted { .. } => began = true,
            Event::SftpEnded { reason, .. } => ends.push(reason),
            _ => {}
        }
    }
    (began, ends)
}

#[test]
fn a_drop_after_a_known_end_does_not_replace_it() {
    for (broken, end) in [(false, SessionEnd::Dropped), (true, SessionEnd::Transport)] {
        let script = Script {
            input: [VERSION].into(),
            ..Script::default()
        };
        let told = told(|| {
            let mut client = open(script, None).unwrap().unwrap();
            client
                .connection
                .transport_mut()
                .downcast_mut::<Script>()
                .unwrap()
                .broken = broken;
            drop(client);
        });
        assert_eq!(told, (true, vec![end]));
    }
}

/// A reader that runs ahead has seen the end, with bytes before it that nobody has
/// looked at.
#[test]
fn a_session_that_is_over_as_it_opens_does_not_begin() {
    for (rest, end) in [(VERSION, SessionEnd::Protocol), (&[0], SessionEnd::Connect)] {
        let script = Script {
            input: [VERSION, rest].into(),
            broken: true,
            ..Script::default()
        };
        let told = told(|| assert!(open(script, None).unwrap().is_err()));
        assert_eq!(told, (false, vec![end]));
    }
}

#[test]
fn an_opening_that_is_given_up_has_an_end() {
    const REFUSAL: &[u8] = b"sshconnect2.c:verify_host_key_callback():1 (pid=7): no\r\n";
    for (broken, ssh, end) in [
        (false, None, SessionEnd::Dropped),
        (true, None, SessionEnd::Connect),
        (true, Some(REFUSAL), SessionEnd::HostKey),
    ] {
        let script = Script {
            broken,
            lingers: true,
            ..Script::default()
        };
        let told = told(|| assert!(open(script, ssh).is_none()));
        assert_eq!(told, (false, vec![end]));
    }
}

#[test]
fn invalid_path_ends_the_session_once_as_a_protocol_error() {
    // One NAME with an empty filename, empty longname and empty attributes.
    const EMPTY: &[u8] = &[
        0, 0, 0, 21, 104, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let script = Script {
        input: [VERSION, EMPTY].into(),
        ..Script::default()
    };
    let told = told(|| {
        let mut client = open(script, None).unwrap().unwrap();
        let path = RemotePath::new(".").unwrap();
        let operation = client.begin();
        let result =
            pin!(operation.client.real_path(&path)).poll(&mut Context::from_waker(Waker::noop()));
        let Poll::Ready(result) = result else {
            panic!("expected a protocol error")
        };
        assert!(matches!(
            operation.deliver(result),
            Err(Error::Protocol {
                violation: crate::proto::Violation::BadPath(_),
                ..
            })
        ));
        assert!(!client.is_usable());
    });
    assert_eq!(told, (true, vec![SessionEnd::Protocol]));
}
