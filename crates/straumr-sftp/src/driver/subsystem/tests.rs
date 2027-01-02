use super::*;
use crate::{
    RemotePath, SessionOptions,
    client::{Client, Opening},
    driver::VERSION,
};
use std::{num::NonZeroUsize, pin::pin, sync::Arc, time::Duration};
use straumr_ssh::channel::Event;
use straumr_ssh::packet::Ledger;
use straumr_test_support::HandClock;

enum Reply {
    Version,
    Late,
    Truncated,
    EofAfterVersion,
}

struct Script {
    log: OutputLog,
    clock: Arc<HandClock>,
    channel: Channel<Arrival>,
    reply: Option<Reply>,
    eof: bool,
    turns: usize,
}

impl Script {
    fn input(&mut self, packet: &[u8]) {
        let event = self.channel.input(packet, self.log.arrival()).unwrap();
        assert!(matches!(
            event,
            Event::None | Event::Ready | Event::Data | Event::Eof | Event::Close
        ));
    }
}

impl Port for Script {
    const ASYNC: bool = false;
    fn log(&mut self) -> &mut OutputLog {
        &mut self.log
    }
    fn finished(&self) -> bool {
        self.channel.finished()
    }
    fn channel(&self) -> Option<&Channel<Arrival>> {
        Some(&self.channel)
    }
    fn consume(&mut self, n: usize) -> Result<()> {
        assert_eq!(self.channel.consume_data(n), Ok(()));
        Ok(())
    }
    fn send(&mut self, bytes: &[u8]) -> Result<Accepted> {
        Ledger::offer(&mut self.log, bytes.len());
        Ledger::settle(&mut self.log, bytes.len());
        Ok(Accepted::Queued(
            NonZeroUsize::new(bytes.len()).expect("nonempty offer"),
        ))
    }
    fn eof(&mut self) -> Result<()> {
        assert!(self.eof, "unexpected local EOF");
        assert_eq!(self.channel.send_eof(), Ok(()));
        Ok(())
    }
    fn drive(
        &mut self,
        _: &mut Context<'_>,
        _: &mut Alarm,
        _: Deadline,
        mode: Turn,
    ) -> Poll<Result<Progress>> {
        if matches!(mode, Turn::Input) && !self.eof {
            return Poll::Pending;
        }
        self.turns += 1;
        assert!(self.turns < 10, "control traffic renewed the idle budget");
        if let Some(reply) = self.reply.take() {
            if matches!(reply, Reply::Late) {
                self.clock.advance(Duration::from_secs(31));
            }
            self.eof = matches!(reply, Reply::Truncated | Reply::EofAfterVersion);
            let n = if matches!(reply, Reply::Truncated) {
                8u8
            } else {
                9
            };
            let mut data = vec![94, 0, 0, 0, 0, 0, 0, 0, n];
            data.extend_from_slice(&VERSION[..usize::from(n)]);
            self.input(&data);
        } else if self.channel.peer_eof() {
            self.input(&[97, 0, 0, 0, 0]);
            assert!(matches!(self.channel.control(), Ok(Some(bytes)) if bytes[0] == 97));
            assert_eq!(self.channel.written(), Ok(()));
        } else if self.eof {
            self.input(&[96, 0, 0, 0, 0]);
        } else {
            self.clock.advance(Duration::from_secs(20));
            self.input(&[95, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, b'x']);
        }
        Poll::Ready(Ok(Progress::Moved))
    }
}

fn once<T>(work: impl Future<Output = T>) -> T {
    let Poll::Ready(value) = pin!(work).poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("blocking driver parked")
    };
    value
}

fn open(reply: Reply) -> crate::Result<Client> {
    let clock = HandClock::new();
    let options = SessionOptions::default();
    let deadline = Deadline::after(clock.time(), options.connect_timeout.get());
    let (opening, log) = Opening::new(deadline, options.connect_timeout);
    let mut script = Script {
        log,
        clock: Arc::clone(&clock),
        channel: Channel::default(),
        reply: Some(reply),
        eof: false,
        turns: 0,
    };
    for response in [
        &[91, 0, 0, 0, 0, 0, 0, 0, 42, 0, 1, 0, 0, 0, 0, 128, 0][..],
        &[99, 0, 0, 0, 0],
    ] {
        assert!(matches!(script.channel.control(), Ok(Some(_))));
        assert_eq!(script.channel.written(), Ok(()));
        script.input(response);
    }
    let transport = Stream::new(
        script,
        Alarm::off(clock.handle()),
        opening.id(),
        options.last_words_timeout.get(),
    );
    once(Client::start(Box::new(transport), options, opening))
}

#[test]
fn version_must_arrive_within_the_original_budget() {
    assert!(matches!(
        open(Reply::Late),
        Err(Error::TimedOut {
            limit: Expired::Connect(_),
            ..
        })
    ));
}

#[test]
fn channel_eof_cannot_complete_a_partial_version() {
    assert!(matches!(open(Reply::Truncated), Err(Error::Connect(_))));
}

#[test]
fn extended_data_is_retained_without_renewing_idle() {
    let mut client = open(Reply::Version).unwrap();
    let op = client.begin();
    let reply = once(op.client.stat(&RemotePath::new("x").unwrap()));
    let error = op.deliver(reply).unwrap_err();
    let Error::TimedOut {
        limit: Expired::Idle(_),
        failure,
    } = error
    else {
        panic!("{error:?}")
    };
    assert_eq!(failure.message().as_bytes(), b"xxxx");
}

#[test]
fn blocking_close_reciprocates_when_peer_eof_is_already_waiting() {
    let client = open(Reply::EofAfterVersion).unwrap();
    let sftp = crate::driver::blocking::Sftp { client };
    let report = sftp.close_with_report().unwrap().unwrap();
    assert!(report.subsystem.unwrap().finished);
}
