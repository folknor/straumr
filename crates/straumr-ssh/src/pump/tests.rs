//! A duplex phase with a due wake and one outstanding packet. No SSH
//! decoder or peer. Exercise the same turn with a polling port and marks.
use super::*;
use crate::packet::Outgoing;
use std::task::Waker;
use straumr_test_support::HandClock;

struct Duplex {
    output: Outgoing,
    input: Vec<(u8, usize)>,
    waits: Deadlines,
    woke: bool,
    ended: bool,
}
impl Core<usize> for Duplex {
    fn advance(&mut self, now: Reading, _: &mut Context<'_>) -> Result<()> {
        if self.waits.signer.passed(now) == Some(true) {
            self.woke = true;
            self.waits.signer = Deadline::Never;
        }
        Ok(())
    }
    fn deadlines(&self) -> Deadlines {
        self.waits
    }
    fn duplex(&self) -> bool {
        true
    }
    fn work(&mut self) -> Result<Work<'_>> {
        if self.ended {
            return Ok(Work::Ready);
        }
        if self
            .output
            .remaining()
            .map_err(|_| Error::Closed)?
            .is_empty()
        {
            return Ok(Work::Input);
        }
        Ok(Work::Output(
            self.output
                .offer(NonZeroUsize::MAX)
                .map_err(|_| Error::Closed)?,
        ))
    }
    fn input(&mut self, read: &Marked<'_, usize>) -> Result<usize> {
        self.input.push((read.bytes()[0], *read.mark()));
        Ok(1)
    }
    fn input_ended(&mut self) -> Result<()> {
        assert!(!self.ended);
        self.ended = true;
        Ok(())
    }
}

struct Polling {
    now: Reading,
    reads: usize,
    writes: usize,
    confirmed: Vec<usize>,
    flushed: bool,
}
impl Port<usize> for Polling {
    fn reading(&self) -> Reading {
        self.now
    }
    fn read(&mut self, _: &Deadlines, bytes: &mut [u8], _: bool) -> Result<Poll<(usize, usize)>> {
        self.reads += 1;
        match self.reads {
            1 => Ok(Poll::Pending),
            2 => {
                bytes[..3].copy_from_slice(b"abc");
                Ok(Poll::Ready((3, self.writes)))
            }
            3 => Ok(Poll::Ready((0, self.writes))),
            _ => panic!("repeated EOF"),
        }
    }
    fn write(
        &mut self,
        _: &Deadlines,
        bytes: &[u8],
        possible: usize,
        probe: bool,
    ) -> Result<Poll<usize>> {
        assert!(probe);
        assert_eq!(possible, 4);
        self.writes += 1;
        match self.writes {
            1 => Ok(Poll::Pending),
            2 => Ok(Poll::Ready(bytes.len() - 1)),
            3 => {
                assert_eq!(bytes.len(), 1);
                Ok(Poll::Ready(1))
            }
            _ => panic!("repeated packet"),
        }
    }
    fn lost(&mut self) {
        panic!("unexpected loss")
    }
    fn settled(&mut self, n: usize) {
        self.confirmed.push(n);
    }
    fn flush(&mut self, _: &Deadlines, _: bool) -> Result<Poll<()>> {
        assert!(!self.flushed);
        self.flushed = true;
        Ok(Poll::Ready(()))
    }
}

#[test]
fn pending_releases_the_offer_and_a_busy_writer_preserves_input_and_wakes() {
    let now = HandClock::new().time();
    let waits = Deadlines {
        signer: Deadlines::signer_retry(now),
        ..Deadlines::default()
    };
    let mut pump = Pump::new(Duplex {
        output: Outgoing::new(vec![1; 32], 4).unwrap(),
        input: Vec::new(),
        waits,
        woke: false,
        ended: false,
    });
    let mut port = Polling {
        now,
        reads: 0,
        writes: 0,
        confirmed: Vec::new(),
        flushed: false,
    };
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        pump.step(&mut port, &mut cx, Deadline::Never, false)
            .unwrap(),
        Poll::Pending
    );
    assert_eq!(pump.core.output.remaining().unwrap().len(), 32);
    assert_eq!(pump.next(now).unwrap(), waits.signer);
    port.now = now.saturating_add(limits::SIGNER_RETRY);
    for _ in 0..16 {
        if pump
            .step(&mut port, &mut cx, Deadline::Never, false)
            .unwrap()
            == Poll::Ready(Progress::Ready)
        {
            break;
        }
    }
    assert!(pump.core.woke && pump.core.ended && port.flushed);
    assert_eq!(pump.core.input, [(b'a', 2), (b'b', 2), (b'c', 2)]);
    assert_eq!(port.confirmed, [0, 0, 4]);
}
