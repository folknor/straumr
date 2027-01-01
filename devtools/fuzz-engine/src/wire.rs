//! One end of a connection whose every answer comes from the input of a target: whole or short,
//! nothing yet, put off, interrupted, failed, over.
//!
//! The answers are bytes that go round and round, which hold nobody off for long, or a
//! [script](Wire::script) that is used up once and can hold a call off as often as it likes.
//!
//! It knows no protocol, no trait of a stream and no clock. Whoever uses it says what time it is,
//! implements the traits that the code under test wants with [`Answer::poll`] or
//! [`Answer::blocking`], and wakes the task when [`Wire::next`] says that something changes.

use std::{
    collections::VecDeque,
    io,
    task::{Context, Poll},
    time::Duration,
};

/// One waiter for the next reply, shared by all operations. Only Nothing
/// registers one. A later registration replaces it, and the producer takes
/// it once when a reply arrives, even if other calls made progress meanwhile.
#[derive(Default)]
pub struct ReplyWaiter(Option<std::task::Waker>);
impl ReplyWaiter {
    pub fn waiting(&self) -> bool {
        self.0.is_some()
    }

    pub fn observe<T>(&mut self, cx: &Context<'_>, answer: &Answer<T>) {
        if matches!(answer, Answer::Nothing) {
            self.0 = Some(cx.waker().clone());
        }
    }
    pub fn take(&mut self) -> Option<std::task::Waker> {
        self.0.take()
    }
}

#[test]
fn only_the_latest_waiter_hears_a_reply() {
    struct Task(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Task {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let task = std::sync::Arc::new(Task(false.into()));
    let latest = std::task::Waker::from(std::sync::Arc::clone(&task));
    let mut slot = ReplyWaiter::default();
    for waker in [std::task::Waker::noop(), &latest] {
        slot.observe(&Context::from_waker(waker), &Answer::<()>::Nothing);
    }
    slot.observe(
        &Context::from_waker(std::task::Waker::noop()),
        &Answer::Ready(()),
    );
    slot.take().unwrap().wake();
    assert!(task.0.load(std::sync::atomic::Ordering::Relaxed));
    assert!(slot.take().is_none());
}

/// The operations of a stream. Each is held off by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Read,
    Write,
    Flush,
    Close,
}

/// Whose script it is. Flushes and closes go by that of the writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Input,
    Output,
}

/// What a script has for a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cue {
    /// It does what it can, with so many bytes at most, and with one at least.
    Take(usize),
    /// As if nothing had come, or there were no room.
    Nothing,
    PutOff,
    Yielded,
    Interrupted,
    /// This side fails for good, whatever input is still unread.
    Fails(io::ErrorKind),
    /// The simulated transport unwinds on this call.
    Throw,
    /// This side is over for good: a read or a write comes to 0 bytes, and a flush or a close
    /// fails with [`WriteZero`](io::ErrorKind::WriteZero).
    Over,
}

// Decode on demand to keep even large cycles at one byte per call.
const fn cyclic(byte: u8) -> Cue {
    match byte {
        0..=19 => Cue::Yielded,
        20..=39 => Cue::PutOff,
        40..=59 => Cue::Interrupted,
        60..=159 => Cue::Take(1 + (byte % 16) as usize),
        _ => Cue::Take(usize::MAX),
    }
}

/// Keep seed spellings (including aliases) and check their meaning at compile time.
pub const fn code(byte: u8, expected: Cue) -> u8 {
    assert!(match (cyclic(byte), expected) {
        (Cue::Yielded, Cue::Yielded)
        | (Cue::PutOff, Cue::PutOff)
        | (Cue::Interrupted, Cue::Interrupted) => true,
        (Cue::Take(n), Cue::Take(m)) => n == m,
        _ => false,
    });
    byte
}

/// How often in a row an operation is held off that could go on. Without a limit nothing would
/// ever end. It is far below the number of looks after which a driver may give up.
pub const HELD: u8 = 3;

/// What a call came to.
#[derive(Debug)]
pub enum Answer<T> {
    Ready(T),
    /// Nothing until the time of [`Wire::next`], or until the other side does something.
    Nothing,
    /// The caller is put off, and is told so by `straumr_host::stream::come_again`.
    PutOff,
    /// The caller is put off without a word. It is only woken.
    Yielded,
    Interrupted,
    Failed(io::Error),
    Throw,
}

impl<T> Answer<T> {
    /// For a stream that is polled. After [`Nothing`](Self::Nothing) the caller has to see to the
    /// wake.
    pub fn poll(self, cx: &Context<'_>) -> Poll<io::Result<T>> {
        match self {
            Self::Ready(done) => Poll::Ready(Ok(done)),
            Self::Nothing => Poll::Pending,
            Self::PutOff => straumr_host::stream::come_again(cx),
            Self::Yielded => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Self::Interrupted => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
            Self::Throw => panic!("scripted transport panic"),
            Self::Failed(error) => Poll::Ready(Err(error)),
        }
    }

    /// For a stream that blocks, which has no other word for "not now" than its timeout.
    pub fn blocking(self) -> io::Result<T> {
        match self {
            Self::Ready(done) => Ok(done),
            Self::Nothing | Self::PutOff | Self::Yielded => Err(io::ErrorKind::WouldBlock.into()),
            Self::Interrupted => Err(io::ErrorKind::Interrupted.into()),
            Self::Throw => panic!("scripted transport panic"),
            Self::Failed(error) => Err(error),
        }
    }
}

/// How the input ends, if it does.
#[derive(Clone, Copy, Debug)]
pub enum End {
    Eof,
    /// Each read behind the input fails with this.
    Fails(fn() -> io::Error),
}

/// The output fails for good once this many bytes were taken.
#[derive(Clone, Copy, Debug)]
pub struct Break {
    pub after: usize,
    pub found: Found,
    pub kind: io::ErrorKind,
}

/// What finds out first. Whatever it is, every write, flush and close fails from then on, as if
/// they had found out themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    Writing,
    /// Writes go on to take bytes that reach nobody.
    Flushing,
    /// Each read says it beside what it comes to, as TLS does.
    Reading,
}

/// The output has no room between so many bytes and this time.
#[derive(Clone, Copy, Debug)]
pub struct Full {
    pub after: usize,
    pub until: straumr_base::time::Timeout,
}

/// How often the caller got each answer that is not the plain one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub short: usize,
    pub nothing: usize,
    pub put_off: usize,
    pub yielded: usize,
    pub interrupted: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Wire {
    /// One byte for each call, round and round.
    answers: Vec<u8>,
    without_yields: bool,
    calls: usize,
    held: [u8; 4],
    input: VecDeque<(Duration, Vec<u8>)>,
    /// How much of the first part was read.
    at: usize,
    end: Option<(Duration, End)>,
    /// A script has ended the input in the middle, with an error or without.
    cut_off: Option<Option<io::ErrorKind>>,
    /// A read was told of an end or a failure.
    ended: bool,
    after_end: usize,
    /// By [`Side`]. The calls of a side that has one no longer go by `answers`.
    scripts: [Option<VecDeque<(u16, Cue)>>; 2],
    pub breaks: Option<Break>,
    pub full: Option<Full>,
    /// Since when the caller can know that its output is lost.
    lost: Option<Duration>,
    /// How often it went on to write, flush or close all the same.
    after_loss: usize,
    output: Vec<u8>,
    taken: usize,
    /// How much of the output was there at the last flush that succeeded, and how much of that
    /// was given by [`Wire::take_flushed`].
    flushed: usize,
    passed_on: usize,
    pub counts: Counts,
}

impl Wire {
    /// Without any `answers` every call does all that it can.
    pub fn new(answers: &[u8]) -> Self {
        Self {
            answers: answers.to_vec(),
            ..Self::default()
        }
    }

    /// Substitute an explicit deferral for a silent wake, even in later scripts.
    pub fn without_yields(mut self) -> Self {
        self.without_yields = true;
        self
    }

    /// Input that is there from `at` on. Parts come in this order, whatever their times.
    pub fn push(&mut self, at: Duration, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.input.push_back((at, bytes.to_vec()));
        }
    }

    /// Behind all the input, and not before `at`.
    pub fn end(&mut self, at: Duration, end: End) {
        self.end = Some((at, end));
    }

    /// All that was ever written.
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    /// What was written since the last call of this, for a peer that lives.
    pub fn take_output(&mut self) -> &[u8] {
        let from = std::mem::replace(&mut self.taken, self.output.len());
        &self.output[from..]
    }

    /// The part of what was written that a flush has passed on, since the last call of this. For a
    /// peer that shows whether a flush was forgotten.
    pub fn take_flushed(&mut self) -> &[u8] {
        let from = std::mem::replace(&mut self.passed_on, self.flushed);
        &self.output[from..self.flushed]
    }

    /// What becomes of the next calls of `side`, as runs of the same, in place of any script from
    /// before. After the last of them each call does all that it can.
    pub fn script(&mut self, side: Side, runs: impl IntoIterator<Item = (u16, Cue)>) {
        let runs = runs.into_iter().filter(|&(calls, _)| calls > 0);
        self.scripts[side as usize] = Some(runs.collect());
    }

    /// Whether a read that is not held off comes to something, be it an end.
    pub fn waiting(&self, now: Duration) -> bool {
        self.cut_off.is_some() || self.there(now).is_some()
    }

    /// How many bytes are left that nobody has read, whatever comes behind them.
    pub fn unread(&self) -> usize {
        let parts = self.input.iter().map(|(_, bytes)| bytes.len());
        parts.sum::<usize>() - self.at
    }

    /// Whether a read was told of the end of the input, or of its failure.
    pub fn told_end(&self) -> bool {
        self.ended
    }

    /// Whether a script has ended the input, and not [`end`](Self::end).
    pub fn cut_off(&self) -> bool {
        self.cut_off.is_some()
    }

    /// How often it was read after it had told of an end or a failure.
    pub fn after_end(&self) -> usize {
        self.after_end
    }

    /// When the loss of the output was first told, in whatever way.
    pub fn lost(&self) -> Option<Duration> {
        self.lost
    }

    /// How often the output was used after that.
    pub fn after_loss(&self) -> usize {
        self.after_loss
    }

    /// Whether reads announce an output loss. The listener knows whether
    /// it was listening and whether a read error took precedence.
    pub fn reads_report_loss(&self) -> bool {
        self.lost.is_some() && self.breaks.is_some_and(|b| b.found == Found::Reading)
    }

    /// Next change on this side, even before the output fills up.
    pub fn next(&self, way: Way, now: Duration) -> Option<Duration> {
        match way {
            Way::Read => self
                .input
                .front()
                .map(|(at, _)| *at)
                .or_else(|| self.end.map(|(at, _)| at)),
            Way::Write | Way::Flush | Way::Close => self.full.and_then(|full| match full.until {
                straumr_base::time::Timeout::After(t) => Some(t),
                straumr_base::time::Timeout::Off => None,
            }),
        }
        .filter(|&at| at > now)
    }

    /// `None` is for an answer that is no plain one, and otherwise says how many of `size` bytes
    /// go through.
    fn answer<T>(&mut self, now: Duration, way: Way, size: usize) -> Result<usize, Answer<T>> {
        let side = if way == Way::Read {
            Side::Input
        } else {
            Side::Output
        };
        if let Some(script) = &mut self.scripts[side as usize] {
            let Some((left, cue)) = script.front_mut() else {
                return Ok(size);
            };
            let cue = *cue;
            *left -= 1;
            if *left == 0 {
                script.pop_front();
            }
            return self.follow(now, way, size, cue);
        }
        let Some(&byte) = self
            .answers
            .get(self.calls.checked_rem(self.answers.len()).unwrap_or(0))
        else {
            return Ok(size);
        };
        self.calls += 1;
        let held = &mut self.held[way as usize];
        let cue = cyclic(byte);
        if matches!(cue, Cue::Take(_)) {
            *held = 0;
        } else if *held < HELD {
            *held += 1;
        } else {
            *held = 0;
            return Ok(size);
        }
        self.follow(now, way, size, cue)
    }

    /// [`answer`](Self::answer) by a script.
    fn follow<T>(
        &mut self,
        now: Duration,
        way: Way,
        size: usize,
        cue: Cue,
    ) -> Result<usize, Answer<T>> {
        let cue = if self.without_yields && cue == Cue::Yielded {
            Cue::PutOff
        } else {
            cue
        };
        let failure = match cue {
            Cue::Take(most) => {
                let most = most.max(1);
                self.counts.short += usize::from(most < size);
                return Ok(size.min(most));
            }
            Cue::Nothing => return Err(self.nothing()),
            Cue::PutOff => {
                self.counts.put_off += 1;
                return Err(Answer::PutOff);
            }
            Cue::Yielded => {
                self.counts.yielded += 1;
                return Err(Answer::Yielded);
            }
            Cue::Interrupted => {
                self.counts.interrupted += 1;
                return Err(Answer::Interrupted);
            }
            Cue::Throw => return Err(Answer::Throw),
            Cue::Fails(kind) => Some(kind),
            Cue::Over => None,
        };
        if way == Way::Read {
            self.cut_off = Some(failure);
            return Ok(0);
        }
        let kind = failure.unwrap_or(io::ErrorKind::WriteZero);
        self.lost = Some(now);
        self.breaks = Some(Break {
            after: 0,
            found: Found::Writing,
            kind,
        });
        if way == Way::Write && failure.is_none() {
            return Ok(0);
        }
        Err(Answer::Failed(kind.into()))
    }

    /// How much of the next part a read can have, 0 at the end.
    fn there(&self, now: Duration) -> Option<usize> {
        match (self.input.front(), self.end) {
            (Some((at, bytes)), _) => (*at <= now).then(|| bytes.len() - self.at),
            (None, Some((at, _))) => (at <= now).then_some(0),
            (None, None) => None,
        }
    }

    fn nothing<T>(&mut self) -> Answer<T> {
        self.counts.nothing += 1;
        Answer::Nothing
    }

    /// The failure of the output if `found` is what finds out, or somebody has before.
    fn broken(&mut self, now: Duration, found: Found) -> Option<io::Error> {
        let Break {
            after,
            found: by,
            kind,
        } = self.breaks?;
        if self.lost.is_none() && (self.output.len() < after || by != found) {
            return None;
        }
        self.lost.get_or_insert(now);
        Some(kind.into())
    }

    /// The same for a call that uses the output.
    fn fails(&mut self, now: Duration, found: Found) -> Option<io::Error> {
        self.after_loss += usize::from(self.lost.is_some());
        self.broken(now, found)
    }

    fn is_full(&self, now: Duration) -> bool {
        self.full.is_some_and(|full| {
            self.output.len() >= full.after && straumr_base::time::Timeout::After(now) < full.until
        })
    }

    pub fn read(&mut self, now: Duration, buf: &mut [u8]) -> Answer<usize> {
        // A loss that a write has found is not news to anybody, and the stream that says it says it
        // with every read.
        if self
            .breaks
            .is_some_and(|breaks| breaks.found == Found::Reading)
            && let Some(error) = self.broken(now, Found::Reading)
        {
            straumr_host::stream::say_loss(|| error);
        }
        self.after_end += usize::from(self.ended);
        let there = self.there(now);
        if self.cut_off.is_none() {
            match self.answer(now, Way::Read, there.unwrap_or(0).min(buf.len())) {
                Ok(size) if self.cut_off.is_none() => return self.give(buf, there, size),
                Ok(_) => {}
                Err(answer) => return answer,
            }
        }
        self.ended = true;
        match self.cut_off.flatten() {
            Some(kind) => Answer::Failed(kind.into()),
            None => Answer::Ready(0),
        }
    }

    /// A read that is not held off: `size` bytes of what is `there`.
    fn give(&mut self, buf: &mut [u8], there: Option<usize>, size: usize) -> Answer<usize> {
        match there {
            None => self.nothing(),
            Some(0) => {
                self.ended = true;
                match self.end {
                    Some((_, End::Fails(error))) => Answer::Failed(error()),
                    _ => Answer::Ready(0),
                }
            }
            Some(_) => {
                let (_, part) = self.input.front().expect("something is there");
                let rest = &part[self.at..];
                buf[..size].copy_from_slice(&rest[..size]);
                if size == rest.len() {
                    self.at = 0;
                    drop(self.input.pop_front());
                } else {
                    self.at += size;
                }
                Answer::Ready(size)
            }
        }
    }

    pub fn write(&mut self, now: Duration, bytes: &[u8]) -> Answer<usize> {
        if let Some(error) = self.fails(now, Found::Writing) {
            return Answer::Failed(error);
        }
        if self.is_full(now) {
            return self.nothing();
        }
        // What is about to change is a boundary of a write.
        let left = |after: usize| after.checked_sub(self.output.len()).filter(|&n| n > 0);
        let broken = self.breaks.filter(|breaks| breaks.found == Found::Writing);
        let full = self
            .full
            .filter(|full| straumr_base::time::Timeout::After(now) < full.until);
        let most = [
            broken.and_then(|b| left(b.after)),
            full.and_then(|f| left(f.after)),
        ];
        let size = most.into_iter().flatten().fold(bytes.len(), usize::min);
        match self.answer(now, Way::Write, size) {
            Ok(size) => {
                self.output.extend_from_slice(&bytes[..size]);
                Answer::Ready(size)
            }
            Err(answer) => answer,
        }
    }

    pub fn flush(&mut self, now: Duration) -> Answer<()> {
        self.whole(now, Way::Flush)
    }

    pub fn close(&mut self, now: Duration) -> Answer<()> {
        self.whole(now, Way::Close)
    }

    fn whole(&mut self, now: Duration, way: Way) -> Answer<()> {
        if let Some(error) = self.fails(now, Found::Flushing) {
            return Answer::Failed(error);
        }
        if self.is_full(now) {
            return self.nothing();
        }
        match self.answer(now, way, 0) {
            Ok(_) => {
                if way == Way::Flush {
                    self.flushed = self.output.len();
                }
                Answer::Ready(())
            }
            Err(answer) => answer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn read(wire: &mut Wire, now: Duration) -> Answer<Vec<u8>> {
        let mut buf = [0; 8];
        match wire.read(now, &mut buf) {
            Answer::Ready(n) => Answer::Ready(buf[..n].to_vec()),
            Answer::Nothing => Answer::Nothing,
            Answer::PutOff => Answer::PutOff,
            Answer::Yielded => Answer::Yielded,
            Answer::Interrupted => Answer::Interrupted,
            Answer::Throw => Answer::Throw,
            Answer::Failed(error) => Answer::Failed(error),
        }
    }

    #[test]
    fn input_comes_when_it_is_time_and_in_whole_however_it_is_cut() {
        for answers in [&[][..], &[60], &[0, 60], &[20, 40, 61], &[0], &[255]] {
            let mut wire = Wire::new(answers);
            wire.push(Duration::ZERO, b"abc");
            wire.push(SECOND, b"defghijklm");
            wire.end(SECOND * 2, End::Eof);
            let mut heard = Vec::new();
            let mut now = Duration::ZERO;
            loop {
                match read(&mut wire, now) {
                    Answer::Ready(part) if part.is_empty() => break,
                    Answer::Ready(part) => heard.extend(part),
                    Answer::Nothing => now = wire.next(Way::Read, now).unwrap(),
                    Answer::Failed(error) => panic!("{error}"),
                    _ => {}
                }
                assert!(heard.len() <= 3 || now >= SECOND);
            }
            assert_eq!(heard, b"abcdefghijklm", "{answers:?}");
            assert_eq!(now, SECOND * 2);
        }
    }

    #[test]
    fn a_loss_is_found_where_it_is_said_and_stays() {
        for found in [Found::Writing, Found::Flushing, Found::Reading] {
            let mut wire = Wire::new(&[]);
            wire.breaks = Some(Break {
                after: 2,
                found,
                kind: io::ErrorKind::BrokenPipe,
            });
            assert!(matches!(wire.flush(SECOND), Answer::Ready(())));
            let took = wire.write(SECOND, b"abc");
            let expected = if found == Found::Writing { 2 } else { 3 };
            assert!(matches!(took, Answer::Ready(n) if n == expected));
            assert_eq!(wire.lost(), None);
            match found {
                Found::Writing => {
                    assert!(matches!(wire.flush(SECOND), Answer::Ready(())));
                    assert!(matches!(wire.write(SECOND, b"c"), Answer::Failed(_)));
                }
                Found::Flushing => {
                    assert!(matches!(wire.write(SECOND, b"d"), Answer::Ready(1)));
                    assert!(matches!(wire.flush(SECOND), Answer::Failed(_)));
                }
                Found::Reading => {
                    let (_, loss) =
                        straumr_host::stream::read_past_loss(|| read(&mut wire, SECOND));
                    assert_eq!(loss.unwrap().kind(), io::ErrorKind::BrokenPipe);
                }
            }
            assert_eq!((wire.lost(), wire.after_loss()), (Some(SECOND), 0));
            assert!(matches!(wire.close(SECOND * 2), Answer::Failed(_)));
            assert_eq!((wire.lost(), wire.after_loss()), (Some(SECOND), 1));
        }
    }

    /// Longer than bytes that go round may, and then never again.
    #[test]
    fn a_script_is_used_up_once() {
        let mut wire = Wire::new(&[0]);
        wire.push(Duration::ZERO, b"abc");
        let held = [Cue::Interrupted, Cue::PutOff, Cue::Yielded, Cue::Nothing];
        wire.script(Side::Input, held.map(|cue| (50, cue)));
        for cue in held {
            for _ in 0..50 {
                assert!(wire.waiting(SECOND));
                let answer = read(&mut wire, SECOND);
                let followed = match cue {
                    Cue::Interrupted => matches!(answer, Answer::Interrupted),
                    Cue::PutOff => matches!(answer, Answer::PutOff),
                    Cue::Yielded => matches!(answer, Answer::Yielded),
                    _ => matches!(answer, Answer::Nothing),
                };
                assert!(followed, "{cue:?} {answer:?}");
            }
        }
        // In place of the one before, of which nothing is left.
        wire.script(
            Side::Input,
            [(1, Cue::Take(1)), (0, Cue::Over), (1, Cue::Take(9))],
        );
        assert!(matches!(read(&mut wire, SECOND), Answer::Ready(part) if part == b"a"));
        assert!(matches!(read(&mut wire, SECOND), Answer::Ready(part) if part == b"bc"));
        assert_eq!(wire.counts.short, 1, "the second had room for more");
        assert!(!wire.waiting(SECOND));
        for _ in 0..9 {
            assert!(matches!(read(&mut wire, SECOND), Answer::Nothing));
        }
        // The other side has no script.
        assert!(matches!(wire.write(SECOND, b"x"), Answer::Yielded));
    }

    #[test]
    fn a_script_ends_a_side_for_good() {
        for failure in [None, Some(io::ErrorKind::ConnectionReset)] {
            let cue = failure.map_or(Cue::Over, Cue::Fails);
            let mut wire = Wire::new(&[]);
            wire.push(Duration::ZERO, b"abc");
            wire.script(Side::Input, [(1, Cue::Take(1)), (1, cue)]);
            assert!(matches!(read(&mut wire, SECOND), Answer::Ready(part) if part == b"a"));
            for again in 0..3 {
                match (read(&mut wire, SECOND), failure) {
                    (Answer::Ready(part), None) => assert!(part.is_empty()),
                    (Answer::Failed(error), Some(kind)) => assert_eq!(error.kind(), kind),
                    (answer, _) => panic!("{answer:?}"),
                }
                assert!(wire.waiting(SECOND) && wire.cut_off());
                assert_eq!(wire.after_end(), again);
            }
            assert_eq!(wire.lost(), None);

            for flush in [false, true] {
                let mut wire = Wire::new(&[]);
                wire.script(Side::Output, [(1, cue)]);
                let kind = failure.unwrap_or(io::ErrorKind::WriteZero);
                if flush {
                    let failed = wire.flush(SECOND);
                    assert!(matches!(failed, Answer::Failed(error) if error.kind() == kind));
                } else {
                    match (wire.write(SECOND, b"x"), failure) {
                        (Answer::Ready(0), None) => {}
                        (Answer::Failed(error), Some(_)) => assert_eq!(error.kind(), kind),
                        (answer, _) => panic!("{answer:?}"),
                    }
                }
                assert_eq!((wire.lost(), wire.after_loss()), (Some(SECOND), 0));
                let failed = wire.write(SECOND, b"x");
                assert!(matches!(failed, Answer::Failed(error) if error.kind() == kind));
                assert_eq!(wire.after_loss(), 1);
                assert_eq!(wire.output(), b"");
            }
        }
    }

    #[test]
    fn a_read_after_the_end_is_counted() {
        let mut wire = Wire::new(&[]);
        wire.end(Duration::ZERO, End::Eof);
        for again in 0..3 {
            assert!(matches!(read(&mut wire, SECOND), Answer::Ready(part) if part.is_empty()));
            assert_eq!(wire.after_end(), again);
        }
    }

    #[test]
    fn only_a_flush_that_succeeds_passes_output_on() {
        let mut wire = Wire::new(&[]);
        wire.script(Side::Output, [(1, Cue::Take(2)), (1, Cue::Nothing)]);
        assert!(matches!(wire.write(SECOND, b"abc"), Answer::Ready(2)));
        assert!(matches!(wire.flush(SECOND), Answer::Nothing));
        assert_eq!(wire.take_flushed(), b"");
        assert!(matches!(wire.flush(SECOND), Answer::Ready(())));
        assert!(matches!(wire.write(SECOND, b"c"), Answer::Ready(1)));
        assert_eq!(wire.take_flushed(), b"ab");
        assert_eq!(wire.take_flushed(), b"");
        assert!(matches!(wire.flush(SECOND), Answer::Ready(())));
        assert_eq!(wire.take_flushed(), b"c");
        assert_eq!(wire.take_output(), b"abc");
    }

    #[test]
    fn cyclic_answers_and_silent_wakes() {
        for byte in 0..=255 {
            for silent in [true, false] {
                let mut wire = Wire::new(&[byte]);
                if !silent {
                    wire = wire.without_yields();
                }
                for call in 0..=HELD {
                    let result = wire.write(Duration::ZERO, &[0; 20]);
                    match byte {
                        0..=19 if silent && call < HELD => {
                            assert!(matches!(result, Answer::Yielded));
                        }
                        0..=39 if call < HELD => assert!(matches!(result, Answer::PutOff)),
                        40..=59 if call < HELD => assert!(matches!(result, Answer::Interrupted)),
                        60..=159 => {
                            assert!(
                                matches!(result, Answer::Ready(n) if n == 1 + usize::from(byte % 16))
                            );
                        }
                        _ => assert!(matches!(result, Answer::Ready(20))),
                    }
                }
                wire.script(Side::Output, [(1, Cue::Yielded)]);
                assert_eq!(
                    matches!(wire.flush(Duration::ZERO), Answer::Yielded),
                    silent
                );
            }
        }
    }

    #[test]
    fn output_waits_for_room() {
        let mut wire = Wire::new(&[]);
        wire.full = Some(Full {
            after: 2,
            until: SECOND.into(),
        });
        assert!(matches!(
            wire.write(Duration::ZERO, b"abc"),
            Answer::Ready(2)
        ));
        assert!(matches!(wire.write(Duration::ZERO, b"c"), Answer::Nothing));
        assert!(matches!(wire.flush(Duration::ZERO), Answer::Nothing));
        assert_eq!(wire.next(Way::Write, Duration::ZERO), Some(SECOND));
        assert!(matches!(wire.write(SECOND, b"c"), Answer::Ready(1)));
        assert_eq!(wire.take_output(), b"abc");
        assert_eq!(wire.take_output(), b"");
        assert_eq!(wire.output(), b"abc");
    }
}
