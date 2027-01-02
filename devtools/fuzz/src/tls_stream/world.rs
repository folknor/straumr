//! The transport under the stream, with a live peer at its other end.
//!
//! It keeps the account of the peer: what that said, in which records, and what was done to them
//! on the way. The peer gets what was written only once it is flushed.

use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{self, ErrorKind, Read, Write},
    panic::resume_unwind,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use straumr_fuzz_engine::wire::{Answer, End, Side, Wire};
use straumr_host::stream::transport::TransportWaits;
use straumr_tls::tls::{AlertDescription, Connection, Error, ProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::script::{Deed, Finale, Forgery};

/// Interruptions that one poll, or one step of a handshake, takes in each direction before it
/// puts the caller off, and how often it reads.
pub const SHARE: usize = 32;
/// The most that one write takes, which goes into one record.
pub const RECORD: usize = 1 << 14;
const NOW: Duration = Duration::ZERO;

/// The panic of the transport, which no other is taken for.
pub struct Thrown;

/// What each direction carries. No two places near each other look the same.
pub fn pattern(input: bool, at: usize) -> u8 {
    let [a, b, c, ..] = at.to_le_bytes();
    let salt = if input { 0x5a } else { 0xc3 };
    a.wrapping_mul(167) ^ b.wrapping_mul(59) ^ c ^ salt
}

/// Output since the last successful read. Only when that input proves
/// fatal do these calls belong to the final attempt.
#[derive(Default)]
pub struct Reply {
    pub attempted_write: bool,
    pub writes: usize,
    pub interrupted: usize,
    pub stalled: bool,
}

/// What was asked of the transport in one call or poll of the stream.
#[derive(Default)]
pub struct Call {
    /// A plain asynchronous read, whose search for input ends by itself after a loss.
    pub searches: bool,
    /// A blocking read that is to end with the news of a loss.
    pub until_loss: bool,
    /// Reads that gave something.
    pub reads: usize,
    pub input_calls: usize,
    pub output_calls: usize,
    /// Calls that came to nothing, whatever the reason.
    pub input_vain: usize,
    pub output_vain: usize,
    pub interrupted: usize,
    pub last_look: Option<Look>,
    pub flushes: usize,
    pub writes: usize,
    pub reply: Reply,
    /// Output found no room before the first flush that succeeded.
    pub stuck_first: bool,
    /// How much the peer had by that flush.
    pub heard_then: Option<usize>,
    /// The output of an asynchronous stream has no room, and its waker is kept.
    pub waits_for_room: bool,
    /// A blocking call has waited for room, and whether all was flushed since.
    pub barred: Option<bool>,
    /// Something was read after the output was lost.
    pub read_after_loss: bool,
    /// Input was looked for while nothing may wait.
    pub suspended: bool,
    /// The last call that a blocking stream was told to make again.
    pub refused: Option<Side>,
}

/// Whether a loss of output is one that a reader hears of. One of nothing but our goodbye is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loss {
    Counts,
    /// All that went before was out when the goodbye was made.
    OfGoodbye,
    /// An answer to the peer may have been between the two.
    Unsure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Something,
    Nothing,
    PutOff,
    Interrupted,
    Over,
}

/// How the transport ended the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Told {
    Over,
    Failed(ErrorKind),
}

/// What the stream can know from so many bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    Open,
    Closed,
    Alert(AlertDescription),
}

pub struct World {
    pub wire: Wire,
    pub peer: Connection,
    /// It has neither sent nor got a fatal alert.
    pub alive: bool,
    /// The fatal alert that it got.
    pub alert: Option<AlertDescription>,
    /// The application data that it got.
    pub heard: usize,
    version: ProtocolVersion,

    /// Bytes on their way to the stream, and those that it took.
    pub sent: usize,
    pub given: usize,
    /// What arrives as one.
    together: Vec<u8>,
    /// The latter, for the witness to take.
    pub fresh: Vec<u8>,
    /// Application data of the peer.
    pub said: usize,
    /// Where each piece of it ends on the wire, and how much it is until there.
    pieces: Vec<(usize, usize)>,
    last: Option<(usize, Said)>,
    /// The peer has shaken hands, and what follows is up to the plot.
    pub opened: Option<usize>,
    pub plot: VecDeque<Deed>,
    gate: Option<usize>,
    updates: usize,
    /// A byte to change on the way, by its place and with this mask.
    pub bend: Option<(usize, u8)>,
    drop_next: bool,
    last_record: Vec<u8>,
    /// From here on nothing is what the peer has said.
    pub interfered: Option<usize>,
    /// A byte was changed that no key protects and nobody has to look at.
    pub scratched: bool,

    pub call: Call,
    /// With it the driver is a blocking one.
    pub blocking: Option<Blocking>,
    pub shaking: bool,
    wakers: [Option<Waker>; 2],
    /// The transport has failed for the output, by an error.
    pub lost: Option<ErrorKind>,
    pub panicked: bool,
    pub told: Option<Told>,
    pub loss: Option<Loss>,
    /// A goodbye was asked for: whether anything was owed then, and what was flushed by then.
    pub leaving: Option<(bool, usize)>,
    /// Looks since the last input of a read that searches after a loss: those that found nothing,
    /// and those that were put off.
    pub search: [usize; 2],
    /// Nobody may read any more, or do anything.
    pub deaf: bool,
    pub over: bool,
    /// The next close says that there is nothing to close.
    pub gone: bool,
    /// What the close of the transport came to, and whether a flush has confirmed it.
    pub closed: Option<bool>,
    pub flushes: usize,
    /// It took something that it was not asked to pass on yet.
    pub unflushed: bool,
}

pub struct Blocking {
    /// How it says that nothing has come.
    pub silence: ErrorKind,
    /// It can be asked not to wait.
    pub waits: Option<TransportWaits>,
    /// Calls of the handshake that come to nothing are told, which ends it.
    pub strict: bool,
}

/// The transport as the stream has it.
#[derive(Clone)]
pub struct Lent(pub Rc<RefCell<World>>);

impl World {
    pub fn new(
        wire: Wire,
        peer: Connection,
        version: ProtocolVersion,
        blocking: Option<Blocking>,
    ) -> Self {
        Self {
            wire,
            peer,
            alive: true,
            alert: None,
            heard: 0,
            version,
            sent: 0,
            given: 0,
            together: Vec::new(),
            fresh: Vec::new(),
            said: 0,
            pieces: Vec::new(),
            last: None,
            opened: None,
            plot: VecDeque::new(),
            gate: None,
            updates: 0,
            bend: None,
            drop_next: false,
            last_record: Vec::new(),
            interfered: None,
            scratched: false,
            call: Call::default(),
            blocking,
            shaking: true,
            wakers: [None, None],
            lost: None,
            panicked: false,
            told: None,
            loss: None,
            leaving: None,
            search: [0; 2],
            deaf: false,
            over: false,
            gone: false,
            closed: None,
            flushes: 0,
            unflushed: false,
        }
    }

    /// The application data and the last word of the peer in the first `given` bytes.
    pub fn truth(&self, given: usize) -> (usize, Said) {
        let until = self.interfered.map_or(given, |at| given.min(at));
        let data = self.pieces.iter().rev().find(|&&(end, _)| end <= until);
        let last = self.last.filter(|&(end, _)| end <= until);
        (
            data.map_or(0, |&(_, said)| said),
            last.map_or(Said::Open, |(_, last)| last),
        )
    }

    /// Puts whole records of the peer on their way, less what is done to them.
    fn pass(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            straumr_fuzz_engine::turn();
            let len = 5 + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            let (record, behind) = rest.split_at(len);
            rest = behind;
            if std::mem::take(&mut self.drop_next) {
                self.interfere();
                continue;
            }
            let mut record = record.to_vec();
            if let Some((at, mask)) = self.bend
                && let Some(within) = at.checked_sub(self.sent)
                && within < len
            {
                self.bend = None;
                record[within] ^= mask;
                // The version of a record without protection is for nobody.
                if self.opened.is_none() && (1..=2).contains(&within) && record[0] != 23 {
                    self.scratched = true;
                } else {
                    self.interfere();
                }
            }
            self.push(&record);
            self.last_record = record;
        }
    }
    fn push(&mut self, bytes: &[u8]) {
        self.sent += bytes.len();
        self.together.extend_from_slice(bytes);
    }
    fn interfere(&mut self) {
        self.interfered.get_or_insert(self.sent);
    }
    pub fn untouched(&self) -> bool {
        self.interfered.is_none() && !self.scratched
    }

    /// The peer takes in what was flushed, and does what it has to do.
    fn respond(&mut self) {
        let flushed = self.wire.take_flushed().to_vec();
        if self.alive && !flushed.is_empty() {
            match self.peer.feed(&flushed) {
                Ok(_) => {}
                Err(error) => {
                    self.alive = false;
                    self.alert = error.peer_alert();
                    assert!(
                        self.alert.is_some() || !self.untouched(),
                        "the peer cannot read what the stream sent: {error}"
                    );
                }
            }
            for byte in self.peer.recv() {
                assert_eq!(byte, pattern(false, self.heard), "at {}", self.heard);
                self.heard += 1;
            }
        }
        self.go_on();
    }

    /// The peer says what it has to say by now, all at once. Only a script cuts it.
    pub fn go_on(&mut self) {
        self.speak();
        self.wire.push(NOW, &std::mem::take(&mut self.together));
    }
    fn speak(&mut self) {
        let output = self.peer.pop();
        self.pass(&output);
        if !self.alive || !self.peer.is_handshake_complete() {
            return;
        }
        self.opened.get_or_insert(self.sent);
        loop {
            straumr_fuzz_engine::turn();
            if self.gate.is_some_and(|need| self.heard < need) {
                return;
            }
            self.gate = None;
            let Some(deed) = self.plot.pop_front() else {
                return;
            };
            self.act(deed);
        }
    }

    fn act(&mut self, deed: Deed) {
        match deed {
            Deed::Say(len) => {
                let data: Vec<u8> = (self.said..self.said + len)
                    .map(|at| pattern(true, at))
                    .collect();
                if let Err(error) = self.peer.send(&data) {
                    // The answer to our goodbye is all that is left to say then.
                    let ended = self.version == ProtocolVersion::TLSv1_2
                        && self.peer.received_close_notify();
                    assert!(ended, "the peer cannot send: {error}");
                    self.plot.clear();
                    return;
                }
                let dropped = self.drop_next;
                self.flight();
                self.said += len;
                if !dropped {
                    self.pieces.push((self.sent, self.said));
                }
            }
            Deed::Update => {
                // Far from the limit of those in a row.
                if self.version == ProtocolVersion::TLSv1_3 && self.updates < 40 {
                    self.updates += 1;
                    self.peer.request_key_update().unwrap();
                    self.flight();
                }
            }
            Deed::Close => {
                self.peer.close().unwrap();
                self.end(Said::Closed);
            }
            Deed::Abort(alert) => {
                self.peer.abort_with_alert(alert);
                self.alive = false;
                self.end(Said::Alert(alert));
            }
            Deed::Gate(need) => self.gate = Some(need),
            Deed::Forge(forgery) => {
                let record = match forgery {
                    Forgery::Goodbye => vec![21, 3, 3, 0, 2, 1, 0],
                    Forgery::Alert => vec![21, 3, 3, 0, 2, 2, 40],
                    Forgery::Data => vec![23, 3, 3, 0, 5, b'f', b'o', b'r', b'g', b'e'],
                    Forgery::Sealed => [&[23, 3, 3, 0, 40][..], &[7; 40]].concat(),
                    Forgery::Again => self.last_record.clone(),
                };
                self.interfere();
                self.push(&record);
            }
            Deed::Bend(within, mask) => self.bend = Some((self.sent + within, mask)),
            Deed::Drop => self.drop_next = true,
        }
    }
    fn flight(&mut self) {
        let output = self.peer.pop();
        self.pass(&output);
    }
    fn end(&mut self, last: Said) {
        let dropped = self.drop_next;
        self.flight();
        if !dropped {
            self.last = Some((self.sent, last));
        }
        self.plot.clear();
    }

    /// Nobody can go on by himself. Whether something new comes of it.
    pub fn rest(&mut self, finale: Finale) -> bool {
        if self.gate.take().is_some() {
            self.go_on();
            return true;
        }
        if self.wire.waiting(NOW) {
            return false;
        }
        match finale {
            Finale::Silence => return false,
            _ if self.told.is_some() => return false,
            Finale::Over => self.wire.end(NOW, End::Eof),
            Finale::Fails => {
                let error = || ErrorKind::ConnectionReset.into();
                self.wire.end(NOW, End::Fails(error));
            }
        }
        true
    }
    pub fn loss_counts(&self) -> bool {
        self.loss == Some(Loss::Counts)
    }
    pub fn waiting(&self) -> bool {
        self.wire.waiting(NOW)
    }
    pub fn waker(&mut self, side: Side) -> Option<Waker> {
        self.wakers[side as usize].take()
    }
    pub fn parked(&self, side: Side) -> bool {
        self.wakers[side as usize].is_some()
    }

    /// Whether a blocking call could keep the thread waiting.
    fn may_wait(&self) -> bool {
        let waits = self.blocking.as_ref().and_then(|b| b.waits.as_ref());
        !waits.is_some_and(TransportWaits::suspended)
    }

    fn throw(&mut self) -> ! {
        self.panicked = true;
        self.over = true;
        // panic: is what the script says, and is caught by whoever called the stream.
        resume_unwind(Box::new(Thrown))
    }

    fn read(&mut self, buf: &mut [u8]) -> Answer<usize> {
        assert!(!self.over && !self.deaf, "a read after the end");
        assert!(!buf.is_empty(), "a read of nothing");
        self.call.input_calls += 1;
        if self.blocking.is_some() && self.may_wait() {
            if let Some(flushed) = self.call.barred {
                assert!(flushed || self.lost.is_some(), "it waits a second time");
                self.call.barred = None;
            }
            assert!(
                !(self.call.until_loss && self.loss_counts()),
                "it waits and has news"
            );
        }
        self.call.suspended |= self.blocking.is_some() && !self.may_wait();
        let answer = self.wire.read(NOW, buf);
        assert_eq!(self.wire.after_end(), 0, "a read after the end");
        let searches = self.call.searches && self.loss_counts();
        let look = match &answer {
            Answer::Ready(0) => {
                self.told = Some(Told::Over);
                Look::Over
            }
            Answer::Ready(n) => {
                self.fresh.extend_from_slice(&buf[..*n]);
                self.given += n;
                self.call.reads += 1;
                // This orders events within the driver call. A timestamp
                // on the wire cannot order two operations at the same time.
                self.call.read_after_loss = self.lost.is_some();
                self.call.reply = Reply::default();
                self.search = [0; 2];
                Look::Something
            }
            Answer::Nothing | Answer::Yielded => {
                self.search[0] += usize::from(searches);
                Look::Nothing
            }
            Answer::PutOff => {
                self.search[1] += usize::from(searches);
                Look::PutOff
            }
            Answer::Interrupted => {
                self.call.interrupted += 1;
                // The look was given up with the last of them.
                let given_up = self.call.interrupted == SHARE + 1;
                self.search[1] += usize::from(searches && given_up);
                Look::Interrupted
            }
            Answer::Throw => self.throw(),
            Answer::Failed(error) => {
                self.told = Some(Told::Failed(error.kind()));
                Look::Over
            }
        };
        self.call.input_vain += usize::from(!matches!(look, Look::Something | Look::Over));
        self.call.last_look = Some(look);
        answer
    }

    fn output<T>(&mut self, call: impl FnOnce(&mut Self) -> Answer<T>) -> Answer<T> {
        assert!(!self.over, "output after the end");
        self.call.output_calls += 1;
        let waits = self.blocking.is_some() && self.may_wait();
        assert!(
            !(waits && self.call.barred.is_some()),
            "it waits for room a second time"
        );
        let answer = call(self);
        assert_eq!(self.wire.after_loss(), 0, "output after it was lost");
        match &answer {
            Answer::Ready(_) => {}
            Answer::Throw => self.throw(),
            Answer::Failed(error) => self.lose(error.kind()),
            Answer::Interrupted => {
                self.call.output_vain += 1;
                self.call.reply.interrupted += 1;
            }
            _ => {
                self.call.output_vain += 1;
                self.call.reply.stalled = true;
                self.call.stuck_first |= self.call.flushes == 0;
                if waits {
                    self.call.barred = Some(false);
                } else if let Some(flushed) = &mut self.call.barred {
                    *flushed = false;
                }
            }
        }
        answer
    }
    fn lose(&mut self, kind: ErrorKind) {
        self.lost.get_or_insert(kind);
        let loss = match self.leaving {
            None => Loss::Counts,
            Some((owed, flushes)) if owed && self.flushes == flushes => Loss::Counts,
            Some(_) if self.updates == 0 => Loss::OfGoodbye,
            Some(_) => Loss::Unsure,
        };
        self.loss.get_or_insert(loss);
        self.call.read_after_loss = false;
        self.call.stuck_first |= self.call.flushes == 0;
    }

    fn write(&mut self, bytes: &[u8]) -> Answer<usize> {
        assert!(!bytes.is_empty(), "a write of nothing");
        assert!(self.closed.is_none(), "a write after the close");
        self.call.reply.attempted_write = true;
        let answer = self.output(|world| world.wire.write(NOW, bytes));
        if let Answer::Ready(n) = answer {
            self.call.writes += 1;
            self.call.reply.writes += 1;
            self.unflushed = true;
            if n == 0 {
                self.lose(ErrorKind::WriteZero);
            }
        }
        answer
    }

    fn flush(&mut self) -> Answer<()> {
        let answer = self.output(|world| world.wire.flush(NOW));
        if matches!(answer, Answer::Ready(())) {
            self.respond();
            self.unflushed = false;
            self.flushes += 1;
            self.call.flushes += 1;
            self.call.heard_then.get_or_insert(self.heard);
            if let Some(flushed) = &mut self.call.barred {
                *flushed = true;
            }
            if let Some(confirmed) = &mut self.closed {
                *confirmed = true;
            }
        }
        answer
    }

    fn close(&mut self) -> Answer<()> {
        assert!(self.closed.is_none(), "it is closed twice");
        let answer = self.output(|world| world.wire.close(NOW));
        if !matches!(answer, Answer::Ready(())) {
            return answer;
        }
        self.closed = Some(!self.gone);
        if self.gone {
            return Answer::Failed(ErrorKind::NotConnected.into());
        }
        answer
    }

    /// Keeps the last waker of each direction, until it is used or a call of that direction has
    /// come to something. Nobody may rely on more.
    fn park<T>(&mut self, side: Side, cx: &Context<'_>, answer: Answer<T>) -> Poll<io::Result<T>> {
        if matches!(answer, Answer::Nothing) {
            self.wakers[side as usize] = Some(cx.waker().clone());
            self.call.waits_for_room |= side == Side::Output;
        } else if matches!(answer, Answer::Ready(_)) {
            self.wakers[side as usize] = None;
        }
        answer.poll(cx)
    }

    /// In a handshake that is not told of it this makes the call again itself, as a transport
    /// that blocks, and the end comes once there is nothing more. Such a handshake shows nothing of
    /// what a driver does about a refusal.
    fn asks_again<T>(&mut self, side: Side, answer: &Answer<T>) -> bool {
        let strict = self.blocking.as_ref().is_none_or(|b| b.strict);
        let vain = matches!(answer, Answer::Nothing | Answer::PutOff | Answer::Yielded);
        if !self.shaking || strict || !vain {
            return false;
        }
        self.call.barred = None;
        if side == Side::Input && !self.waiting() {
            self.wire.end(NOW, End::Eof);
        }
        true
    }

    fn no_input(&self) -> io::Error {
        let silence = self.blocking.as_ref().map(|b| b.silence);
        silence.unwrap_or(ErrorKind::WouldBlock).into()
    }
    fn no_room(&self) -> io::Error {
        match self.blocking.as_ref().and_then(|b| b.waits.as_ref()) {
            Some(waits) => waits.no_room(),
            None => ErrorKind::WouldBlock.into(),
        }
    }
}

impl Lent {
    fn blocks<T>(
        &self,
        side: Side,
        mut call: impl FnMut(&mut World) -> Answer<T>,
    ) -> io::Result<T> {
        let mut world = self.0.borrow_mut();
        loop {
            straumr_fuzz_engine::turn();
            let answer = call(&mut world);
            if world.asks_again(side, &answer) {
                continue;
            }
            if matches!(answer, Answer::Nothing | Answer::PutOff | Answer::Yielded) {
                world.call.refused = Some(side);
            }
            return match (answer, side) {
                (Answer::Nothing | Answer::PutOff | Answer::Yielded, Side::Input) => {
                    Err(world.no_input())
                }
                (Answer::Nothing | Answer::PutOff | Answer::Yielded, Side::Output) => {
                    Err(world.no_room())
                }
                (answer, _) => answer.blocking(),
            };
        }
    }
    fn polled<T>(
        &self,
        side: Side,
        cx: &Context<'_>,
        call: impl FnOnce(&mut World) -> Answer<T>,
    ) -> Poll<io::Result<T>> {
        let mut world = self.0.borrow_mut();
        let answer = call(&mut world);
        world.park(side, cx, answer)
    }
}

impl Read for Lent {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.blocks(Side::Input, |world| world.read(buf))
    }
}
impl Write for Lent {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.blocks(Side::Output, |world| world.write(bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.blocks(Side::Output, World::flush)
    }
}

impl AsyncRead for Lent {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = self.polled(Side::Input, cx, |world| {
            world.read(buf.initialize_unfilled())
        });
        read.map_ok(|n| buf.advance(n))
    }
}
impl AsyncWrite for Lent {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.polled(Side::Output, cx, |world| world.write(bytes))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polled(Side::Output, cx, World::flush)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polled(Side::Output, cx, World::close)
    }
}

impl futures_io::AsyncRead for Lent {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.polled(Side::Input, cx, |world| world.read(buf))
    }
}
impl futures_io::AsyncWrite for Lent {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.polled(Side::Output, cx, |world| world.write(bytes))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polled(Side::Output, cx, World::flush)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.polled(Side::Output, cx, World::close)
    }
}

/// A second session of the same configuration as the stream's. Its keys are the same, since
/// nothing here is random, and it gets the same bytes in other pieces.
pub struct Witness {
    conn: Connection,
    pub data: usize,
    pub error: Option<Error>,
}

impl Witness {
    pub fn new(mut conn: Connection) -> Self {
        drop(conn.pop());
        Self {
            conn,
            data: 0,
            error: None,
        }
    }
    pub fn conn(&self) -> &Connection {
        &self.conn
    }
    pub fn closed(&self) -> bool {
        self.conn.received_close_notify()
    }
    pub fn request_key_update(&mut self) {
        self.conn.request_key_update().unwrap();
        drop(self.conn.pop());
    }
    /// Takes in what the stream was given since the last time.
    pub fn hear(&mut self, bytes: &[u8]) {
        if self.error.is_some() || bytes.is_empty() {
            return;
        }
        for part in bytes.chunks(4 * RECORD) {
            let fed = self.conn.feed(part);
            for byte in self.conn.recv() {
                assert_eq!(byte, pattern(true, self.data), "at {}", self.data);
                self.data += 1;
            }
            drop(self.conn.pop());
            if let Err(error) = fed {
                self.error = Some(error);
                return;
            }
        }
    }
}
