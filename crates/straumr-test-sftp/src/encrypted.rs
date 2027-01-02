//! Scripted duplex transport. Flush commits one client packet. A cut can
//! release just the first wire byte of an answer before the tag settles.
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use straumr_host::stream::{
    BoundedIo,
    transport::{TransportWaits, Way},
};
use straumr_sftp::proto::kinds;
use straumr_ssh::exchange::fixture;
use straumr_test_support::HandClock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub enum Case {
    Normal,
    Denied,
    Eof,
    StallClose,
    LateHandshake,
    LateVersion,
    NoStatus,
    Nonzero,
    Signal,
    ShortVersion,
    Idle,
    Early,
    Retry,
    Lost,
    Interrupted,
    Cancel,
}

#[derive(Default)]
pub struct Trace {
    pub cut: AtomicBool,
    pub dropped: AtomicBool,
    pub closed: AtomicBool,
}

pub struct Stream {
    peer: fixture::Peer,
    input: VecDeque<u8>,
    output: Vec<u8>,
    request: Vec<u8>,
    case: Case,
    tail: usize,
    race: Vec<u8>,
    ready: bool,
    eof: bool,
    clock: Option<Arc<HandClock>>,
    trace: Arc<Trace>,
    size: u64,
}

pub fn pair(
    case: Case,
    tail: usize,
    clock: Option<Arc<HandClock>>,
) -> (Stream, fixture::Config, Arc<Trace>) {
    let (mut peer, settings) = fixture::pair();
    peer.refuse_login = matches!(case, Case::Denied);
    let trace = Arc::new(Trace::default());
    (
        Stream {
            peer,
            input: VecDeque::new(),
            output: vec![],
            request: vec![],
            case,
            tail,
            race: vec![],
            ready: false,
            eof: false,
            clock,
            trace: Arc::clone(&trace),
            size: 0,
        },
        settings,
        trace,
    )
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.trace.dropped.store(true, Ordering::Release);
    }
}
fn field(data: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    v.extend(data);
    v
}
fn reply(kind: u8, id: &[u8], body: &[u8]) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend(id);
    v.extend(body);
    field(&v)
}
fn status(id: &[u8]) -> Vec<u8> {
    reply(kinds::STATUS, id, &[0; 12])
}
impl Stream {
    fn message(&mut self, body: &[u8]) {
        self.input.extend(self.peer.seal(body));
    }
    fn data(&mut self, v: &[u8]) -> Vec<u8> {
        let mut body = vec![94, 0, 0, 0, 0];
        body.extend(field(v));
        self.peer.seal(&body)
    }
    fn answer(&mut self, body: &[u8]) {
        let wire = self.data(body);
        self.input.extend(wire);
    }
    fn advance(&self) {
        self.clock
            .as_ref()
            .unwrap()
            .advance(Duration::from_secs(120));
    }
    fn serve(&mut self, packet: &[u8]) {
        let id = &packet[1..5];
        match packet[0] {
            kinds::INIT => {
                assert_eq!(id, 3u32.to_be_bytes());
                let version = field(&[kinds::VERSION, 0, 0, 0, 3]);
                if matches!(self.case, Case::ShortVersion) {
                    self.answer(&version[..7]);
                    self.eof = true;
                    return;
                }
                self.answer(&version);
                self.ready = true;
                if matches!(self.case, Case::Early) {
                    let wire = self.data(&status(&[0; 4]));
                    self.input.push_back(wire[0]);
                    self.race = wire[1..].to_vec();
                }
            }
            kinds::REMOVE => {
                if matches!(self.case, Case::Eof) {
                    self.eof = true;
                } else if matches!(self.case, Case::Idle) {
                    self.message(b"\x5f\0\0\0\0\0\0\0\x01\0\0\0\x01x");
                } else if self.race.is_empty() {
                    self.answer(&status(id));
                } else {
                    self.input.extend(self.race.drain(..));
                }
            }
            kinds::OPEN => self.answer(&reply(kinds::HANDLE, id, &field(b"h"))),
            kinds::WRITE => {
                assert_eq!(&packet[5..10], field(b"h"));
                assert_eq!(&packet[10..18], self.size.to_be_bytes());
                let bytes = &packet[22..];
                assert_eq!(
                    &packet[18..22],
                    u32::try_from(bytes.len())
                        .expect("packet size")
                        .to_be_bytes()
                );
                assert!(bytes.iter().all(|&b| b == 42));
                self.size += bytes.len() as u64;
                self.answer(&status(id));
            }
            kinds::FSTAT | kinds::STAT => {
                let mut attrs = 1u32.to_be_bytes().to_vec();
                attrs.extend(self.size.to_be_bytes());
                self.answer(&reply(kinds::ATTRS, id, &attrs));
            }
            kinds::CLOSE => self.answer(&status(id)),
            other => panic!("unexpected SFTP request {other}"),
        }
    }
    fn incoming(&mut self, buf: &mut [u8]) -> Option<usize> {
        if self.input.is_empty() {
            return self.eof.then_some(0);
        }
        let n = buf.len().min(self.input.len());
        for (byte, input) in buf.iter_mut().zip(self.input.drain(..n)) {
            *byte = input;
        }
        if matches!(self.case, Case::LateHandshake)
            || (self.ready && matches!(self.case, Case::LateVersion))
        {
            self.advance();
        }
        if self.ready && matches!(self.case, Case::Idle) && self.trace.cut.load(Ordering::Acquire) {
            self.advance();
        }
        Some(n)
    }
}
impl BoundedIo for Stream {
    fn bounded(&self) -> bool {
        true
    }
}
impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(n) = self.incoming(buf) {
            return Ok(n);
        }
        let waits = TransportWaits::default();
        let clock = self.clock.as_ref().map_or_else(
            || straumr_host::BlockingClock::system().clock().clone(),
            HandClock::handle,
        );
        let u = waits.until(
            Way::Read,
            &straumr_base::time::Cutoff::after(clock, straumr_base::time::Timeout::Off),
        );
        if self.clock.is_none() && matches!(self.case, Case::StallClose) {
            let wait = u
                .end()
                .left(straumr_base::time::Reading::system())
                .ok_or(io::ErrorKind::InvalidInput)?
                .capped(Duration::from_secs(5));
            if !wait.is_zero() {
                // real-time: this peer models a silent socket until the system deadline of a blocking workload.
                std::thread::sleep(wait);
            }
        }
        Err(waits.nothing_by(&u))
    }
}
impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.ready && self.tail > 0 {
            if !self.trace.cut.swap(true, Ordering::AcqRel) {
                let n = bytes.len() - self.tail;
                self.output.extend(&bytes[..n]);
                if !matches!(self.case, Case::Early | Case::Idle) {
                    self.message(b"\x5f\0\0\0\0\0\0\0\x01\0\0\0\x01x");
                }
                return Ok(n);
            }
            assert_eq!(bytes.len(), self.tail);
            self.tail = 0;
            match self.case {
                Case::Lost => return Err(io::ErrorKind::BrokenPipe.into()),
                Case::Interrupted => panic!("lost final offer"),
                Case::Retry => return Err(io::ErrorKind::Interrupted.into()),
                _ => {}
            }
        }
        self.output.extend(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.output.is_empty() {
            return Ok(());
        }
        let mut out = Vec::new();
        let body = self.peer.accept(&mut self.output, &mut out);
        self.output.clear();
        self.input.extend(out);
        if let Some(body) = body {
            match body[0] {
                94 => {
                    let bytes = &body[9..];
                    let mut adjust = vec![93, 0, 0, 0, 0];
                    adjust.extend_from_slice(&body[5..9]);
                    if self.race.is_empty() {
                        self.message(&adjust);
                    }
                    self.request.extend(bytes);
                    while let Some(len) = self.request.first_chunk::<4>() {
                        let n = 4 + u32::from_be_bytes(*len) as usize;
                        if self.request.len() < n {
                            break;
                        }
                        let packet = self.request.drain(..n).collect::<Vec<_>>();
                        self.serve(&packet[4..]);
                    }
                }
                96 => {
                    if matches!(self.case, Case::Signal) {
                        let mut stderr = vec![95, 0, 0, 0, 0, 0, 0, 0, 1];
                        stderr.extend(field(&vec![b'x'; straumr_ssh::limits::STDERR_TAIL]));
                        self.message(&stderr);
                        self.message(b"\x5f\0\0\0\0\0\0\0\x01\0\0\0\x04end\n");
                    }
                    self.message(&[96, 0, 0, 0, 0]);
                    if !matches!(self.case, Case::StallClose) {
                        match self.case {
                            Case::NoStatus => {}
                            Case::Signal => self.message(b"\x62\0\0\0\0\0\0\0\x0bexit-signal\0\0\0\0\x04TERM\0\0\0\0\x03bye\0\0\0\0"),
                            Case::Nonzero => self.message(b"\x62\0\0\0\0\0\0\0\x0bexit-status\0\0\0\0\x07"),
                            _ => self.message(b"\x62\0\0\0\0\0\0\0\x0bexit-status\0\0\0\0\0"),
                        }
                        self.message(&[97, 0, 0, 0, 0]);
                    }
                }
                97 => self.trace.closed.store(true, Ordering::Release),
                93 => {}
                _ => panic!("unexpected channel message"),
            }
        }
        Ok(())
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(n) = self.incoming(buf.initialize_unfilled()) {
            buf.advance(n);
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.case, Case::Cancel) && self.trace.cut.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        Poll::Ready(self.write(bytes))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.flush())
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
