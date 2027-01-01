//! The clients' side, in its own process.

use straumr_bench::wire::Version;

use super::{DONE, ORDINARY, PROTOCOL, Plan, STALLED, State, pattern, step_limit};
use crate::common::{Args, Failure, Outcome};
use std::io::{self, BufRead as _, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixStream};
use straumr_http_core::h2::conn::{
    ClientConn, Config as H2Config, Event as H2Event, RequestMarks, RequestParts,
};
use straumr_http_core::h2::frame::StreamId;
use straumr_http_core::{Authority, OriginForm, Scheme};
use straumr_server::Method;

trait Io: Read + Write {}
impl<S: Read + Write> Io for S {}

/// A connection that carries one exchange at a time.
struct Connection {
    io: Box<dyn Io>,
    h2: Option<Box<ClientConn>>,
    /// The request that is not answered yet.
    stream: Option<StreamId>,
}

fn connect(address: &str) -> io::Result<Box<dyn Io>> {
    if let Some(name) = address.strip_prefix('@') {
        let socket = UnixStream::connect_addr(&UnixAddr::from_abstract_name(name)?)?;
        #[expect(clippy::disallowed_methods, reason = "the server keeps it open")]
        socket.set_read_timeout(Some(step_limit()))?; // held-peer
        return Ok(Box::new(socket));
    }
    let address: SocketAddr = address.parse().map_err(io::Error::other)?;
    let socket = TcpStream::connect(address)?;
    #[expect(clippy::disallowed_methods, reason = "the server keeps it open")]
    socket.set_nodelay(true)?;
    #[expect(clippy::disallowed_methods, reason = "the server keeps it open")]
    socket.set_read_timeout(Some(step_limit()))?; // held-peer
    Ok(Box::new(socket))
}

impl Connection {
    fn open(address: &str, version: Version) -> Result<Self, Failure> {
        Ok(Self {
            io: connect(address).map_err(|e| format!("connecting: {e}"))?,
            h2: (version == Version::H2)
                .then(|| Box::new(ClientConn::new(H2Config::new().auto_release(true)))),
            stream: None,
        })
    }
    fn send(&mut self, data: &[u8]) -> Outcome {
        self.io
            .write_all(data)
            .map_err(|e| format!("sending: {e}").into())
    }
    fn flush(&mut self) -> Outcome {
        while let Some(conn) = &mut self.h2
            && !conn.output().is_empty()
        {
            let n = self
                .io
                .write(conn.output())
                .map_err(|e| format!("sending: {e}"))?;
            if n == 0 {
                return Err("the socket took no bytes".to_owned().into());
            }
            conn.consume_output(n)
                .map_err(|e| format!("sending: {e}"))?;
        }
        Ok(())
    }

    fn ask(&mut self, path: &str) -> Outcome {
        let Some(conn) = &mut self.h2 else {
            return self.send(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes());
        };
        let parts = RequestParts {
            target: straumr_http_core::h2::conn::RequestTarget::origin(
                Method::GET,
                Scheme::Http,
                Authority::parse("localhost").ok_or("no authority")?,
                OriginForm::parse(path).ok_or("bad path")?,
            )
            .map_err(|e| format!("a request target: {e}"))?,
            fields: &[],
            marks: RequestMarks::default(),
        };
        let sent = conn.send_request(&parts, straumr_http_core::h2::conn::AfterHeaders::End);
        self.stream = Some(sent.map_err(|e| format!("a request: {e}"))?);
        self.flush()
    }

    fn receive(&mut self, buf: &mut [u8]) -> Result<usize, Failure> {
        match self.io.read(buf).map_err(|e| format!("reading: {e}"))? {
            0 => Err("the server closed a connection".to_owned().into()),
            n => Ok(n),
        }
    }

    /// Read the reply to the last request, and check that it is a 200 with the
    /// body `expected`.
    fn answer(&mut self, expected: &[u8], buf: &mut [u8]) -> Outcome {
        let body = if self.h2.is_some() {
            self.answer_h2(buf)?
        } else {
            self.answer_h1(expected.len(), buf)?
        };
        if body == expected {
            Ok(())
        } else {
            Err(format!("a body of {} bytes is wrong", body.len()).into())
        }
    }

    /// The head of a reply, and what has come behind it.
    fn head(&mut self, buf: &mut [u8]) -> Result<(String, Vec<u8>), Failure> {
        let mut got = Vec::new();
        loop {
            let n = self.receive(buf)?;
            got.extend_from_slice(buf.get(..n).unwrap_or_default());
            let end = got.windows(4).position(|end| end == b"\r\n\r\n");
            if let Some(end) = end {
                let rest = got.split_off(end + 4);
                let head = String::from_utf8(got).map_err(|e| e.to_string())?;
                return Ok((head, rest));
            }
            if got.len() > 16 * 1024 {
                return Err("a head without an end".to_owned().into());
            }
        }
    }

    fn answer_h1(&mut self, length: usize, buf: &mut [u8]) -> Result<Vec<u8>, Failure> {
        let (head, mut body) = self.head(buf)?;
        use straumr_bench::wire::{Fields, Framing, status};
        let mut lines = head.split("\r\n");
        let code = status(lines.next().unwrap_or_default().as_bytes())?;
        let mut fields = Fields::default();
        for line in lines.take_while(|s| !s.is_empty()) {
            fields.add(line.as_bytes())?;
        }
        if code != 200 || fields.get() != Some(Framing::Length(length)) {
            return Err(format!("a reply that begins {:?}", head.lines().next()).into());
        }
        while body.len() < length {
            let n = self.receive(buf)?;
            body.extend_from_slice(buf.get(..n).unwrap_or_default());
        }
        Ok(body)
    }

    fn answer_h2(&mut self, buf: &mut [u8]) -> Result<Vec<u8>, Failure> {
        let ours = self.stream.take().ok_or("nothing was asked")?;
        let (mut body, mut accepted, mut ended) = (Vec::new(), false, false);
        while !ended {
            let n = self.receive(buf)?;
            let mut input = buf.get(..n).unwrap_or_default();
            let conn = self.h2.as_mut().ok_or("not HTTP/2")?;
            while !input.is_empty() {
                let taken = conn.feed(input);
                input = input.get(taken..).unwrap_or_default();
                let mut moved = taken > 0;
                while let Some(event) = conn.poll().map_err(|e| format!("HTTP/2: {e}"))? {
                    moved = true;
                    match event {
                        H2Event::Response {
                            stream,
                            status,
                            end_stream,
                            ..
                        } if stream == ours => {
                            accepted = status.status.as_u16() == 200;
                            ended = end_stream;
                        }
                        H2Event::Data {
                            stream,
                            data,
                            end_stream,
                        } if stream == ours => {
                            body.extend_from_slice(data);
                            ended = end_stream;
                        }
                        // A server that stops says so, and answers all the same.
                        H2Event::GoAway { .. } => {}
                        event => return Err(format!("not expected: {event:?}").into()),
                    }
                }
                if !moved {
                    return Err("the connection stopped taking input".to_owned().into());
                }
            }
            self.flush()?;
        }
        if accepted {
            Ok(body)
        } else {
            Err("the server did not answer 200".to_owned().into())
        }
    }

    fn upgrade(&mut self, buf: &mut [u8]) -> Outcome {
        let request = format!(
            "GET /session HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: {PROTOCOL}\r\n\r\n"
        );
        self.send(request.as_bytes())?;
        let (head, rest) = self.head(buf)?;
        if head.starts_with("HTTP/1.1 101 ") && rest.is_empty() {
            Ok(())
        } else {
            Err(format!("no session: {:?}", head.lines().next()).into())
        }
    }

    /// Have a message sent back that no other is like.
    fn echo(&mut self, round: usize, index: usize) -> Outcome {
        let message = format!("round {round} of connection {index}\n");
        self.send(message.as_bytes())?;
        let mut back = vec![0; message.len()];
        self.io
            .read_exact(&mut back)
            .map_err(|e| format!("reading an echo: {e}"))?;
        if back == message.as_bytes() {
            Ok(())
        } else {
            Err("an echo is not what was sent".to_owned().into())
        }
    }
}

/// Does as it is told, one line at a time, and says each line back when it is done.
pub(super) fn peer(args: &mut Args) -> Outcome {
    let address = args.string("address")?;
    let plan = Plan::parse(args)?;
    args.finish()?;
    let ordinary: Vec<u8> = (0..ORDINARY).map(pattern).collect();
    let expected: Vec<u8> = if plan.state == State::Stalled {
        (0..STALLED).map(pattern).collect()
    } else {
        DONE.to_vec()
    };
    let mut buf = vec![0; 64 * 1024];
    let mut all: Vec<Connection> = Vec::with_capacity(plan.connections);
    let round = |all: &mut [Connection], round: usize, buf: &mut [u8]| -> Outcome {
        for (index, connection) in all.iter_mut().enumerate() {
            if plan.state == State::Session {
                connection.echo(round, index)?;
            } else {
                connection.ask("/")?;
                connection.answer(&ordinary, buf)?;
            }
        }
        Ok(())
    };
    for order in io::stdin().lock().lines() {
        let order = order.map_err(|e| format!("reading orders: {e}"))?;
        match super::Order::parse(&order)? {
            super::Order::Warm => {
                let mut connection = Connection::open(&address, plan.version)?;
                connection.ask("/")?;
                connection.answer(&ordinary, &mut buf)?;
            }
            super::Order::Open => {
                for index in 0..plan.connections {
                    let mut connection = Connection::open(&address, plan.version)?;
                    match plan.state {
                        State::Idle => {
                            connection.ask("/")?;
                            connection.answer(&ordinary, &mut buf)?;
                        }
                        State::Session => {
                            connection.upgrade(&mut buf)?;
                            connection.echo(0, index)?;
                        }
                        _ => connection.ask("/wait")?,
                    }
                    all.push(connection);
                }
            }
            super::Order::First => round(&mut all, 1, &mut buf)?,
            super::Order::Last => round(&mut all, 2, &mut buf)?,
            super::Order::Finish => {
                for connection in &mut all {
                    connection.answer(&expected, &mut buf)?;
                }
            }
            super::Order::Close => all.clear(),
        }
        let mut out = io::stdout().lock();
        writeln!(out, "{order}")
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
