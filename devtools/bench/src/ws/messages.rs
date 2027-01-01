//! `ws-messages`: a fixed number of messages over one connection, on the side
//! and through the driver asked for.
//!
//! * `--flow echo`: a closed loop. A batch of `--depth` messages arrives, the
//!   measured side receives all of it, then makes `--empty` receives that find
//!   nothing, and then sends as many messages back. Only the last of them lets
//!   the other end send the next batch, so the empty receives are certain and
//!   neither end can fill the buffers of the other while both write.
//! * `--flow recv`: messages arrive as fast as they are taken. One small
//!   message at the end acknowledges them.
//! * `--flow send`: messages are sent as fast as the other end takes and checks
//!   them. Its acknowledgment ends the window.
//!
//! An echo sends the received message itself where the receive gave it away
//! (`--recv owned`). Everything else that is sent is made in setup, and Tokio's
//! `send` and `feed`, which take a message for good, get a clone.
//!
//! The Tokio drivers run on a current-thread runtime. With `tokio-split` the
//! halves belong to two tasks in an echo, where a received batch goes to the
//! sender through a channel and the receiver goes back to receive at once, and
//! in a send, where the receiver waits for the acknowledgment all the time. A
//! one-way receive has one task and an idle sending half.
//!
//! A sender that fails leaves nobody waiting: its connection has failed, which
//! wakes the other half. The bench's deadline ends what is wrong otherwise.
//!
//! The connection skips the opening handshake, which has a workload of its own.

use super::peer::{self, Peer};
use super::shape::{ACK, Content, Flow, Plan, Side};
use super::wire::{Calls, Counted, Counts, Impatient, Memory, wire_limit};
use crate::common::{Args, Failure, Outcome, Report};
use crate::common::{Origin, Unit};
use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use straumr_bench::figure::field;
use straumr_host::stream::BoundedIo;
use straumr_ws::{
    Connection, ConnectionOptions, Keepalive, Limits, Message, MessageKind, NonZeroDuration,
    PreparedMessage, Received, blocking, tokio as ws,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Driver {
    Blocking,
    Tokio,
    Split,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sending {
    None,
    Each,
    Queued,
    Prepared,
}

/// What the measured side does.
struct Load {
    plan: Plan,
    into: bool,
    sending: Sending,
    empty: usize,
    keepalive: bool,
    message: Message,
    prepared: PreparedMessage,
}

impl Load {
    /// Whether an echo sends back what it received.
    fn keeps(&self) -> bool {
        self.plan.flow == Flow::Echo
            && self.plan.content != Content::Ping
            && !self.into
            && self.sending != Sending::Prepared
    }

    fn limits(plan: &Plan) -> Result<Limits, Failure> {
        let Some(frame) = plan.frame else {
            return Ok(Limits::new());
        };
        Limits::new()
            .try_with_send_frame(frame.get() as u64)
            .map_err(|e| e.to_string().into())
    }

    fn connection(&self) -> Result<Connection, Failure> {
        let mut options = ConnectionOptions::new().with_limits(Self::limits(&self.plan)?);
        if self.keepalive {
            // Armed on every connection, and due on none.
            let hour =
                NonZeroDuration::new(Duration::from_secs(3600)).ok_or("an hour is not zero")?;
            options = options.with_keepalive(
                Keepalive::new()
                    .with_ping_interval(hour)
                    .with_idle_timeout(2 * hour.get()),
            );
        }
        match self.plan.side {
            Side::Server => Ok(options.server()),
            Side::Client => options.client().map_err(|e| e.to_string().into()),
        }
    }

    /// The length and the kind. The bytes come back in an echo, where the other
    /// end compares them, and text was validated by the connection.
    fn check(&self, message: &Message) -> Outcome {
        let len = match (message, self.plan.content) {
            (Message::Text(text), Content::Text | Content::Wide) => text.len(),
            (Message::Binary(data), Content::Binary) => data.len(),
            (Message::Ping(data), Content::Ping) => data.as_ref().len(),
            _ => return Err(format!("received {message:?}").into()),
        };
        self.check_len(len)
    }

    fn check_into(&self, received: &Received, buf: &[u8]) -> Outcome {
        match (received, self.plan.content) {
            (Received::Data(MessageKind::Text), Content::Text | Content::Wide)
            | (Received::Data(MessageKind::Binary), Content::Binary) => self.check_len(buf.len()),
            (Received::Ping(data), Content::Ping) => self.check_len(data.as_ref().len()),
            _ => Err(format!("received {received:?}").into()),
        }
    }

    fn check_len(&self, len: usize) -> Outcome {
        if len == self.plan.size {
            Ok(())
        } else {
            Err(format!("received a message of {len} bytes").into())
        }
    }
}

fn check_ack(message: &Message) -> Outcome {
    match message {
        Message::Binary(data) if data == ACK => Ok(()),
        _ => Err(format!("received {message:?}, not the acknowledgment").into()),
    }
}

/// The measured window with the calls that fell into it.
struct Window {
    setup: Option<straumr_bench::window::Setup>,
    measuring: Option<straumr_bench::window::Open>,
    measured: Option<straumr_bench::window::Closed>,
    counts: Arc<Counts>,
    before: Calls,
    calls: Calls,
}

impl Window {
    fn open(&mut self) {
        self.before = self.counts.now();
        self.measuring = Some(self.setup.take().expect("one warmup").open());
    }

    fn close(&mut self) {
        self.measured = Some(self.measuring.take().expect("after warmup").close());
        let after = self.counts.now();
        self.calls = after.since(self.before);
    }

    fn empty(&self) -> u64 {
        self.counts.now().empty
    }

    /// A forced receive must have read exactly once and found nothing.
    fn found_nothing(&self, before: u64) -> Outcome {
        let reads = self.empty() - before;
        if reads == 1 {
            Ok(())
        } else {
            Err(format!("a receive found nothing in {reads} reads").into())
        }
    }
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let peer_command = crate::process::Role::WsPeer.with_plan(args)?;
    let plan = Plan::parse(args)?;
    let driver_name = args.string("driver")?;
    let driver = match driver_name.as_str() {
        "tokio-current" => Driver::Tokio,
        "tokio-split" => Driver::Split,
        "blocking" => Driver::Blocking,
        _ => return Err(args.reject("unknown driver")),
    };
    let recv = args.string("recv")?;
    let send = args.string("send")?;
    let sending = match send.as_str() {
        "queued" => Sending::Queued,
        "prepared" => Sending::Prepared,
        "each" if plan.flow == Flow::Recv || plan.content == Content::Ping => Sending::None,
        "each" => Sending::Each,
        _ => return Err(args.reject("unknown send mode")),
    };
    let empty = args.u64("empty")?;
    let keepalive = args.string("keepalive")?;
    let transport = args.string("transport")?;
    args.finish()?;
    let empty = usize::try_from(empty).map_err(|e| args.reject(e.to_string()))?;

    let limits = Load::limits(&plan)?;
    let (message, prepared) = match plan.content {
        Content::Text | Content::Wide => {
            let text = String::from_utf8(plan.payload()).map_err(|e| e.to_string())?;
            let prepared =
                PreparedMessage::new(&text, &straumr_ws::PreparationLimits::from(&limits))
                    .map_err(|e| e.to_string())?;
            (Message::Text(text), prepared)
        }
        Content::Binary | Content::Ping => {
            let data = plan.payload();
            let prepared =
                PreparedMessage::new(&data, &straumr_ws::PreparationLimits::from(&limits))
                    .map_err(|e| e.to_string())?;
            (Message::Binary(data), prepared)
        }
    };
    let load = Arc::new(Load {
        into: recv == "into",
        sending,
        empty,
        keepalive: keepalive == "armed",
        message,
        prepared,
        plan,
    });
    let counts = Arc::new(Counts::default());
    let mut window = Window {
        setup: Some(setup),
        measuring: None,
        measured: None,
        counts: Arc::clone(&counts),
        before: Calls::default(),
        calls: Calls::default(),
    };
    let peer = if transport == "tcp" {
        Some(Peer::start(peer_command)?)
    } else {
        None
    };
    if driver == Driver::Blocking {
        if let Some(peer) = &peer {
            let socket = peer::timed(peer.dial()?).map_err(|e| e.to_string())?;
            run_blocking(&load, Counted::new(socket, &counts), &mut window)?;
        } else {
            let memory = Memory::new(&load.plan);
            run_blocking(&load, Counted::new(memory, &counts), &mut window)?;
        }
    } else {
        let split = driver == Driver::Split;
        let runtime = crate::runtime::current()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(async {
            if let Some(peer) = &peer {
                let socket = peer.dial()?;
                socket.set_nonblocking(true).map_err(|e| e.to_string())?;
                let socket = tokio::net::TcpStream::from_std(socket).map_err(|e| e.to_string())?;
                run_tokio(&load, Counted::new(socket, &counts), &mut window, split).await
            } else {
                let memory = Memory::new(&load.plan);
                run_tokio(&load, Counted::new(memory, &counts), &mut window, split).await
            }
        })?;
    }
    if let Some(peer) = peer {
        peer.finish(report)?;
    }

    let plan = &load.plan;
    let Window {
        measured,
        calls:
            Calls {
                reads,
                empty: empty_reads,
                writes,
            },
        ..
    } = window;
    let measured = measured.ok_or("incomplete message window")?;
    let took = measured.duration();
    let finished = measured.finish(report);
    report.describe(field::DRIVER, driver_name);
    report.describe(field::RECV, recv);
    report.describe(field::SEND, send);
    report.measure(field::EMPTY, empty);
    report.describe(field::KEEPALIVE, keepalive);
    report.describe(field::TRANSPORT, transport);
    report.describe(field::SIDE, plan.side.name());
    report.describe(field::FLOW, plan.flow.name());
    report.describe(field::CONTENT, plan.content.name());
    report.measure(field::SIZE, plan.size);
    report.measure(
        field::FRAME,
        plan.frame.map_or(0, std::num::NonZeroUsize::get),
    );
    report.measure(field::DEPTH, plan.depth);
    report.measure(field::ASKED_MESSAGES, plan.messages);
    report.measure(field::WARMUP_MESSAGES, plan.warmup());
    let messages = plan.messages as f64;
    let seconds = took.as_secs_f64();
    report.measure(field::US_PER_MESSAGE, seconds * 1e6 / messages);
    report.measure(
        field::PAYLOAD_MB_PER_S,
        messages * plan.size as f64 / seconds / 1e6,
    );
    for (name, calls) in [
        ("reads_per_message", reads),
        ("empty_reads_per_message", empty_reads),
        ("writes_per_message", writes),
    ] {
        report.number(name, Origin::Derived, Unit::Ratio, calls as f64 / messages);
    }
    Ok(finished)
}

#[expect(clippy::needless_pass_by_value, reason = "it is given to map_err")]
fn failed(e: straumr_ws::Error) -> Failure {
    format!("the measured side: {}", straumr_proxy::WithCauses(&e)).into()
}

// ---------------------------------------------------------------------------
// Blocking

type Blocking<S> = blocking::WebSocket<Counted<S>>;

fn run_blocking<S: BoundedIo + Impatient>(
    load: &Load,
    stream: Counted<S>,
    window: &mut Window,
) -> Outcome {
    let mut ws = blocking::WebSocket::from_upgraded(stream, &[], load.connection()?);
    let plan = &load.plan;
    let depth = plan.depth as u64;
    let (warmup, total) = (plan.warmup(), plan.total());
    let mut buf = Vec::new();
    let mut held = Vec::with_capacity(plan.depth);
    match plan.flow {
        Flow::Echo => {
            for round in 0..total / depth {
                if round * depth == warmup {
                    window.open();
                }
                for _ in 0..depth {
                    blocking_receive(&mut ws, load, &mut buf, &mut held)?;
                }
                if load.empty > 0 {
                    ws.get_mut().stream.wait(false);
                    for _ in 0..load.empty {
                        let before = window.empty();
                        match ws.read() {
                            Err(e) if e.is_timeout() => {}
                            other => return Err(format!("an empty read gave {other:?}").into()),
                        }
                        window.found_nothing(before)?;
                    }
                    ws.get_mut().stream.wait(true);
                }
                blocking_send(&mut ws, load, &mut held)?;
            }
        }
        Flow::Recv => {
            for message in 0..total {
                if message == warmup {
                    window.open();
                }
                blocking_receive(&mut ws, load, &mut buf, &mut held)?;
            }
            ws.send_binary(ACK).map_err(failed)?;
        }
        Flow::Send => {
            for round in 0..total / depth {
                if round * depth == warmup {
                    window.open();
                }
                blocking_send(&mut ws, load, &mut held)?;
            }
            check_ack(&ws.read().map_err(failed)?)?;
        }
    }
    window.close();
    Ok(())
}

fn blocking_receive<S: BoundedIo>(
    ws: &mut Blocking<S>,
    load: &Load,
    buf: &mut Vec<u8>,
    held: &mut Vec<Message>,
) -> Outcome {
    if load.into {
        let received = ws.read_into(buf).map_err(failed)?;
        return load.check_into(&received, buf);
    }
    let message = ws.read().map_err(failed)?;
    load.check(&message)?;
    if load.keeps() {
        held.push(message);
    }
    Ok(())
}

/// Sends one batch: what is held, or the message made in setup.
fn blocking_send<S: BoundedIo>(
    ws: &mut Blocking<S>,
    load: &Load,
    held: &mut Vec<Message>,
) -> Outcome {
    if load.plan.content == Content::Ping {
        return Ok(());
    }
    for i in 0..load.plan.depth {
        let message = held.get(i).unwrap_or(&load.message);
        match load.sending {
            Sending::None => return Err("no outgoing data in this plan".into()),
            Sending::Each => ws.send(message).map_err(failed)?,
            Sending::Queued => ws.feed(message).map_err(|e| e.to_string())?,
            Sending::Prepared => {
                ws.feed(&load.prepared).map_err(|e| e.to_string())?;
                ws.flush().map_err(failed)?;
            }
        }
    }
    held.clear();
    if load.sending == Sending::Queued {
        ws.flush().map_err(failed)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tokio

trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for S {}

/// The same work on the whole socket and on its halves, which share no trait
/// for all of these methods.
macro_rules! tokio_work {
    ($receive:ident, $empty:ident, $From:ident, $send:ident, $To:ident) => {
        async fn $receive<S: Stream>(
            ws: &mut ws::$From<S>,
            load: &Load,
            buf: &mut Vec<u8>,
            held: &mut Vec<Message>,
        ) -> Outcome {
            const OVER: &str = "the connection is over";
            if load.into {
                let received = ws.recv_into(buf).await.ok_or(OVER)?.map_err(failed)?;
                return load.check_into(&received, buf);
            }
            let message = ws.recv().await.ok_or(OVER)?.map_err(failed)?;
            load.check(&message)?;
            if load.keeps() {
                held.push(message);
            }
            Ok(())
        }

        /// Polls one receive that finds nothing `load.empty` times. Outside of
        /// tokio's budget, since a poll without any left never reads.
        async fn $empty<S: Stream>(ws: &mut ws::$From<S>, load: &Load, window: &Window) -> Outcome {
            if load.empty == 0 {
                return Ok(());
            }
            let mut receive = pin!(ws.recv());
            let polls = poll_fn(|cx| {
                for _ in 0..load.empty {
                    let before = window.empty();
                    if let Poll::Ready(received) = receive.as_mut().poll(cx) {
                        return Poll::Ready(Err(format!("an empty poll gave {received:?}").into()));
                    }
                    window.found_nothing(before)?;
                }
                Poll::Ready(Ok(()))
            });
            tokio::task::unconstrained(polls).await
        }

        /// Sends one batch: what is held, or clones of the message made in setup.
        async fn $send<S: Stream>(
            ws: &mut ws::$To<S>,
            load: &Load,
            held: &mut Vec<Message>,
        ) -> Outcome {
            if load.plan.content == Content::Ping {
                return Ok(());
            }
            let mut held = held.drain(..);
            for _ in 0..load.plan.depth {
                if load.sending == Sending::Prepared {
                    ws.send(&load.prepared).await.map_err(failed)?;
                    continue;
                }
                let message = held.next().unwrap_or_else(|| load.message.clone());
                if load.sending == Sending::Each {
                    ws.send(message).await.map_err(failed)?;
                } else {
                    ws.feed(message).await.map_err(failed)?;
                }
            }
            if load.sending == Sending::Queued {
                ws.flush().await.map_err(failed)?;
            }
            Ok(())
        }
    };
}

tokio_work!(receive, find_nothing, WebSocket, send, WebSocket);
tokio_work!(
    receive_half,
    find_nothing_half,
    RecvHalf,
    send_half,
    SendHalf
);

async fn run_tokio<S: Stream>(
    load: &Arc<Load>,
    stream: S,
    window: &mut Window,
    split: bool,
) -> Outcome {
    let ws =
        ws::WebSocket::from_upgraded(stream, &[], load.connection()?).map_err(|e| e.to_string())?;
    if split {
        halves(load, ws, window).await
    } else {
        whole(load, ws, window).await
    }
}

/// Waits for the last message of the other end.
async fn acknowledged(
    receive: impl Future<Output = Option<Result<Message, straumr_ws::Error>>>,
) -> Outcome {
    let last = tokio::time::timeout(wire_limit(), receive)
        .await
        .map_err(|e| format!("no acknowledgment: {e}"))?;
    let last = last.ok_or("closed without an acknowledgment")?;
    check_ack(&last.map_err(failed)?)
}

async fn whole<S: Stream>(load: &Load, mut ws: ws::WebSocket<S>, window: &mut Window) -> Outcome {
    let plan = &load.plan;
    let depth = plan.depth as u64;
    let (warmup, total) = (plan.warmup(), plan.total());
    let mut buf = Vec::new();
    let mut held = Vec::with_capacity(plan.depth);
    match plan.flow {
        Flow::Echo => {
            for round in 0..total / depth {
                if round * depth == warmup {
                    window.open();
                }
                for _ in 0..depth {
                    receive(&mut ws, load, &mut buf, &mut held).await?;
                }
                find_nothing(&mut ws, load, window).await?;
                send(&mut ws, load, &mut held).await?;
            }
        }
        Flow::Recv => {
            for message in 0..total {
                if message == warmup {
                    window.open();
                }
                receive(&mut ws, load, &mut buf, &mut held).await?;
            }
            ws.send(ACK).await.map_err(failed)?;
        }
        Flow::Send => {
            for round in 0..total / depth {
                if round * depth == warmup {
                    window.open();
                }
                send(&mut ws, load, &mut held).await?;
            }
            acknowledged(ws.recv()).await?;
        }
    }
    window.close();
    Ok(())
}

async fn halves<S: Stream>(load: &Arc<Load>, ws: ws::WebSocket<S>, window: &mut Window) -> Outcome {
    let (mut from, mut to) = ws.split();
    let plan = &load.plan;
    let depth = plan.depth as u64;
    let (warmup, total) = (plan.warmup(), plan.total());
    let mut buf = Vec::new();
    let mut held = Vec::with_capacity(plan.depth);
    let over = |e: tokio::task::JoinError| format!("the sending task: {e}");
    match plan.flow {
        Flow::Echo => {
            // A message to send back, or none for one that setup made.
            let (batch, mut batches) = mpsc::channel::<Option<Message>>(plan.depth);
            let sender = tokio::spawn({
                let load = Arc::clone(load);
                async move {
                    let mut held = Vec::with_capacity(load.plan.depth);
                    for _ in 0..total / depth {
                        for _ in 0..depth {
                            let next = batches.recv().await;
                            held.extend(next.ok_or("the receiving task ended")?);
                        }
                        send_half(&mut to, &load, &mut held).await?;
                    }
                    Ok::<_, Failure>(to)
                }
            });
            'rounds: for round in 0..total / depth {
                if round * depth == warmup {
                    window.open();
                }
                for _ in 0..depth {
                    receive_half(&mut from, load, &mut buf, &mut held).await?;
                }
                find_nothing_half(&mut from, load, window).await?;
                let mut held = held.drain(..);
                for _ in 0..depth {
                    if batch.send(held.next()).await.is_err() {
                        // The sender has failed, and says why below.
                        break 'rounds;
                    }
                }
            }
            drop(batch);
            let _to = sender.await.map_err(over)??;
        }
        Flow::Recv => {
            for message in 0..total {
                if message == warmup {
                    window.open();
                }
                receive_half(&mut from, load, &mut buf, &mut held).await?;
            }
            to.send(ACK).await.map_err(failed)?;
        }
        Flow::Send => {
            let send_all = |mut to: ws::SendHalf<S>, messages: u64| {
                let load = Arc::clone(load);
                tokio::spawn(async move {
                    let mut none = Vec::new();
                    for _ in 0..messages / depth {
                        send_half(&mut to, &load, &mut none).await?;
                    }
                    Ok::<_, Failure>(to)
                })
            };
            let to = send_all(to, warmup).await.map_err(over)??;
            window.open();
            let sender = send_all(to, plan.messages);
            // Waits all the time that the other half sends.
            let last = from.recv().await;
            let _to = sender.await.map_err(over)??;
            acknowledged(std::future::ready(last)).await?;
        }
    }
    window.close();
    Ok(())
}
