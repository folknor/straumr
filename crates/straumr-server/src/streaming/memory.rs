use super::drive::*;
use super::established::{Established, Http2};
use super::*;
#[cfg(feature = "h2")]
use crate::time::Deadline;
use crate::time::Wait;
use crate::{
    ConnectionError,
    failure::Failed,
    goodbye::Goodbye,
    life::Life,
    time::{Halt, Transfer},
};
#[cfg(test)]
use futures_lite::future::block_on;
#[cfg(feature = "h2")]
use std::task::{self, Poll};
use std::{convert::Infallible, io};

pub(super) struct Memory<'a, W>(pub &'a [u8], pub W, pub Life);
impl<W: io::Write> Memory<'_, W> {
    fn append(&mut self, b: &[u8]) -> io::Result<()> {
        self.1.write_all(b)
    }
}
struct Limited {
    bytes: Vec<u8>,
    limit: usize,
}
impl io::Write for Limited {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.len() > self.limit - self.bytes.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let needed = self.bytes.len() + b.len();
        if needed > self.bytes.capacity() {
            // Grow geometrically for streamed replies without reserving past the wire limit.
            let capacity = self
                .bytes
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(self.limit);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(io::Error::other)?;
        }
        self.bytes.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[cfg(test)]
#[cfg(feature = "h2")]
pub(in crate::streaming) fn memory_link() -> impl h2::Link {
    Memory(&[], Vec::new(), Life::default())
}
impl<W: io::Write + Send> Sources for Memory<'_, W> {
    fn patience(&self) -> crate::streaming::quiet::Terms {
        None
    }
    type Inline = Infallible;
}
impl<'a, W: io::Write + Send> Wire for Memory<'a, W> {
    type Http2 = &'a Http2;
    /// App::exchange returns bytes only.
    type Handoff = Infallible;
    fn life(&self) -> &Life {
        &self.2
    }
    /// All of the input is there, and its end is nobody's departure.
    #[cfg(feature = "h2")]
    async fn multiplex(self, http2: Self::Http2, mut start: h2::Start<'_>) -> Result<(), Failed> {
        start.cfg.on_disconnect = OnDisconnect::Ignore;
        h2::serve(self, http2, start).await
    }
    #[cfg(not(feature = "h2"))]
    async fn multiplex(self, never: Self::Http2) -> Result<(), Failed> {
        match *never {}
    }
    fn takes(&self, upgrade: Upgrade) -> Result<Infallible, Upgrade> {
        Err(upgrade)
    }
    async fn read(&mut self, b: &mut [u8], _: crate::time::Wait) -> Transfer<usize> {
        io::Read::read(&mut self.0, b).map_err(Halt::Lost)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Wait,
        _shrink: &mut (dyn FnMut() + Send),
    ) -> Transfer<usize> {
        // In-memory input is immediately available or already at EOF, so
        // there is never an idle wait to free the buffers for.
        self.read(b, deadline).await
    }
    async fn write(&mut self, b: &[u8], _: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        self.append(b).map_err(Halt::Lost)
    }
    async fn close(&mut self, _: Goodbye) -> Result<(), Failed> {
        Ok(())
    }
}
#[cfg(feature = "h2")]
impl<W: io::Write + Send> h2::Stay for Memory<'_, W> {
    fn poll_wait(&mut self, _: &mut task::Context<'_>, _: Deadline) -> Poll<()> {
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut task::Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
#[cfg(feature = "h2")]
impl<W: io::Write + Send> h2::Link for Memory<'_, W> {
    type Wire = Self;
    type Left = Self;
    fn wire(&mut self) -> &mut Self {
        self
    }
    fn poll_read(&mut self, _: &mut task::Context<'_>, b: &mut [u8]) -> h2::Operation<usize> {
        Poll::Ready(crate::time::step(io::Read::read(&mut self.0, b)))
    }
    fn poll_write(&mut self, _: &mut task::Context<'_>, b: &[u8]) -> h2::Operation<usize> {
        Poll::Ready(crate::time::step(self.append(b).map(|()| b.len())))
    }
    fn poll_flush(&mut self, _: &mut task::Context<'_>) -> h2::Operation<()> {
        Poll::Ready(Ok(crate::time::Step::Done(())))
    }
    fn poll_evicted(&mut self, _: &mut task::Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn release(self) -> Self {
        self
    }
}
pub(crate) async fn bounded(
    app: &dyn Service,
    input: &[u8],
    config: Config,
    limit: usize,
) -> Result<Vec<u8>, ConnectionError> {
    let mut sink = Limited {
        bytes: Vec::new(),
        limit,
    };
    exchange(app, input, config, &mut sink).await?;
    Ok(sink.bytes)
}

pub(crate) async fn exchange(
    app: &dyn Service,
    input: &[u8],
    config: Config,
    sink: &mut (impl io::Write + Send),
) -> Result<(), ConnectionError> {
    let life = Life::own(
        &config.transport,
        config.transport.clocks.now(),
        Whose::default(),
        Default::default(),
    );
    let wire = Memory(input, sink, life.clone());
    let threads = Threads::shared();
    let mut info = ContextInfo::default();
    let begin = Established::Cleartext.begin(&config);
    let served = drive(wire, begin, app, &config, &mut info, &threads).await;
    if let Some(end) = life.result() {
        return end.map_err(|failed| failed.ended(life.current()));
    }
    let served = served.map(|done| {
        if let Some((.., never)) = done {
            match never {}
        }
    });
    served.map_err(|failed| failed.ended(life.current()))
}

#[test]
fn memory_exchange_bounds_all_wire_output() {
    use crate::{BodyLimit, FinalStatus, Method};
    let app = App::default();
    let request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(2);
    let mut bytes = Vec::new();
    block_on(app.exchange_into(&request, Config::default(), &mut bytes)).unwrap();
    assert_eq!(bytes.windows(9).filter(|s| *s == b"HTTP/1.1 ").count(), 2);
    let limit = bytes.len();
    assert_eq!(
        block_on(app.exchange_bounded(&request, Config::default(), limit))
            .unwrap()
            .len(),
        limit
    );
    assert!(block_on(app.exchange_bounded(&request, Config::default(), limit - 1)).is_err());
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Reply::stream(FinalStatus::OK, None, futures_lite::io::repeat(1))
        }),
    );
    assert!(block_on(app.exchange_bounded(&request, Config::default(), 4096)).is_err());
}

#[cfg(test)]
use crate::web::App;
