use super::*;

pub(super) struct Memory<'a, W>(pub &'a [u8], pub W, pub Option<&'a mut Phase>);
impl<W: io::Write> Memory<'_, W> {
    fn append(&mut self, b: &[u8]) -> io::Result<()> {
        self.1.write_all(b)
    }
    fn mark(&mut self, phase: Phase) {
        if let Some(slot) = self.2.as_mut() {
            **slot = phase;
        }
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
pub(in crate::web) fn memory_link() -> impl h2::Link {
    Memory(&[], Vec::new(), None)
}
impl<W: io::Write + Send> Runs for Memory<'_, W> {
    type Inline = Infallible;
}
impl<W: io::Write + Send> Wire for Memory<'_, W> {
    /// App::exchange returns bytes only.
    type Handoff = Infallible;
    fn cut(&self) -> Cut {
        Cut::Dropped
    }
    fn multiplexes(&self) -> bool {
        true
    }
    /// All of the input is there, and its end is nobody's departure.
    async fn multiplex(self, mut start: h2::Start<'_>) -> Result<(), Failed> {
        start.cfg.on_disconnect = OnDisconnect::Ignore;
        h2::serve(self, start).await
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
    async fn write(&mut self, b: &[u8], _: Deadline) -> Transfer<()> {
        self.append(b).map_err(Halt::Lost)
    }
    async fn close(&mut self, _: Goodbye) -> Result<(), Failed> {
        Ok(())
    }
    fn phase(&mut self, phase: Phase) {
        self.mark(phase);
    }
}
impl<W: io::Write + Send> h2::Stay for Memory<'_, W> {
    fn alive(&self) -> Result<(), Cancelled> {
        Ok(())
    }
    fn phase(&mut self, phase: Phase) {
        self.mark(phase);
    }
    fn poll_wait(&mut self, _: &mut task::Context<'_>, _: Deadline) -> Poll<()> {
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut task::Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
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
    fn evicted(&mut self) -> bool {
        false
    }
    fn release(self) -> Self {
        self
    }
}
impl App {
    /// Exercise the entire HTTP path in memory. Use only with finite replies:
    /// no source is silent for too long here, and none gets a heartbeat.
    /// With [`Http2::prior_knowledge`] this is HTTP/2 if the input begins with it.
    /// The replies have to fit into the windows that the input opens, since
    /// nothing comes after it.
    /// Await it in a Tokio runtime if the handlers need one: workers find it
    /// as they do under [`call`](Self::call). They are [`Threads::shared`], unless a layer
    /// gives the request others with [`Request::set_threads`].
    pub async fn exchange(&self, input: &[u8], config: Config) -> Result<Vec<u8>, ConnectionError> {
        self.exchange_bounded(input, config, usize::MAX).await
    }
    /// Collect at most `limit` wire bytes across all replies, including framing.
    /// The first write beyond that budget ends the exchange with FileTooLarge.
    pub async fn exchange_bounded(
        &self,
        input: &[u8],
        config: Config,
        limit: usize,
    ) -> Result<Vec<u8>, ConnectionError> {
        let mut sink = Limited {
            bytes: Vec::new(),
            limit,
        };
        self.exchange_into(input, config, &mut sink).await?;
        Ok(sink.bytes)
    }
    /// Deliver wire output as it is produced. Writes run on the polling thread
    /// and should return promptly. The caller owns flushing and any partial output.
    pub async fn exchange_into(
        &self,
        input: &[u8],
        config: Config,
        sink: &mut (impl io::Write + Send),
    ) -> Result<(), ConnectionError> {
        let mut phase = Phase::Setup;
        let wire = Memory(input, sink, Some(&mut phase));
        let threads = Threads::shared();
        let mut info = ContextInfo::default();
        let whose = Whose::default();
        let served = drive(wire, self, &config, &mut info, whose, &threads).await;
        let served = served.map(|done| {
            if let Some((.., never)) = done {
                match never {}
            }
        });
        served.map_err(|failed| failed.ended(phase))
    }
}

#[test]
fn memory_exchange_bounds_all_wire_output() {
    use crate::{BodyLimit, FinalStatus, Method, Response};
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
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Reply::stream(
            Response::new(FinalStatus::OK),
            None,
            futures_lite::io::repeat(1),
        )
    });
    assert!(block_on(app.exchange_bounded(&request, Config::default(), 4096)).is_err());
}
