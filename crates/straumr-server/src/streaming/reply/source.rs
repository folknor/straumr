use super::*;
/// An asynchronous body, or a synchronous one that runs on a worker.
pub(crate) enum Reader {
    Plain(Box<dyn AsyncRead + Unpin + Send>),
    Events(Box<sse::Events>),
    Filtered(Box<Filtered>),
}
impl Reader {
    pub(in crate::streaming) fn plain(reader: impl AsyncRead + Unpin + Send + 'static) -> Self {
        Self::Plain(Box::new(reader))
    }
    /// The bytes of a buffered reply behind its filters.
    pub(in crate::streaming) fn held(bytes: Bytes, chain: Option<Box<Chain>>) -> Self {
        Self::plain(Cursor::new(bytes)).through(chain)
    }
    pub(in crate::streaming) fn through(self, chain: Option<Box<Chain>>) -> Self {
        match chain {
            Some(chain) => Self::Filtered(Box::new(Filtered::new(self, chain))),
            None => self,
        }
    }
    /// Whether [`beat`](Self::beat) can do anything.
    pub(in crate::streaming) fn beats(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Events(_) => true,
            Self::Filtered(filtered) => filtered.beats(),
        }
    }
    /// Have the next poll, and only that, give the heartbeat of an event stream
    /// if there is nothing else and it is between two events.
    pub(in crate::streaming) fn beat(&mut self) {
        match self {
            Self::Plain(_) => {}
            Self::Events(events) => events.beat(),
            Self::Filtered(filtered) => filtered.beat(),
        }
    }
}
impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(reader) => Pin::new(reader).poll_read(cx, out),
            Self::Events(events) => Pin::new(events).poll_read(cx, out),
            Self::Filtered(filtered) => Pin::new(filtered).poll_read(cx, out),
        }
    }
}
pub(crate) type SyncReader = Box<dyn io::Read + Send>;
pub(crate) type Producer = Box<dyn FnOnce(&mut dyn io::Write) -> io::Result<()> + Send>;
/// Where a reply's body comes from.
pub(in crate::streaming) enum Source {
    Async(Reader),
    /// The bytes of a buffered reply behind filters. They need no worker and
    /// wait for nobody, so no budget for a silent source applies.
    Held(Bytes),
    /// Synchronous code. Only the blocking HTTP/1 driver runs it on the connection's thread.
    Work(Work, Home),
}
impl Default for Source {
    fn default() -> Self {
        Self::Held(Bytes::new())
    }
}
/// Where synchronous code of a reply runs if somebody has to start it on a worker.
pub(crate) enum Home {
    /// No app has had it yet. These are the workers that whoever made it has given it.
    Unclaimed(Option<sync::Workers>),
    App(sync::Offload),
}
impl Default for Home {
    fn default() -> Self {
        Self::Unclaimed(None)
    }
}
impl Home {
    /// For whoever starts it outside of any exchange, as the public
    /// [`Reply::into_reader`] says.
    pub(in crate::streaming) fn into_offload(self) -> sync::Offload {
        match self {
            Self::App(offload) => offload,
            Self::Unclaimed(workers) => sync::Offload {
                workers: workers.unwrap_or_else(sync::Workers::shared),
                whose: crate::streaming::Whose::default(),
                ambient: sync::Ambient::here(),
            },
        }
    }
}
/// Does this body describe the representation a GET would send?
/// Keep this through filters, even when settling an upload buffers their output.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    Unspecified,
    Declared,
}

/// A source and the filters it goes through, neither of them started.
/// [`furnish`](crate::streaming::stage::furnish) takes them out of here for a driver.
pub(crate) struct Streamed {
    pub(in crate::streaming) source: Source,
    /// Boxed, since few replies have one.
    pub(in crate::streaming) chain: Option<Box<Chain>>,
    pub(in crate::streaming) declared: Option<u64>,
    // Filtering an unspecified representation tells HEAD nothing about GET.
    pub(in crate::streaming) origin: Origin,
}
impl Streamed {
    pub(in crate::streaming) fn new(
        source: Source,
        declared: Option<u64>,
        origin: Origin,
    ) -> Box<Self> {
        Box::new(Self {
            source,
            chain: None,
            declared,
            origin,
        })
    }
    pub(crate) fn declared(&self) -> Option<u64> {
        self.declared
    }
    pub(crate) fn length(&self) -> Option<u64> {
        self.chain
            .as_ref()
            .map_or(self.declared, |chain| chain.output())
    }
    // A filter that discards everything must still run before success.
    pub(in crate::streaming) fn announced(&self) -> Option<u64> {
        self.length()
            .filter(|n| *n != 0 || self.declared == Some(0))
    }
}
pub(in crate::streaming) fn pour(
    mut reader: impl io::Read,
    out: &mut Destination<'_>,
) -> io::Result<()> {
    let mut block = vec![0; crate::streaming::drive::BLOCK];
    loop {
        let n = reader.read(&mut block)?;
        if n == 0 {
            return Ok(());
        }
        out.write_all(&block[..n])?;
        out.flush()?;
    }
}
/// Run a producer that announced an empty body. A flush asks whether it is
/// `alive`, that is whether anybody still waits for it. The first failure
/// counts, whatever the producer makes of it.
pub(crate) fn run_empty(
    producer: Producer,
    alive: &dyn Fn() -> Result<(), Failed>,
) -> Result<(), Failed> {
    struct Nothing<'a> {
        alive: &'a dyn Fn() -> Result<(), Failed>,
        outcome: Outcome,
    }
    impl Nothing<'_> {
        fn check(&mut self, call: impl FnOnce(&Self) -> Result<(), Failed>) -> io::Result<()> {
            self.outcome.begin()?;
            let result = call(self);
            self.outcome.returned(result)
        }
    }
    impl io::Write for Nothing<'_> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.check(|_| {
                let nothing = Owed::NOTHING.check(data.len());
                nothing.map_err(Failed::application)
            })?;
            Ok(0)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.check(|sink| (sink.alive)())
        }
    }
    let mut sink = Nothing {
        alive,
        outcome: Outcome::Open,
    };
    let done = producer(&mut sink);
    sink.outcome.end(done)
}
