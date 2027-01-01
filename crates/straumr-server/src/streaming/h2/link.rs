use super::*;
/// The wakes that still matter after the socket has been released.
pub(in crate::streaming) trait Stay {
    /// There is nothing to do until whatever was not ready is, or until `end`.
    /// Ready at that time, or some time before it. Asked only for a wait that begins then.
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()>;
    /// The server stops. Not asked again after that.
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()>;
}

pub(in crate::streaming) type Operation<T> = Poll<Transfer<Step<T>>>;
/// The connection as something to poll, while it has its socket.
pub(in crate::streaming) trait Link: Stay {
    type Wire: Wire;
    /// What there is without the socket.
    type Left: Stay;
    fn wire(&mut self) -> &mut Self::Wire;
    /// A turn begins. Whatever was not ready is tried again in it, or is not wanted any more.
    fn begin(&mut self) {}
    /// Zero is the end of the peer's input.
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Operation<usize>;
    /// Called again with the same bytes, and maybe more behind them.
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Operation<usize>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Operation<()>;
    /// Whether all that was flushed has left for the client, by what the transport can tell.
    fn has_left(&self) -> bool {
        true
    }
    /// The connection has to make room. This is not asked
    /// again once the eviction is known.
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()>;
    /// Let go of the socket.
    fn release(self) -> Self::Left;
    /// If requests are to run as tasks of their own.
    #[cfg(feature = "tokio")]
    fn shared(&self) -> Option<Shared> {
        None
    }
}

/// What the tasks of requests have from their server.
#[cfg(feature = "tokio")]
#[derive(Clone)]
pub(in crate::streaming) struct Shared {
    pub app: Arc<dyn Service>,
    /// The server waits until nobody has this any more.
    pub alive: async_channel::Sender<()>,
}

/// What the driver knows as HTTP/2 begins.
pub(crate) struct Start<'a> {
    pub terms: crate::streaming::quiet::Terms,
    pub app: &'a dyn Service,
    pub cfg: Config,
    pub info: &'a ContextInfo,
    pub threads: &'a Threads,
    /// What has been read already.
    pub input: Vec<u8>,
    /// Since when the client can send its first request.
    pub since: straumr_base::time::Reading,
}
