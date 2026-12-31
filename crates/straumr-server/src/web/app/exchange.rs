//! An application without a socket.
use super::App;
use crate::{
    ConnectionError,
    streaming::{Config, drive::memory},
};
impl App {
    /// Exercise the entire HTTP path in memory. Use only with finite replies:
    /// no source is silent for too long here, and none gets a heartbeat.
    /// With `Http2::prior_knowledge` this is HTTP/2 if the input begins with it.
    /// The replies have to fit into the windows that the input opens, since
    /// nothing comes after it.
    /// Await it in a Tokio runtime if the handlers need one: workers find it
    /// as they do under [`call`](Self::call). They are [`crate::web::Threads::shared`], unless a layer
    /// gives the request others with [`crate::web::Request::set_threads`].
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
        memory::bounded(self, input, config, limit).await
    }
    /// Deliver wire output as it is produced. Writes run on the polling thread
    /// and should return promptly. The caller owns flushing and any partial output.
    pub async fn exchange_into(
        &self,
        input: &[u8],
        config: Config,
        sink: &mut (impl std::io::Write + Send),
    ) -> Result<(), ConnectionError> {
        memory::exchange(self, input, config, sink).await
    }
}
