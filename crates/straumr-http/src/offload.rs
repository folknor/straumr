use std::io;

// DNS and root loading can block with either socket driver.
pub(crate) async fn run<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    #[cfg(feature = "blocking")]
    {
        blocking::unblock(work).await
    }
    #[cfg(not(feature = "blocking"))]
    {
        tokio::task::spawn_blocking(work)
            .await
            .map_err(io::Error::other)?
    }
}
