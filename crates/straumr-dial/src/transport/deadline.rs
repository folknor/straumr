use super::*;
/// What a connector works on, until the deadline.
pub async fn held_to<T>(
    deadline: &Cutoff,
    mut work: Pin<Box<dyn Future<Output = ConnectResult<T>> + Send + '_>>,
) -> ConnectResult<T> {
    use futures_lite::future::{or, poll_once};
    let ended = async { Some((&mut work).await) };
    let expired = async {
        deadline.wait().await;
        None
    };
    // Once more after the end was seen: the connector judges the same deadline, and
    // may have looked just before, but it alone knows what it was waiting for.
    let result = match or(ended, expired).await {
        Some(result) => Some(result),
        None => poll_once(&mut work).await,
    };
    match result {
        Some(Err(error)) => Err(error),
        Some(Ok(done)) if !deadline.expired() => Ok(done),
        _ => Err(ConnectError::timeout(
            ConnectorStage::Connector,
            ConnectLimit::Deadline(deadline.end()),
        )),
    }
}
