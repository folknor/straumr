//! How the tasks of a server are reached.
use super::{Change, Reaches, Why};
use std::sync::Arc;
use straumr_base::nothing_locked;
use tokio::sync::Notify;

#[derive(Default)]
pub(crate) struct Tokio {
    /// It keeps a wake that comes while the one who runs the server is busy.
    changed: Notify,
}
impl Tokio {
    /// Until there is a [`Change`], or the drain time has run out.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }
}
impl Reaches for Tokio {
    /// Told once if the connection has to make room.
    type Holder = Arc<Notify>;
    type Handle = Arc<Notify>;
    fn handle(holder: &Arc<Notify>) -> Arc<Notify> {
        Arc::clone(holder)
    }
    type Call = Arc<Notify>;
    fn wake(
        holder: &mut Arc<Notify>,
        _: crate::ConnectionId,
        why: Why,
        _: bool,
    ) -> Option<Arc<Notify>> {
        match why {
            // The stop has a token for that, and the server drops the tasks that are left.
            Why::Stop | Why::Cut => None,
            Why::Evict => Some(Arc::clone(holder)),
        }
    }
    fn call(&self, wakes: Vec<Arc<Notify>>) {
        // Of tasks. One that has ended meanwhile is not there to notice.
        nothing_locked();
        wakes.iter().for_each(|wake| wake.notify_one());
    }
    fn ring(&self, _: Change) {
        self.changed.notify_one();
    }
    fn expired(&self) {
        self.changed.notify_one();
    }
}
