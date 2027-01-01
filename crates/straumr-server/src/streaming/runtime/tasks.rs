use super::*;
/// Attribution stays with the future even if cancelled before its first poll.
/// The sink stays open until teardown has reported any panic.
struct ConnectionTask<F> {
    work: Option<Pin<Box<F>>>,
    polling: bool,
    whose: Whose,
    events: EventSink,
}
impl<F: Future<Output = ()>> Future for ConnectionTask<F> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.polling = true;
        let Some(work) = self.work.as_mut() else {
            // Drop already took the work. There is nothing left to poll.
            return Poll::Ready(());
        };
        let result = work.as_mut().poll(cx);
        self.polling = false;
        result
    }
}
impl<F> Drop for ConnectionTask<F> {
    fn drop(&mut self) {
        let mut dropped = false;
        straumr_base::panics::contain(|| {
            drop(self.work.take());
            dropped = true;
        });
        if self.polling || !dropped {
            let Whose { info, .. } = self.whose;
            self.events.emit(ListenerEvent::TaskPanicked { info });
        }
    }
}
#[derive(Default)]
pub(super) struct Tasks {
    running: JoinSet<()>,
}
impl Tasks {
    pub(super) fn abort_all(&mut self) {
        self.running.abort_all();
    }
    pub(super) fn is_empty(&self) -> bool {
        self.running.is_empty()
    }
    pub(super) fn spawn(
        &mut self,
        whose: Whose,
        events: EventSink,
        connection: impl Future<Output = ()> + Send + 'static,
    ) {
        self.running.spawn(ConnectionTask {
            work: Some(Box::pin(connection)),
            polling: false,
            whose,
            events,
        });
    }
    pub(super) async fn join_next(&mut self) -> bool {
        let Some(result) = self.running.join_next().await else {
            return false;
        };
        if let Err(error) = result {
            discard(error);
        }
        true
    }
}
