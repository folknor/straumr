//! Closing a dial before a driver takes its stream.
use super::*;
use futures_lite::{AsyncRead, AsyncWrite};
use std::future::Future;
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker},
};

#[derive(Clone, Default)]
struct Record(Arc<Mutex<Vec<&'static str>>>);
impl Record {
    fn mark(&self, step: &'static str) {
        self.0.lock().unwrap().push(step);
    }
    fn check(&self, steps: &[&str]) {
        assert_eq!(*self.0.lock().unwrap(), steps);
    }
    fn transport(&self, wake: Waker, hostile: bool) -> Transport {
        Transport::forward(
            Stream(self.clone(), wake, hostile),
            Box::new(Route(self.clone(), hostile)),
            Hop::Plain,
        )
    }
}
struct Stream(Record, Waker, bool);
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        unreachable!()
    }
}
impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        unreachable!()
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        unreachable!()
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.mark("close");
        self.1.wake_by_ref();
        assert!(!self.2, "close");
        Poll::Pending
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.0.mark("stream");
        assert!(!self.2, "stream");
    }
}
struct Route(Record, bool);
impl ForwardProxy for Route {
    fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
        unreachable!()
    }
}
impl Drop for Route {
    fn drop(&mut self) {
        self.0.mark("route");
        assert!(!self.1, "route");
    }
}
impl Connector for Record {
    fn connect(&self, _: Target) -> Connect<'_> {
        Box::pin(std::future::poll_fn(|cx| {
            Poll::Ready(Ok(self.transport(cx.waker().clone(), false)))
        }))
    }
}
impl Wake for Record {
    fn wake(self: Arc<Self>) {
        self.mark("wake");
    }
}
#[test]
fn a_late_dial_closes_once_without_waking_the_caller() {
    let record = Record::default();
    let waker = Waker::from(Arc::new(record.clone()));
    let mut request = target("http://example.test/");
    request.deadline = Cutoff::after(Driver::Blocking.try_clock().unwrap(), Duration::ZERO);
    let mut work = std::pin::pin!(request.connect(&record));
    assert!(matches!(
        work.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Ready(Err(_))
    ));
    record.check(&["close", "stream", "route"]);
}
#[test]
fn only_an_unclaimed_stream_is_closed() {
    let record = Record::default();
    let transport = record.transport(Waker::noop().clone(), false).wrap(|io| io);
    record.check(&[]);
    drop(transport.into_parts());
    record.check(&["stream", "route"]);
}
#[test]
#[cfg(panic = "unwind")]
fn cleanup_contains_each_panic_and_preserves_order() {
    let record = Record::default();
    drop(record.transport(Waker::noop().clone(), true));
    record.check(&["close", "stream", "route"]);
    let record = Record::default();
    let result = std::panic::catch_unwind(|| {
        let _stream = record.transport(Waker::noop().clone(), true);
        panic!("caller");
    });
    assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"caller"));
    record.check(&["stream", "route"]);
    let record = Record::default();
    let result = std::panic::catch_unwind(|| {
        record
            .transport(Waker::noop().clone(), true)
            .wrap(|io| -> Box<dyn Duplex> {
                straumr_base::panics::discard(io);
                panic!("wrapper");
            });
    });
    assert_eq!(result.unwrap_err().downcast_ref::<&str>(), Some(&"wrapper"));
    record.check(&["stream", "route"]);
}
