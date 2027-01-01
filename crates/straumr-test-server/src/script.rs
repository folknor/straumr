//! One blocking stream for in-memory peers. Their writes go straight to the
//! script, so no queue remains after a flush and no write can span records.
use std::{io, time::Duration};
use straumr_base::time::Remaining;
use straumr_server::blocking::{Bounds, Stream, WritePolicy};

pub struct Wire<S>(pub S);
pub trait Script {
    fn receive(&mut self, buf: &mut [u8], wait: Duration) -> io::Result<usize>;
    fn send(&mut self, data: &[u8], left: Remaining) -> io::Result<usize>;
    fn finish(&mut self) {}
}
impl<S: Script> Stream for Wire<S> {
    fn write_policy(&self) -> WritePolicy {
        WritePolicy::Whole
    }
    fn has_left(&self) -> bool {
        true
    }
    fn read_within(&mut self, buf: &mut [u8], wait: Duration, _: Bounds<'_>) -> io::Result<usize> {
        self.0.receive(buf, wait)
    }
    fn write_within(&mut self, data: &[u8], bounds: Bounds<'_>) -> io::Result<usize> {
        self.0.send(data, bounds.left())
    }
    fn flush_within(&mut self, _: Bounds<'_>) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self, _: Bounds<'_>) -> io::Result<()> {
        self.0.finish();
        Ok(())
    }
}
