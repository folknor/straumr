//! The client promises complete frame units. The transition that makes a
//! unit irrevocable also marks the request as started, even on a short write.
use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// A receipt stays live after a stream leaves the connection. Resetting a
/// stream does not withdraw its bytes. Only a connection failure can do that.
#[derive(Clone, Debug)]
pub struct RequestOutput(Arc<Receipt>);
#[derive(Debug, Default)]
struct Receipt {
    started: AtomicBool,
    complete: AtomicBool,
    ending: AtomicBool,
    batches: AtomicUsize,
}
impl RequestOutput {
    pub(super) fn new() -> Self {
        Self(Arc::default())
    }
    /// Any byte of the opening HEADERS has been handed to the transport.
    pub fn started(&self) -> bool {
        self.0.started.load(Ordering::Relaxed)
    }
    /// The transport took the request through END_STREAM.
    pub fn complete(&self) -> bool {
        self.0.complete.load(Ordering::Relaxed)
    }
    /// Can another write still change the dispatch of a retired stream?
    /// An abandoned upload without END_STREAM can only become started.
    pub fn unsettled(&self) -> bool {
        self.pending() && (!self.started() || self.0.ending.load(Ordering::Relaxed))
    }
    /// A write can still advance this request.
    pub fn pending(&self) -> bool {
        self.0.batches.load(Ordering::Relaxed) > 0
    }
}

pub(super) trait Writes: Default + Send + Sync {
    fn unit(&mut self, _: OutputEnd) {}
    fn preface(&mut self, _: OutputEnd) {}
    fn consume(&mut self, _: OutputEnd) {}
    fn withdraw(&mut self) -> Option<OutputEnd> {
        None
    }
    fn shrink(&mut self, _: usize) {}
}
impl Writes for () {}

#[derive(Default)]
pub(super) struct Requests {
    required: OutputEnd,
    units: VecDeque<OutputEnd>,
    batches: VecDeque<Batch>,
}
struct Batch {
    at: OutputEnd,
    request: RequestOutput,
    last: bool,
}
impl Requests {
    pub(super) fn request(&mut self, request: &RequestOutput, last: bool) {
        let at = *self.units.back().expect("request output ends at a unit");
        if last {
            request.0.ending.store(true, Ordering::Relaxed);
        }
        request.0.batches.fetch_add(1, Ordering::Relaxed);
        self.batches.push_back(Batch {
            at,
            request: request.clone(),
            last,
        });
    }
}
impl Drop for Requests {
    fn drop(&mut self) {
        for batch in &self.batches {
            batch.request.0.batches.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
impl Writes for Requests {
    fn unit(&mut self, end: OutputEnd) {
        self.units.push_back(end);
    }
    fn preface(&mut self, end: OutputEnd) {
        self.units.clear();
        self.required = end;
    }
    fn consume(&mut self, through: OutputEnd) {
        while self.required < through {
            self.required = self
                .units
                .pop_front()
                .expect("each client write has a boundary");
        }
        while let Some(batch) = self.batches.front() {
            if batch.at > self.required {
                break;
            }
            batch.request.0.started.store(true, Ordering::Relaxed);
            if batch.at > through {
                break;
            }
            if batch.last {
                batch.request.0.complete.store(true, Ordering::Relaxed);
            }
            batch.request.0.batches.fetch_sub(1, Ordering::Relaxed);
            self.batches.pop_front();
        }
    }
    fn withdraw(&mut self) -> Option<OutputEnd> {
        self.units.clear();
        while self.batches.back().is_some_and(|b| b.at > self.required) {
            let b = self.batches.pop_back()?;
            if b.last {
                b.request.0.ending.store(false, Ordering::Relaxed);
            }
            b.request.0.batches.fetch_sub(1, Ordering::Relaxed);
        }
        Some(self.required)
    }
    fn shrink(&mut self, limit: usize) {
        if self.units.is_empty() && self.units.capacity() * size_of::<OutputEnd>() > limit {
            self.units = VecDeque::new();
        }
        if self.batches.is_empty() && self.batches.capacity() * size_of::<Batch>() > limit {
            self.batches = VecDeque::new();
        }
    }
}

/// A server can retire a stream while the transport still has its reply.
/// Keep each timeout through its write and the last one through the flush.
#[derive(Default)]
pub(super) struct Replies {
    pub(super) owed: OutputEnd,
    pub(super) flushed: OutputEnd,
    limits: VecDeque<(OutputEnd, straumr_base::time::Timeout)>,
}
impl Replies {
    pub(super) fn mark(&mut self, end: OutputEnd, timeout: Option<straumr_base::time::Timeout>) {
        self.owed = end;
        let Some(limit) = timeout else { return };
        if let Some((last, prior)) = self.limits.back_mut()
            && *prior == limit
        {
            *last = end;
        } else {
            self.limits.push_back((end, limit));
        }
    }
    pub(super) fn consumed(&mut self, through: OutputEnd) {
        while self.limits.len() > 1 && self.limits.front().is_some_and(|&(end, _)| end <= through) {
            self.limits.pop_front();
        }
    }
    pub(super) fn flush(&mut self, through: OutputEnd) {
        self.flushed = through;
        while self.limits.front().is_some_and(|&(end, _)| end <= through) {
            self.limits.pop_front();
        }
    }
    pub(super) fn shrink(&mut self, limit: usize) {
        if self.limits.is_empty()
            && self.limits.capacity() * size_of::<(OutputEnd, straumr_base::time::Timeout)>()
                > limit
        {
            self.limits = VecDeque::new();
        }
    }
    pub(super) fn timeouts(&self) -> impl Iterator<Item = straumr_base::time::Timeout> + '_ {
        self.limits.iter().map(|&(_, limit)| limit)
    }
}
