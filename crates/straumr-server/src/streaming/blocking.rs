#[cfg(feature = "h2")]
use super::h2;
use super::{
    Body, Config, ContextInfo, Reader, Reply, Service, Upgrade, Upgraded,
    ahead::Ahead,
    body::Feed,
    caller::Found,
    drive::{Sources, Wire, drive},
    established::Http2,
    link::Link,
    reply::{Opening, Takeover},
};
pub use crate::events::ServeFailure;
use crate::life::Life;
use crate::time::Attempt as Probe;
use crate::time::{Budget, Halt, Transfer, Wait};
use crate::tuning::streaming::VAIN_WAITS;
use crate::{
    BodyError, Phase, ServerConn,
    blocking::{
        Stream as _, endpoint,
        listener::{Events, Listen, Slot, Startup, Unopened},
        outbox::{Deferred, Outbox, Owner, Rest},
        park::{Interest, Poller, Recheck, SystemWake, Times, WakeReason},
        source::Source,
        taken::{Attempt, ReadNow, Taken},
        transport::Transport,
    },
    exchange::{ReadOrigin, UploadNeed, UploadPump, UploadStep},
    failure::{Failed, departed},
    goodbye::Goodbye,
    streaming::upload::{UploadState, Waiting},
    threads::Threads,
    time::Deadline,
};
use futures_lite::Stream as _;
use rustix::event::PollFlags;
use std::{
    future::Future,
    io::{self, ErrorKind, Read, Write},
    pin::Pin,
    sync::{
        Arc, MutexGuard, TryLockError, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker, ready},
    thread,
    time::{Duration, Instant},
};
use straumr_base::time::Clock;
use straumr_host::stream::{
    BoundedIo,
    transport::{TransportWaits, Woke},
};

mod asks;
use asks::{Ask, ParkCell};
#[cfg(feature = "h2")]
mod line;

mod exec;
mod server;
mod session;
mod stream;
mod upload;
mod wire;
use exec::*;
pub(crate) use server::Engine;
#[cfg(unix)]
pub(crate) use server::Paths;
use session::parked;
pub use session::{Event, Next, Notify, Session};
pub use stream::Stream;
use upload::*;
use wire::*;
#[cfg(test)]
mod tests;
