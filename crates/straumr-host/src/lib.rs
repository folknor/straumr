#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
mod thread;
pub use thread::{NamedThread, ThreadHandle};
#[cfg(feature = "dns")]
pub mod dns;
mod locks;

#[cfg(feature = "stream")]
mod ask;
#[cfg(feature = "stream")]
pub use context::apart;
#[cfg(feature = "tokio")]
mod clock;

#[cfg(feature = "stream")]
mod context;

#[cfg(feature = "stream")]
mod ending;

#[cfg(feature = "stream")]
mod loss;
#[cfg(feature = "stream")]
mod over;
#[cfg(feature = "stream")]
pub use ending::{Confirmation, Delivery, OutputEnd, Punctual, WriteEnd};
mod sleeper;

#[cfg(feature = "socket")]
mod socket;
#[cfg(feature = "socket")]
#[doc(hidden)]
pub mod sockets;
mod system;
#[cfg(feature = "tcp")]
#[doc(hidden)]
pub mod tcp;
mod timer;
mod tuning;
#[cfg(all(unix, feature = "tokio-socket"))]
mod unix;
#[cfg(feature = "stream")]
mod waits;
#[doc(hidden)]
#[cfg(feature = "stream")]
pub use ask::put_off;
#[cfg(feature = "stream")]
pub use ask::{Asked, ask, come_again};
#[cfg(feature = "tokio")]
pub use clock::TokioClock;

#[cfg(feature = "stream")]
pub use loss::{
    LAST_ANSWER_TIME, ask_past_loss, read_past_loss, read_until_loss, say_loss, simultaneous_loss,
    waits_past_loss,
};
#[doc(hidden)]
#[cfg(feature = "stream")]
pub use over::known;
#[cfg(feature = "stream")]
pub use over::{
    Retry, Terminal, blocking_retry, ended_by, lasting, over, poll_again, poll_stream,
    terminal_timeout, timed_out,
};
pub use sleeper::{Alone, SleepOutcome, Sleeper, Watched};
#[cfg(feature = "socket")]
pub use socket::{HandoffError, Prepared, Socket, TimedSocket};
pub use system::SystemClock;
pub use timer::{BlockingClock, SystemWake, Timer, TimerWait};
#[cfg(all(unix, feature = "tokio-socket"))]
pub use unix::UnixStream;
#[cfg(feature = "stream")]
pub use waits::{
    Bound, BoundedIo, Budget, Cut, Exchanged, Operation, Opportunity, Step, TransportTimeout,
    TransportWaits, Until, Watch, Way, WritePolicy, deferred, exchange, is_deferred,
    is_news_of_loss, is_recalled, news_of_loss, recalled, without_waiting,
};

/// How often a wait that nothing may wake looks for a reason to end. Sibling crates depend on it.
#[doc(hidden)]
pub const SAMPLE: std::time::Duration = crate::tuning::SAMPLE;

#[cfg(any(test, feature = "process"))]
pub mod process;
pub mod telemetry;
use straumr_base::ids::{ConnectionId, HelperId, SessionId};
use telemetry::Event;

/// A socket reset can arrive as an abort on Windows. A synthetic abort
/// may instead carry our own cancellation or a terminal timeout.
#[must_use]
pub fn departed(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(error.kind(), BrokenPipe | ConnectionReset | NotConnected)
        || (error.kind() == ConnectionAborted && error.raw_os_error().is_some())
}

#[cfg(all(test, feature = "stream"))]
#[test]
fn local_aborts_are_not_departures() {
    use std::io::ErrorKind;
    assert!(!departed(&over(ErrorKind::TimedOut.into())));
    assert!(!departed(&ErrorKind::ConnectionAborted.into()));
    assert!(departed(&ErrorKind::ConnectionReset.into()));
}

/// Whose a process is, on all reports about its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessOwner {
    /// The SFTP session with this number, which mostly speaks through `ssh`.
    SftpSession(SessionId),
    /// A program that was asked for something once. Whoever starts it names it here, so that a
    /// report of a hung one says which it is.
    Helper {
        /// This one run of it, on all reports about it.
        number: HelperId,
        name: &'static str,
    },
}

/// A step in ending a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessStopOp {
    /// Killing it.
    Kill,
    /// Finding out that it has ended.
    Reap,
}

impl std::fmt::Display for ProcessStopOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kill => "killing the process",
            Self::Reap => "reaping the process",
        })
    }
}

macro_rules! prefix {
    () => {
        "straumr-"
    };
}

const PREFIX: &str = prefix!();

use tuning::SHOWN;

macro_rules! roles {
    ($($role:ident => $name:literal),+) => {
        /// A process-wide thread role. Only HTTP pumps carry a connection number.
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub enum ThreadRole { Http(ConnectionId), $($role),+ }
        impl ThreadRole {
            /// Prefix of numbered HTTP pump names.
            pub const HTTP_PREFIX: &'static str = concat!(prefix!(), "http-");

            /// The name given to the thread builder, including the HTTP connection number.
            pub fn thread_name(self) -> std::borrow::Cow<'static, str> {
                match self {
                    Self::Http(id) => format!("{}{id}", Self::HTTP_PREFIX).into(),
                    $(Self::$role => concat!(prefix!(), $name).into()),+
                }
            }

            pub const fn name(self)->&'static str {
                match self { Self::Http(_)=>"http", $(Self::$role=>$name),+ }
            }
        }
        const _: () = {
            let names=["http",$($name),+];
            let mut i=0;
            while i<names.len() {
                let name=names[i].as_bytes();
                assert!(name.len()+PREFIX.len()<=SHOWN);
                let mut k=0;
                while k<name.len(){assert!(name[k]!=0);k+=1;}
                let mut j=0;
                while j<i {
                    let other=names[j].as_bytes();
                    let mut n=0;
                    while n<name.len() && n<other.len() && name[n]==other[n]{n+=1;}
                    assert!(n!=name.len() || n!=other.len());
                    j+=1;
                }
                i+=1;
            }
        };
    }
}
roles!(Read=>"read",Write=>"write",Stderr=>"stderr",Intr=>"intr",Timer=>"timer",Reaper=>"reaper",Report=>"report",Stub=>"stub",Verify=>"verify",Worker=>"worker",Aside=>"aside",Lookup=>"lookup",Poll=>"poll",Pac=>"pac",Offload=>"offload",TlsJob=>"tls-job");

#[cfg(all(feature = "observer", test))]
mod tests {
    use straumr_diagnostics::{Event, set_observer};
    /// There is one observer for the whole process. This is it for as long as the guard lives.
    #[cfg(feature = "observer")]
    pub(crate) fn observe(observer: fn(Event)) -> impl Drop {
        use straumr_base::Lock;
        static TURN: Lock<()> = Lock::new(());
        static OBSERVER: Lock<fn(Event)> = Lock::new(|_| {});
        struct Turn(#[expect(dead_code, reason = "held")] std::sync::MutexGuard<'static, ()>);
        impl Drop for Turn {
            fn drop(&mut self) {
                *OBSERVER.lock() = |_| {};
            }
        }
        let turn = TURN.lock();
        *OBSERVER.lock() = observer;
        let _already = set_observer(|event| {
            let observer = *OBSERVER.lock();
            observer(event.retain());
        });
        Turn(turn)
    }
}

/// Operating system process number. This can be reused after exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessId(pub u32);
