//! Socket policy shared by diallers and listeners.
use socket2::{Socket, TcpKeepalive};
use std::{io, time::Duration};

pub const DEFAULT_TCP_KEEPALIVE: Duration = crate::tuning::DEFAULT_TCP_KEEPALIVE;

/// Idle time for a fresh socket. The maximum leaves the setting of the system as it is.
#[derive(Clone, Copy, Debug)]
pub enum Keepalive {
    Inherit,
    Set(Idle),
}

/// Rounded and capped for the socket API.
#[derive(Clone, Copy, Debug)]
pub struct Idle(Duration);

impl Idle {
    /// The value passed to the operating system after rounding and capping.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

impl Keepalive {
    #[must_use]
    pub fn new(idle: Duration) -> Self {
        let Some(time) = crate::limit(idle) else {
            return Self::Inherit;
        };
        Self::Set(Idle({
            // socket2 truncates. Round up to at least one tick and respect
            // Linux's maximum even on systems that accept longer timers.
            let time = time.min(crate::tuning::KEEPALIVE_MAX);
            if cfg!(windows) {
                let millis =
                    time.as_secs() * 1000 + u64::from(time.subsec_nanos().div_ceil(1_000_000));
                Duration::from_millis(millis.max(1))
            } else {
                let seconds = time.as_secs() + u64::from(time.subsec_nanos() != 0);
                Duration::from_secs(seconds.max(1))
            }
        }))
    }

    pub fn apply(self, socket: &Socket) -> io::Result<()> {
        let Self::Set(Idle(idle)) = self else {
            return Ok(());
        };
        let options = TcpKeepalive::new().with_time(idle);
        // Windows takes both fields together. Leaving the interval at zero
        // can exhaust the probes before the first reply arrives.
        #[cfg(windows)]
        let options = options.with_interval(crate::tuning::PROBE_INTERVAL);
        #[expect(
            clippy::disallowed_methods,
            reason = "the caller handles local option failures"
        )]
        socket.set_tcp_keepalive(&options)?;
        Ok(())
    }
}

#[cfg(unix)]
pub const EXHAUSTED: &[i32] = &[
    rustix::io::Errno::MFILE.raw_os_error(),
    rustix::io::Errno::NFILE.raw_os_error(),
    rustix::io::Errno::NOBUFS.raw_os_error(),
];
#[cfg(windows)]
pub const EXHAUSTED: &[i32] = &[10024, 10055]; // WSAEMFILE, WSAENOBUFS

/// A shortage of descriptors, socket buffers or memory on this host.
#[must_use]
pub fn exhausted(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::OutOfMemory
        || error
            .raw_os_error()
            .is_some_and(|code| EXHAUSTED.contains(&code))
}

#[cfg(unix)]
const NO_FAMILY: i32 = rustix::io::Errno::AFNOSUPPORT.raw_os_error();
#[cfg(windows)]
const NO_FAMILY: i32 = 10047; // WSAEAFNOSUPPORT

/// Whether this host does without that kind of address, such as one whose kernel has
/// no IPv6.
#[must_use]
pub fn no_family(error: &io::Error) -> bool {
    error.raw_os_error() == Some(NO_FAMILY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_shortages() {
        assert!(no_family(&io::Error::from_raw_os_error(NO_FAMILY)));
        assert!(!no_family(&io::Error::from_raw_os_error(EXHAUSTED[0])));
        for &code in EXHAUSTED {
            assert!(exhausted(&io::Error::from_raw_os_error(code)));
        }
        assert!(exhausted(&io::ErrorKind::OutOfMemory.into()));
        assert!(!exhausted(&io::ErrorKind::NotFound.into()));
    }

    #[test]
    fn idle_ticks() {
        let tick = Duration::from_millis(if cfg!(windows) { 1 } else { 1000 });
        let idle = |time| match Keepalive::new(time) {
            Keepalive::Inherit => None,
            Keepalive::Set(Idle(time)) => Some(time),
        };
        assert_eq!(idle(Duration::MAX), None);
        assert_eq!(idle(Duration::ZERO), Some(tick));
        assert_eq!(idle(tick), Some(tick));
        assert_eq!(idle(tick + Duration::from_nanos(1)), Some(tick * 2));
        assert_eq!(
            idle(Duration::from_secs(40_000)),
            Some(Duration::from_secs(32_767))
        );
    }
}
