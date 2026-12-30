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
    pub fn new(idle: impl Into<crate::Timeout>) -> Self {
        let crate::Timeout::After(time) = idle.into() else {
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

    /// socket2 0.6.7 skips the idle setter on these three targets. QNX
    /// has a separate timeval setter. Windows takes milliseconds and an
    /// explicit probe interval. Recheck both sys implementations on updates.
    pub const SUPPORTS_IDLE: bool = !cfg!(any(
        target_os = "openbsd",
        target_os = "haiku",
        target_os = "vita"
    ));

    /// A failed setter may already have enabled probes. Keep the OS error
    /// intact for the caller that names the option and handles a closed socket.
    #[expect(
        clippy::disallowed_methods,
        reason = "the caller handles local option failures"
    )]
    pub fn apply(self, socket: &Socket) -> io::Result<()> {
        self.apply_with(Self::SUPPORTS_IDLE, |options| {
            socket.set_tcp_keepalive(options)
        })
    }

    fn apply_with(
        self,
        supported: bool,
        set: impl FnOnce(&TcpKeepalive) -> io::Result<()>,
    ) -> io::Result<()> {
        let Self::Set(Idle(idle)) = self else {
            return Ok(());
        };
        if !supported {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let options = TcpKeepalive::new().with_time(idle);
        // Windows takes both fields together. Leaving the interval at zero
        // can exhaust the probes before the first reply arrives.
        #[cfg(windows)]
        let options = options.with_interval(crate::tuning::PROBE_INTERVAL);
        set(&options)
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
    fn keepalive_without_an_idle_setter_leaves_the_socket_alone() {
        Keepalive::Inherit
            .apply_with(false, |_| unreachable!())
            .unwrap();
        let error = Keepalive::new(Duration::ZERO)
            .apply_with(false, |_| unreachable!())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(feature = "socket")]
    #[test]
    fn keepalive_failure_after_enable_keeps_the_option_and_cause() {
        use crate::sockets::{OptionName, SetupError, Stage, set_option};
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let result = Keepalive::new(Duration::ZERO).apply_with(true, |_| {
            #[expect(
                clippy::disallowed_methods,
                reason = "simulate socket2 enabling probes before idle fails"
            )]
            socket.set_keepalive(true)?;
            Err(io::Error::from_raw_os_error(EXHAUSTED[0]))
        });
        let error = set_option(OptionName::Keepalive, result).unwrap_err();
        let setup = error
            .get_ref()
            .unwrap()
            .downcast_ref::<SetupError>()
            .unwrap();
        assert_eq!(setup.stage, Stage::Set(OptionName::Keepalive));
        assert_eq!(setup.cause.raw_os_error(), Some(EXHAUSTED[0]));
        assert!(socket.keepalive().unwrap());
    }

    #[test]
    fn idle_ticks() {
        let tick = Duration::from_millis(if cfg!(windows) { 1 } else { 1000 });
        let idle = |time| match Keepalive::new(time) {
            Keepalive::Inherit => None,
            Keepalive::Set(Idle(time)) => Some(time),
        };
        assert_eq!(idle(crate::Timeout::Off), None);
        assert_eq!(idle(crate::Timeout::After(Duration::ZERO)), Some(tick));
        assert_eq!(idle(crate::Timeout::After(tick)), Some(tick));
        assert_eq!(
            idle(crate::Timeout::After(tick + Duration::from_nanos(1))),
            Some(tick * 2)
        );
        assert_eq!(
            idle(crate::Timeout::After(Duration::from_secs(40_000))),
            Some(Duration::from_secs(32_767))
        );
    }
}
