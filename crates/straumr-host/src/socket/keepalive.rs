//! The keepalive of TCP, for diallers and listeners.
use socket2::{Socket, TcpKeepalive};
use std::{io, time::Duration};
use straumr_base::time::Timeout;

/// Idle time for a fresh socket. [`Timeout::Off`] leaves the setting of the system as it is.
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
    pub fn new(idle: impl Into<Timeout>) -> Self {
        let Timeout::After(time) = idle.into() else {
            return Self::Inherit;
        };
        // Linux's maximum holds even on systems that accept longer timers.
        Self::Set(Idle(whole_ticks(
            time,
            crate::tuning::KEEPALIVE_TICK,
            crate::tuning::KEEPALIVE_MAX,
        )))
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

/// The time that the kernel is given for `time`, which it counts in such ticks: socket2 truncates,
/// so it is rounded up, to one at least, and to `most` at the longest, which is a whole number of
/// them. What is rounded is no longer than that, so nothing here overflows.
pub(super) fn whole_ticks(time: Duration, tick: Duration, most: Duration) -> Duration {
    let ticks = time.min(most).as_nanos().div_ceil(tick.as_nanos()).max(1);
    tick.saturating_mul(u32::try_from(ticks).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any that the system has.
    const CODE: i32 = 1;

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

    #[test]
    fn keepalive_failure_after_enable_keeps_the_option_and_cause() {
        use crate::{
            failure::{OptionName, SocketError, SocketOperation},
            socket::set_option,
        };
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        let result = Keepalive::new(Duration::ZERO).apply_with(true, |_| {
            #[expect(
                clippy::disallowed_methods,
                reason = "simulate socket2 enabling probes before idle fails"
            )]
            socket.set_keepalive(true)?;
            Err(io::Error::from_raw_os_error(CODE))
        });
        let error = set_option(OptionName::Keepalive, result).unwrap_err();
        let setup = error
            .get_ref()
            .unwrap()
            .downcast_ref::<SocketError>()
            .unwrap();
        assert_eq!(setup.operation, SocketOperation::Set(OptionName::Keepalive));
        assert_eq!(setup.cause.raw_os_error(), Some(CODE));
        assert!(socket.keepalive().unwrap());
    }

    #[test]
    fn idle_ticks() {
        let tick = Duration::from_millis(if cfg!(windows) { 1 } else { 1000 });
        let idle = |time| match Keepalive::new(time) {
            Keepalive::Inherit => None,
            Keepalive::Set(Idle(time)) => Some(time),
        };
        assert_eq!(idle(Timeout::Off), None);
        assert_eq!(idle(Timeout::After(Duration::ZERO)), Some(tick));
        assert_eq!(idle(Timeout::After(tick)), Some(tick));
        assert_eq!(
            idle(Timeout::After(tick + Duration::from_nanos(1))),
            Some(tick * 2)
        );
        assert_eq!(
            idle(Timeout::After(Duration::from_secs(40_000))),
            Some(Duration::from_secs(32_767))
        );
    }
}
