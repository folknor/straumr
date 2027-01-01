//! How long TCP waits for the peer to acknowledge what was sent to it.
use super::keepalive::whole_ticks;
use crate::tuning::{USER_TIMEOUT_MAX, USER_TIMEOUT_TICK};
use socket2::Socket;
use std::{io, time::Duration};
use straumr_base::time::Timeout;

/// What the system is asked to do about data that the peer does not acknowledge. Only Linux and
/// Android have a limit for that, `TCP_USER_TIMEOUT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserTimeout {
    /// No limit but the retransmissions of the system.
    Clear,
    /// The system has no such option, and is asked nothing.
    Unsupported,
    Set(Unacknowledged),
}

/// Rounded and capped for the socket API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unacknowledged(Duration);

impl Unacknowledged {
    /// The value passed to the operating system after rounding and capping.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

impl UserTimeout {
    /// Whether the system knows the option.
    pub const SUPPORTED: bool = cfg!(any(target_os = "linux", target_os = "android"));

    /// [`Timeout::Off`] clears a limit that was set before. Any time is a limit, also the longest:
    /// it is rounded up to a positive number of milliseconds, and capped at the largest number that
    /// the kernel takes, a little under 25 days.
    #[must_use]
    pub fn new(time: impl Into<Timeout>) -> Self {
        if !Self::SUPPORTED {
            return Self::Unsupported;
        }
        match time.into() {
            Timeout::Off => Self::Clear,
            Timeout::After(time) => Self::Set(Unacknowledged(whole_ticks(
                time,
                USER_TIMEOUT_TICK,
                USER_TIMEOUT_MAX,
            ))),
        }
    }

    /// The system's error is kept as it is, for the caller that names the option.
    pub fn apply(self, socket: &Socket) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let limit = match self {
                Self::Unsupported => return Ok(()),
                Self::Clear => None,
                Self::Set(limit) => Some(limit.0),
            };
            #[expect(
                clippy::disallowed_methods,
                reason = "Linux takes it whatever the peer has done"
            )]
            socket.set_tcp_user_timeout(limit)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = (self, socket);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_timeout_ticks() {
        let ms = Duration::from_millis;
        let longest = ms(i32::MAX as u64);
        for (time, set) in [
            (Duration::ZERO, ms(1)),
            (Duration::from_nanos(1), ms(1)),
            (ms(9), ms(9)),
            (Duration::from_micros(9100), ms(10)),
            (longest, longest),
            (longest + Duration::from_nanos(1), longest),
            (Duration::MAX, longest),
        ] {
            let wanted = if UserTimeout::SUPPORTED {
                UserTimeout::Set(Unacknowledged(set))
            } else {
                UserTimeout::Unsupported
            };
            assert_eq!(UserTimeout::new(time), wanted, "{time:?}");
        }
        let off = UserTimeout::new(Timeout::Off);
        assert_eq!(off == UserTimeout::Clear, UserTimeout::SUPPORTED);
    }

    /// The kernel counts milliseconds in a signed integer, and zero is its own default.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn the_kernel_takes_each_user_timeout_and_its_end() {
        let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        for time in [Duration::ZERO, Duration::from_millis(9), Duration::MAX] {
            let UserTimeout::Set(limit) = UserTimeout::new(time) else {
                panic!("{time:?} is a limit");
            };
            UserTimeout::Set(limit).apply(&socket).unwrap();
            assert_eq!(socket.tcp_user_timeout().unwrap(), Some(limit.duration()));
            UserTimeout::Unsupported.apply(&socket).unwrap();
            assert_eq!(socket.tcp_user_timeout().unwrap(), Some(limit.duration()));
            UserTimeout::new(Timeout::Off).apply(&socket).unwrap();
            assert_eq!(socket.tcp_user_timeout().unwrap(), None);
        }
    }
}
