//! Options of a connected socket, and which of them failed.
use rustix::{
    fd::AsFd,
    io::Errno,
    net::sockopt::{set_socket_linger, socket_linger},
};
use std::io;

/// Turns lingering off, for a connected TCP socket. One that lingers makes whoever closes
/// it wait, past every timeout, and Winsock does not close a non-blocking one at all then.
/// A linger time of zero, which resets, is no wait and stays.
pub fn no_linger(socket: &impl AsFd) -> io::Result<()> {
    if Stage::ReadLinger
        .check(socket_linger(socket.as_fd()).map_err(io::Error::from))?
        .is_none_or(|time| time.is_zero())
    {
        return Ok(());
    }
    #[expect(clippy::disallowed_methods, reason = "a refusal is dealt with here")]
    let set = set_socket_linger(socket.as_fd(), None);
    set_option(OptionName::Linger, set.map_err(io::Error::from)).map(drop)
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum OptionName {
    Linger,
    NoDelay,
    Keepalive,
    UserTimeout,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Stage {
    ReadTimeout,
    WriteTimeout,
    ReadLinger,
    Set(OptionName),
    Nonblocking,
    Blocking,
}

pub struct SetupError {
    pub stage: Stage,
    pub cause: io::Error,
}
impl std::fmt::Debug for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupError")
            .field("stage", &self.stage)
            .field("source", &straumr_base::Shown::new(&self.cause))
            .finish()
    }
}
impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "socket setup failed at {:?}", self.stage)
    }
}
impl std::error::Error for SetupError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
impl straumr_base::QuotesNobody for SetupError {}
impl Stage {
    pub fn check<T>(self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|cause| io::Error::new(cause.kind(), SetupError { stage: self, cause }))
    }
}

#[test]
fn setup_shows_the_stage_and_only_known_causes() {
    let setup = |cause| {
        Stage::Set(OptionName::Linger)
            .check::<()>(Err(cause))
            .unwrap_err()
    };
    let error = setup(io::Error::other("foreign text"));
    for text in [
        format!("{error:?}"),
        format!("{:?}", straumr_base::Shown::new(&error)),
    ] {
        assert!(text.contains("stage: Set(Linger)"), "{text}");
        assert!(text.contains("Other"), "{text}");
        assert!(!text.contains("foreign text"), "{text}");
    }
    let count = straumr_base::Transfer::Write.check(1, 2).unwrap_err();
    assert!(format!("{:?}", setup(count.into())).contains("BadCount"));
    let deep = (0..20).fold(error, |cause, _| setup(cause));
    assert!(format!("{deep:?}").contains("..."));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    Set,
    AlreadyOver,
}

/// What setting an option of a connected socket came to, where a connection that is over is no
/// failure. What came before its end can still be read, and the next call on it says how it
/// ended. The value has to be one that the system takes.
///
/// Other systems take the option all the same. macOS says `EINVAL` to every one if the socket
/// is shut in both directions, which a reset by the peer does too. If TCP has let go of the
/// connection, it says `ECONNRESET` to an option of TCP. By the sources of the system it does not
/// for one of the socket itself, such as the linger time, where it drops what TCP says. Therefore a reset on linger
/// is propagated. Only setters with documented Apple behavior qualify.
///
/// It is taken for granted that no filter of the network says either to a valid option.
pub fn set_option(name: OptionName, set: io::Result<()>) -> io::Result<Applied> {
    classify(name, set, cfg!(target_vendor = "apple"))
}

fn classify(name: OptionName, set: io::Result<()>, apple: bool) -> io::Result<Applied> {
    match set {
        Ok(()) => Ok(Applied::Set),
        Err(error)
            if apple
                && name != OptionName::UserTimeout
                && (error.raw_os_error() == Some(Errno::INVAL.raw_os_error())
                    || (name != OptionName::Linger
                        && error.raw_os_error() == Some(Errno::CONNRESET.raw_os_error()))) =>
        {
            Ok(Applied::AlreadyOver)
        }
        Err(error) => Stage::Set(name).check(Err(error)),
    }
}

#[test]
fn only_eligible_apple_setters_can_report_an_ended_connection() {
    for name in [
        OptionName::NoDelay,
        OptionName::Keepalive,
        OptionName::UserTimeout,
        OptionName::Linger,
    ] {
        assert_eq!(set_option(name, Ok(())).unwrap(), Applied::Set);
        for code in [Errno::INVAL, Errno::CONNRESET, Errno::NOPROTOOPT] {
            for apple in [false, true] {
                let result = classify(name, Err(code.into()), apple);
                if apple
                    && name != OptionName::UserTimeout
                    && (code == Errno::INVAL
                        || code == Errno::CONNRESET && name != OptionName::Linger)
                {
                    assert_eq!(result.unwrap(), Applied::AlreadyOver);
                } else {
                    let failure = result.unwrap_err().downcast::<SetupError>().unwrap();
                    assert_eq!(failure.stage, Stage::Set(name));
                    assert_eq!(failure.cause.raw_os_error(), Some(code.raw_os_error()));
                }
            }
        }
        for kind in [io::ErrorKind::InvalidInput, io::ErrorKind::ConnectionReset] {
            assert_eq!(
                classify(name, Err(kind.into()), true).unwrap_err().kind(),
                kind
            );
        }
    }
    for stage in [
        Stage::ReadTimeout,
        Stage::WriteTimeout,
        Stage::ReadLinger,
        Stage::Nonblocking,
        Stage::Blocking,
    ] {
        let error = stage.check::<()>(Err(Errno::INVAL.into())).unwrap_err();
        assert_eq!(error.downcast::<SetupError>().unwrap().stage, stage);
    }
}
