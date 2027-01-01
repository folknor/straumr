//! Options of a connected socket, and which of them failed.
use crate::failure::{OptionName, SocketOperation};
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
    if SocketOperation::ReadLinger
        .check(socket_linger(socket.as_fd()).map_err(io::Error::from))?
        .is_none_or(|time| time.is_zero())
    {
        return Ok(());
    }
    #[expect(clippy::disallowed_methods, reason = "a refusal is dealt with here")]
    let set = set_socket_linger(socket.as_fd(), None);
    set_option(OptionName::Linger, set.map_err(io::Error::from)).map(drop)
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
        Err(error) => SocketOperation::Set(name).check(Err(error)),
    }
}

#[cfg(test)]
mod tests;
