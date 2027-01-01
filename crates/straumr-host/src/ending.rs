//! Ending a transport output, including the check for buffered errors.
use crate::BoundedIo;
use std::io;

/// Preserve the socket's own error through queued and immediate completion.
/// Only the caller knows whether an already disconnected peer suffices.
#[derive(Debug)]
pub enum WriteEnd {
    Sent,
    Disconnected(io::Error),
}
impl WriteEnd {
    pub fn finish(mut shutdown: impl FnMut() -> io::Result<()>) -> io::Result<Self> {
        loop {
            match shutdown() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => return Self::classify(result),
            }
        }
    }
    fn classify(result: io::Result<()>) -> io::Result<Self> {
        match result {
            Ok(()) => Ok(Self::Sent),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(Self::Disconnected(e)),
            Err(e) => Err(e),
        }
    }

    /// Stream and queue boundaries carry the disposition as the original
    /// io::Error so departure classification also works for supplied streams.
    pub fn send(shutdown: impl FnMut() -> io::Result<()>) -> io::Result<()> {
        Self::finish(shutdown)?.reported()
    }
    pub fn reported(self) -> io::Result<()> {
        match self {
            Self::Sent => Ok(()),
            Self::Disconnected(error) => Err(error),
        }
    }
}

/// What a completed shutdown established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Sent,
    Disconnected,
}

/// A layer already checked the disconnected transport for buffered errors.
#[derive(Debug)]
struct Confirmed;
impl std::fmt::Display for Confirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("transport already disconnected")
    }
}
impl std::error::Error for Confirmed
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Confirmed {}

impl Delivery {
    /// Preserve disconnection across an I/O trait boundary. A layer
    /// above can tell that the fallback flush has already completed.
    pub fn reported(self) -> io::Result<()> {
        match self {
            Self::Sent => Ok(()),
            Self::Disconnected => Err(io::Error::new(io::ErrorKind::NotConnected, Confirmed)),
        }
    }
}

/// How far to pursue a flush after a disconnected shutdown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Confirmation {
    Wait,
    Probe,
}

/// A shutdown must never be restarted once the transport has disconnected.
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum OutputEnd {
    #[default]
    Shutdown,
    Flush,
    Complete(Delivery),
}

impl OutputEnd {
    /// Submit a ready result. A disconnected shutdown needs a separate
    /// flush. Any error from that flush wins, even another disconnect.
    pub fn advance(&mut self, result: io::Result<()>) -> io::Result<()> {
        *self = match *self {
            Self::Complete(_) => return Ok(()),
            Self::Shutdown => match WriteEnd::classify(result)? {
                WriteEnd::Sent => Self::Complete(Delivery::Sent),
                WriteEnd::Disconnected(e)
                    if e.get_ref()
                        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Confirmed>) =>
                {
                    Self::Complete(Delivery::Disconnected)
                }
                WriteEnd::Disconnected(_) => Self::Flush,
            },
            Self::Flush => {
                result?;
                Self::Complete(Delivery::Disconnected)
            }
        };
        Ok(())
    }
}

/// A deadline-aware blocking stream with access to the end of each layer.
/// A stream with conditional support must report it through BoundedIo.
pub trait Punctual: BoundedIo {
    /// Finish buffered layers in order. May be retried after deferral.
    fn say_goodbye(&mut self, confirmation: Confirmation) -> io::Result<()>;
    /// End the socket after finishing the layers.
    fn shut_output(&self) -> io::Result<WriteEnd>;
    /// Drain unwanted input under the current read deadline.
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize>;
}

#[cfg(feature = "socket")]
impl<S: crate::Socket> Punctual for crate::TimedSocket<S> {
    fn say_goodbye(&mut self, _: Confirmation) -> io::Result<()> {
        Ok(())
    }
    fn shut_output(&self) -> io::Result<WriteEnd> {
        WriteEnd::finish(|| self.shutdown(std::net::Shutdown::Write))
    }
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        io::Read::read(self, chunk)
    }
}

#[test]
fn a_buffered_failure_survives_disconnection() {
    let mut end = OutputEnd::default();
    end.advance(Err(io::ErrorKind::NotConnected.into()))
        .unwrap();
    assert_eq!(end, OutputEnd::Flush);
    for kind in [
        io::ErrorKind::Interrupted,
        io::ErrorKind::NotConnected,
        io::ErrorKind::BrokenPipe,
    ] {
        assert_eq!(end.advance(Err(kind.into())).unwrap_err().kind(), kind);
        assert_eq!(end, OutputEnd::Flush);
    }
    end.advance(Ok(())).unwrap();
    assert_eq!(end, OutputEnd::Complete(Delivery::Disconnected));
    let mut above = OutputEnd::default();
    above.advance(Delivery::Disconnected.reported()).unwrap();
    assert_eq!(above, end);
}
