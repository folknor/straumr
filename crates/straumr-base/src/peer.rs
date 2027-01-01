use std::{error::Error, fmt};

/// The mark of an error whose reason the peer gave: its `source()`, as with an alert of TLS.
///
/// Whoever runs a protocol over a stream can ask an error of that stream for it with
/// [`marks`](Self::marks) and need not depend on the crate that made the error. The opening
/// handshake of `straumr-ws` does: if a write has failed, what the peer said about the end
/// is a better answer than the broken pipe. `straumr_tls::tls::Error` has this mark where
/// its `peer_alert()` is `Some`. An error type of your own, over another TLS, can have it too.
///
/// The mark names the one type that it speaks for, and counts for an error of that type alone.
/// Many errors pass on the source of another, as an `io::Error` within an `io::Error`
/// does, and that one can be about another connection. So the type that is the payload of the
/// `io::Error` has to name itself. There are only references to a mark and never one to own, so
/// no error can have it as a cause that somebody handed in.
///
/// It proves no more than that the type says so. Name a type only in errors about the
/// peer of the stream that returns them. A stream over another stream has to wrap the errors from
/// below, as `straumr_tls::TlsStream` does.
///
/// # Examples
///
/// ```
/// use std::{error::Error, fmt};
/// use straumr_base::SaidByPeer;
///
/// #[derive(Debug)]
/// enum MyTls { Alert(u8), BadRecord }
/// impl fmt::Display for MyTls {
///     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
///         match self {
///             Self::Alert(code) => write!(f, "the peer sent the alert {code}"),
///             Self::BadRecord => f.write_str("a bad record"),
///         }
///     }
/// }
/// impl Error for MyTls {
///     fn source(&self) -> Option<&(dyn Error + 'static)> {
///         match self {
///             Self::Alert(_) => Some(SaidByPeer::by::<Self>()),
///             Self::BadRecord => None,
///         }
///     }
/// }
/// assert!(SaidByPeer::marks(&MyTls::Alert(40)));
/// assert!(!SaidByPeer::marks(&MyTls::BadRecord));
/// ```
// It is here and not with TLS or the streams: an error type has it without one dependency more, and
// who asks for it may be a protocol that knows neither.
//
// To keep it out of anybody's hands it is neither `Clone` nor `Default`, and nothing returns
// one by value. A `Box<dyn Error>` can hold a reference to it, which is another type.
pub struct SaidByPeer(fn(&(dyn Error + 'static)) -> bool);

impl SaidByPeer {
    /// The mark for errors of the type `E`, to be returned by its own `source()`: write
    /// `by::<Self>()`. In the name of a type that passes on the source of others, such as
    /// `io::Error`, it would count wherever it was passed on.
    pub const fn by<E: Error + 'static>() -> &'static Self {
        const { &Self(<dyn Error>::is::<E>) }
    }

    /// Whether `error` says itself that the peer gave its reason. Of its sources only the
    /// first is looked at. For an `io::Error` ask its payload, `get_ref()`.
    pub fn marks(error: &(dyn Error + 'static)) -> bool {
        error
            .source()
            .and_then(|source| source.downcast_ref::<Self>())
            .is_some_and(|mark| (mark.0)(error))
    }
}

/// The error above it has said what the peer said.
impl fmt::Display for SaidByPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("what was wrong is not known on this side")
    }
}

impl fmt::Debug for SaidByPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SaidByPeer")
    }
}

impl Error for SaidByPeer
where
    Self: Send + Sync + 'static,
{
    crate::quotes_nobody!();
}
impl crate::QuotesNobody for SaidByPeer {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[derive(Debug)]
    struct Alert;
    impl fmt::Display for Alert {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("alert")
        }
    }
    impl Error for Alert {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(SaidByPeer::by::<Self>())
        }
    }

    /// Its cause is its source, as with a signer's failure.
    #[derive(Debug)]
    struct Failed(Box<dyn Error + Send + Sync>);
    impl fmt::Display for Failed {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("failed")
        }
    }
    impl Error for Failed {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&*self.0)
        }
    }

    /// It takes the place of the error within and passes its source on.
    #[derive(Debug)]
    struct Transparent(Alert);
    impl fmt::Display for Transparent {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.0.fmt(f)
        }
    }
    impl Error for Transparent {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.0.source()
        }
    }

    #[test]
    fn only_the_type_that_is_named_has_the_mark() {
        assert!(SaidByPeer::marks(&Alert));
        // An `io::Error` passes on the source of its payload, and is no `Alert`.
        let error = io::Error::other(Alert);
        assert!(error.source().unwrap().is::<SaidByPeer>());
        assert!(!SaidByPeer::marks(&error));
        assert!(SaidByPeer::marks(error.get_ref().unwrap()));
        for other in [
            Box::new(Transparent(Alert)) as Box<dyn Error + Send + Sync>,
            Box::new(Failed(Box::new(Alert))),
            Box::new(Failed(Box::new(SaidByPeer::by::<Failed>()))),
            Box::new(Failed(Box::new(io::Error::other(Alert)))),
            Box::new(io::Error::other(io::Error::other(Alert))),
            "text".into(),
        ] {
            assert!(!SaidByPeer::marks(&*other), "{other:?}");
        }
    }
}
