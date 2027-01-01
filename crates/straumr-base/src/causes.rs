use std::{error::Error, fmt};

/// An error with everything behind it: its text and that of each `source()`, separated by `: `.
///
/// The errors of straumr say in their `Display` what happened in their own layer, and have what
/// caused it in `source()`. So `{error}` alone leaves the reason out. This is for whoever is entitled
/// to all of it, such as the person at the terminal whose own request failed. For a log there is
/// [`OperatorError`](crate::OperatorError), which prints nothing that somebody else wrote.
/// It takes any [`Error`], and writes into the formatter without a string of its own.
/// `to_string()` gives the text as a `String`.
///
/// Every straumr crate with errors has both types at its root.
///
/// Hand it a reference, since it takes what it gets by value. Neither a `Box<dyn Error>` nor a
/// reference to one is an `Error`: give it what is in the box, as `WithCauses(&*boxed)`.
///
/// # What it prints
///
/// The text of every error in the chain, unchanged, line breaks and control characters included.
/// Those of straumr omit URLs, header values, credentials and bodies. Those of `straumr-sftp` have
/// the paths of the operation, and what the server or `ssh` said, on one line and escaped.
///
/// But any error in the chain, the first one included, can be somebody else's: of your own request
/// handler or body reader, a TLS factory, a login provider, or a certificate verifier that could
/// not do its check. That one says whatever its author wrote. An `io::Error` around such an error
/// has the same text. Print the chain only where all of that may go. The outer error of straumr alone,
/// as `{error}`, can include escaped SSH or SFTP messages.
///
/// What an error has beside its sources is not in here, such as the origin of an HTTP request or
/// the routes that a proxy connector tried before. An SFTP error can quote SSH output that identifies a host or account.
///
/// The chain has to end, as every correct `source()` sees to.
///
/// # Examples
///
/// ```
/// use std::{error::Error, fmt, io};
/// use straumr_base::WithCauses;
///
/// #[derive(Debug)]
/// struct Upload(io::Error);
/// impl fmt::Display for Upload {
///     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
///         f.write_str("the upload failed")
///     }
/// }
/// impl Error for Upload {
///     fn source(&self) -> Option<&(dyn Error + 'static)> {
///         Some(&self.0)
///     }
/// }
///
/// let error = Upload(io::Error::other("no space left"));
/// eprintln!("report.pdf: {}", WithCauses(&error));
/// assert_eq!(WithCauses(&error).to_string(), "the upload failed: no space left");
///
/// let boxed: Box<dyn Error + Send + Sync> = Box::new(error);
/// assert_eq!(WithCauses(&*boxed).to_string(), "the upload failed: no space left");
/// ```
// It has no `Debug`, which would be that of the outermost error, and show what this crate cannot
// answer for. It is no `Error`, since whoever prints a chain with it in would read all twice.
//
// It does not look for a circle. The address of an error does not identify it: one that begins
// with its cause is at the same address.
#[derive(Clone, Copy)]
pub struct WithCauses<E: Error>(pub E);

impl<E: Error> fmt::Display for WithCauses<E> {
    /// The width, the precision and the flags of `f` count for none of the errors.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let mut next = self.0.source();
        while let Some(cause) = next {
            write!(f, ": {cause}")?;
            next = cause.source();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io, sync::Arc};

    /// Its text shows whether a flag got through to it.
    #[derive(Debug)]
    struct Layer<'a>(&'a str, Option<Box<Layer<'static>>>);
    impl fmt::Display for Layer<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            assert!(!f.alternate() && f.width().is_none() && f.precision().is_none());
            f.write_str(self.0)
        }
    }
    impl Error for Layer<'_> {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.1.as_deref().map(|cause| cause as _)
        }
    }

    fn chain() -> Layer<'static> {
        let below = Layer("same", Some(Box::new(Layer("bottom", None))));
        Layer("top", Some(Box::new(Layer("same", Some(Box::new(below))))))
    }
    const CHAIN: &str = "top: same: same: bottom";

    #[test]
    fn every_way_to_hold_an_error_prints_the_whole_chain() {
        fn generic<E: Error + ?Sized>(error: &E) -> WithCauses<&E> {
            WithCauses(error)
        }
        let error = chain();
        assert_eq!(WithCauses(&error).to_string(), CHAIN);
        assert_eq!(generic(&error).to_string(), CHAIN);
        let erased: &dyn Error = &error;
        assert_eq!(WithCauses(erased).to_string(), CHAIN);
        assert_eq!(generic(erased).to_string(), CHAIN);
        let boxed: Box<dyn Error + Send + Sync> = Box::new(chain());
        assert_eq!(WithCauses(&*boxed).to_string(), CHAIN);
        let shared: Arc<dyn Error + Send + Sync> = Arc::new(chain());
        assert_eq!(WithCauses(&*shared).to_string(), CHAIN);
        assert_eq!(WithCauses(error).to_string(), CHAIN);

        let text = String::from("borrowed");
        assert_eq!(WithCauses(&Layer(&text, None)).to_string(), text);
    }

    #[test]
    fn flags_reach_no_error() {
        assert_eq!(format!("{:#40.2}", WithCauses(&chain())), CHAIN);
    }

    /// The payload of an `io::Error` is no link of its own, and its cause is one.
    #[test]
    fn an_io_error_prints_its_payload_once() {
        let error = io::Error::other(io::Error::other(chain()));
        assert_eq!(WithCauses(&error).to_string(), CHAIN);
    }

    #[test]
    fn the_text_is_unchanged() {
        let error = io::Error::other("one\ntwo\x1b[0m");
        assert_eq!(WithCauses(&error).to_string(), "one\ntwo\x1b[0m");
    }

    #[test]
    fn a_failed_write_ends_it() {
        struct Asked(Cell<bool>);
        impl fmt::Debug for Asked {
            fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
                Ok(())
            }
        }
        impl fmt::Display for Asked {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("text")
            }
        }
        impl Error for Asked {
            fn source(&self) -> Option<&(dyn Error + 'static)> {
                self.0.set(true);
                None
            }
        }
        struct Full;
        impl fmt::Write for Full {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        let error = Asked(Cell::new(false));
        assert!(fmt::write(&mut Full, format_args!("{}", WithCauses(&error))).is_err());
        assert!(!error.0.get());
    }
}
