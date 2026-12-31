use std::{error::Error, fmt, io, sync::Arc};

/// The `Debug` of an error that may be anybody's, for the `Debug` of a type that keeps one.
///
/// An error can quote a URL, a header or a credential, and `Debug` ends up in the panic messages
/// of people who never saw them. So this quotes nobody whom `known` does not vouch for:
///
/// - An [`io::Error`] of the system, or one that is only a kind, is shown as it is.
/// - Of one around another error the kind is shown, and what is in it by these same rules. If
///   nobody vouches for that, `..` stands in its place.
/// - An error that is known is shown by its own `Debug`.
/// - Any other error is `(not shown)`.
///
/// The error is not changed: its `source()` still has everything.
///
/// At most sixteen recognized wrappers are followed per rendering.
#[derive(Clone, Copy)]
pub struct Shown<'a> {
    error: &'a (dyn Error + 'static),
    known: Recogniser,
    remaining: usize,
}

/// Which errors a crate vouches for: its own, and those that the crates below it vouch for. Of
/// any other it says `None`.
///
/// Every crate with errors has one, beside its error types. An error type is in it once its
/// `Debug` follows [`Shown`] all the way down, and shows no path, no URL, no credential and
/// no value of a header. A place in our own source, as a panic names it, is no such path. One that cannot say that of itself stays out, with the reason beside the list.
pub type Recogniser = for<'a> fn(&'a (dyn Error + 'static)) -> Option<Known<'a>>;

/// An error that somebody vouches for.
#[derive(Clone, Copy)]
pub enum Known<'a> {
    /// Its own `Debug` quotes nobody.
    Plain(&'a dyn fmt::Debug),
    /// A wrapper of this name around an I/O error that can be anybody's. Its own `Debug` knows
    /// only the errors that its own crate vouches for. This has the error shown by whoever asks.
    Around(&'static str, &'a io::Error),
    /// As with Around, with a stage whose Debug quotes nobody.
    At(&'static str, &'a dyn fmt::Debug, &'a io::Error),
}

impl<'a> Known<'a> {
    /// `error` if it is a `T`, whose `Debug` quotes nobody.
    pub fn plain<T: Error + 'static>(error: &'a (dyn Error + 'static)) -> Option<Self> {
        error.downcast_ref::<T>().map(|error| Self::Plain(error))
    }
}

/// `error` as [`Known::Plain`] if it is of one of these types, each of which can have a `cfg`.
#[macro_export]
#[doc(hidden)]
macro_rules! plain {
    ($error:expr; $($(#[$attr:meta])* $name:ty),* $(,)?) => {{
        let error = $error;
        let known: ::core::option::Option<$crate::Known<'_>> = ::core::option::Option::None;
        $(
            $(#[$attr])*
            let known = known.or_else(|| $crate::Known::plain::<$name>(error));
        )*
        known
    }};
}

/// Errors of this crate that show only counts and names of our own.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
    crate::plain!(error; crate::BadCount, crate::SaidByPeer, #[cfg(feature = "entropy")] crate::entropy::EntropyError)
}

/// What is there to show of an error.
#[derive(Clone, Copy)]
enum Part<'a> {
    Io(&'a io::Error),
    Known(Known<'a>),
}

impl<'a> Part<'a> {
    fn of(error: &'a (dyn Error + 'static), known: Recogniser) -> Option<Self> {
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return Some(Self::Io(error));
        }
        if let Some(error) = error.downcast_ref::<Arc<io::Error>>() {
            return Some(Self::Io(error));
        }
        known(error).map(Self::Known)
    }

    fn fmt(self, known: Recogniser, remaining: usize, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(remaining) = remaining.checked_sub(1) else {
            return f.write_str("...");
        };
        let error = match self {
            Self::Known(Known::Plain(error)) => return error.fmt(f),
            Self::Known(Known::Around(name, source)) | Self::Known(Known::At(name, _, source)) => {
                let mut out = f.debug_struct(name);
                if let Self::Known(Known::At(_, stage, _)) = self {
                    out.field("stage", stage);
                }
                let source = Shown {
                    error: source,
                    known,
                    remaining,
                };
                return out.field("source", &source).finish();
            }
            Self::Io(error) => error,
        };
        let Some(payload) = error.get_ref() else {
            return fmt::Debug::fmt(error, f);
        };
        let mut out = f.debug_struct("Custom");
        out.field("kind", &error.kind());
        match Part::of(payload, known) {
            Some(part) => out
                .field("error", &fmt::from_fn(|f| part.fmt(known, remaining, f)))
                .finish(),
            None => out.finish_non_exhaustive(),
        }
    }
}

impl<'a> Shown<'a> {
    pub fn new(error: &'a (dyn Error + 'static), known: Recogniser) -> Self {
        Self {
            error,
            known,
            remaining: 16,
        }
    }
}

impl fmt::Debug for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Part::of(self.error, self.known) {
            Some(part) => part.fmt(self.known, self.remaining, f),
            None => f.write_str("(not shown)"),
        }
    }
}

/// A single escaped line of at most 512 bytes for an operator. Only the recogniser's
/// approved Debug implementations and standard I/O kinds and codes are trusted.
/// Traversal stops after sixteen errors even if a foreign source points to itself.
/// A source implementation must still return promptly.
pub struct OperatorError<'a>(Shown<'a>);

impl<'a> OperatorError<'a> {
    pub fn new(error: &'a (dyn Error + 'static), known: Recogniser) -> Self {
        Self(Shown::new(error, known))
    }
}

impl fmt::Display for OperatorError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::Line(fmt::from_fn(|f| {
            let mut error = self.0.error;
            for _ in 0..16 {
                write!(f, "{:?}", Shown::new(error, self.0.known))?;
                let Some(source) = error.source() else {
                    return Ok(());
                };
                f.write_str(": ")?;
                error = source;
            }
            f.write_str("...")
        }))
        .fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use io::ErrorKind;

    /// Nobody may ask it for its text.
    struct Foreign;
    impl fmt::Debug for Foreign {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("a foreign Debug was asked");
        }
    }
    impl fmt::Display for Foreign {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("a foreign Display was asked");
        }
    }
    impl Error for Foreign {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(self)
        }
    }

    #[test]
    fn base_counts_and_peer_marks_are_known() {
        let error: io::Error = crate::Transfer::Read.check(3, 4).unwrap_err().into();
        let shown = format!("{:?}", Shown::new(&error, super::known));
        assert!(shown.contains("BadCount { transfer: Read, offered: 3, reported: 4 }"));
        let mark = crate::SaidByPeer::by::<Foreign>();
        assert_eq!(
            format!("{:?}", Shown::new(mark, super::known)),
            "SaidByPeer"
        );
    }

    #[test]
    fn operator_errors_bound_cycles_and_wrappers() {
        let text = OperatorError::new(&Foreign, known).to_string();
        assert_eq!(text.matches("(not shown)").count(), 16);
        assert!(text.ends_with("..."));
        let nested = (0..100).fold(foreign(), |inner, _| io::Error::other(inner));
        assert!(shown(&nested).contains("..."));
        let text = OperatorError::new(&nested, known).to_string();
        assert!(text.len() <= 512 && text.ends_with("..."));
    }

    #[derive(Debug)]
    struct Ours(#[expect(dead_code, reason = "its Debug shows it")] u8);
    impl fmt::Display for Ours {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("ours")
        }
    }
    impl Error for Ours {}

    #[derive(Debug)]
    struct Wrapper(io::Error);
    impl fmt::Display for Wrapper {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("wrapper")
        }
    }
    impl Error for Wrapper {}

    fn known<'a>(error: &'a (dyn Error + 'static)) -> Option<Known<'a>> {
        if let Some(Wrapper(source)) = error.downcast_ref() {
            return Some(Known::Around("Wrapper", source));
        }
        crate::plain!(error; Ours, #[cfg(not(test))] Wrapper)
    }

    fn shown(error: &(dyn Error + 'static)) -> String {
        format!("{:?}", Shown::new(error, known))
    }
    fn foreign() -> io::Error {
        io::Error::new(ErrorKind::TimedOut, Foreign)
    }

    #[test]
    fn only_what_is_known_is_shown() {
        let system = io::Error::from_raw_os_error(2);
        assert_eq!(shown(&system), format!("{system:?}"));
        assert_eq!(
            shown(&io::Error::from(ErrorKind::TimedOut)),
            "Kind(TimedOut)"
        );
        assert_eq!(shown(&Foreign), "(not shown)");
        assert_eq!(shown(&foreign()), "Custom { kind: TimedOut, .. }");
        // A text is a payload as well.
        let text = io::Error::other("hunter2");
        assert_eq!(shown(&text), "Custom { kind: Other, .. }");
        assert_eq!(shown(&Ours(1)), "Ours(1)");
        assert_eq!(
            shown(&io::Error::new(ErrorKind::NotFound, Ours(1))),
            "Custom { kind: NotFound, error: Ours(1) }"
        );
    }

    #[test]
    fn every_layer_goes_by_the_same_rule() {
        let inner = "Custom { kind: TimedOut, .. }";
        let nested = format!("Custom {{ kind: Other, error: {inner} }}");
        assert_eq!(shown(&io::Error::other(foreign())), nested);
        assert_eq!(shown(&io::Error::other(Arc::new(foreign()))), nested);
        assert_eq!(shown(&Arc::new(foreign())), inner);
        assert_eq!(
            shown(&Wrapper(foreign())),
            format!("Wrapper {{ source: {inner} }}")
        );
        let wrapped = Wrapper(io::Error::other(Wrapper(io::Error::other(Ours(2)))));
        assert_eq!(
            shown(&wrapped),
            "Wrapper { source: Custom { kind: Other, error: \
             Wrapper { source: Custom { kind: Other, error: Ours(2) } } } }"
        );
    }

    #[test]
    fn the_flags_reach_every_layer() {
        let error = io::Error::other(Ours(255));
        let shown = Shown::new(&error, known);
        assert_eq!(
            format!("{shown:#?}"),
            "Custom {\n    kind: Other,\n    error: Ours(\n        255,\n    ),\n}"
        );
        assert!(format!("{shown:x?}").contains("Ours(ff)"));
    }

    #[test]
    fn a_failed_write_ends_it() {
        struct Full;
        impl fmt::Write for Full {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        for error in [&foreign() as &(dyn Error + 'static), &Foreign, &Ours(1)] {
            let shown = Shown::new(error, known);
            assert!(fmt::write(&mut Full, format_args!("{shown:?}")).is_err());
        }
    }
}
