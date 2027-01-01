use std::{cell::Cell, error::Error, fmt, io, sync::Arc};

/// The promise of an error type that its `Debug` quotes nobody, so that [`Shown`] prints it.
///
/// An error can quote a URL, a header or a credential, and `Debug` ends up in the panic messages of
/// people who never saw them. A type makes this promise if its `Debug` shows no path, no URL, no
/// credential, no value of a header and no text that a peer or a parser wrote, and shows every
/// error of others that it holds through [`Shown`]. A place in the source code, as a panic names it, and
/// the name of a Rust type are none of these. The promise is about `Debug` alone, and says
/// nothing of `Display` or of what `source()` gives.
///
/// It takes two statements beside the type. The second tells whoever has the error as a `dyn Error`,
/// and does not compile without the first:
///
/// ```
/// use std::{error::Error, fmt, io};
/// use straumr_base::{QuotesNobody, Shown, quotes_nobody};
///
/// #[derive(Debug)]
/// struct NoTicket { attempts: u32 }
/// impl fmt::Display for NoTicket {
///     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
///         write!(f, "no ticket after {} attempts", self.attempts)
///     }
/// }
/// impl QuotesNobody for NoTicket {}
/// impl Error for NoTicket {
///     quotes_nobody!();
/// }
///
/// let error = io::Error::other(NoTicket { attempts: 3 });
/// let shown = format!("{:?}", Shown::new(&error));
/// assert_eq!(shown, "Custom { kind: Other, error: NoTicket { attempts: 3 } }");
/// let error = io::Error::other("Bearer 1234");
/// assert_eq!(format!("{:?}", Shown::new(&error)), "Custom { kind: Other, .. }");
/// ```
///
/// Nobody can promise for the type of another crate. Put such an error into a type of your own:
///
/// ```compile_fail,E0117
/// impl straumr_base::QuotesNobody for std::fmt::Error {}
/// ```
///
/// The promise is that of the type itself. An `Arc` or a `Box` of it that is used as an error is
/// another type, and has none.
pub trait QuotesNobody: Error {}

/// The second statement of [`QuotesNobody`], for the `impl` of `Error`.
///
/// It is the deprecated method `cause()`, the one way on stable Rust in which an error can say
/// something of itself through `dyn Error` while its `source()` is taken by its real cause. Whoever still
/// walks a chain by `cause()` finds the mark there and then the end.
///
/// ```compile_fail,E0277
/// #[derive(Debug)]
/// struct Mine;
/// impl std::fmt::Display for Mine {
///     fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         Ok(())
///     }
/// }
/// // Without `impl straumr_base::QuotesNobody for Mine {}` there is no promise to tell of.
/// impl std::error::Error for Mine {
///     straumr_base::quotes_nobody!();
/// }
/// ```
#[macro_export]
macro_rules! quotes_nobody {
    () => {
        fn cause(&self) -> ::core::option::Option<&dyn ::core::error::Error> {
            ::core::option::Option::Some($crate::Vouch::by::<Self>())
        }
    };
}

/// What `cause()` of an error gives if its type is [`QuotesNobody`]. Its `source()` is the proof,
/// since only `source()` gives what can be downcast.
///
/// Many errors pass on what the error within says, so a mark can be found on another error than the one it
/// was meant for. It names the one type that it speaks for, and nobody but the owner of that type
/// can have it made: without the bound, the cause of an error that quotes somebody could vouch for it.
// Neither is `Clone`, and nothing returns one by value.
#[doc(hidden)]
pub struct Vouch(Proof);
struct Proof(fn(&(dyn Error + 'static)) -> bool);

impl Vouch {
    pub const fn by<E: QuotesNobody + 'static>() -> &'static Self {
        const { &Self(Proof(<dyn Error>::is::<E>)) }
    }

    fn is_for(error: &(dyn Error + 'static)) -> bool {
        #[expect(deprecated, reason = "source() has the real cause")]
        let mark = error.cause();
        mark.and_then(|mark| mark.source())
            .and_then(|proof| proof.downcast_ref::<Proof>())
            .is_some_and(|proof| (proof.0)(error))
    }
}

impl fmt::Display for Vouch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the cause of this error is in its source()")
    }
}
impl fmt::Debug for Vouch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vouch")
    }
}
// quotes: nobody, but it is the mark itself, whose cause() has to end the chain.
impl Error for Vouch
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}
impl fmt::Display for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("its Debug quotes nobody")
    }
}
impl fmt::Debug for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proof")
    }
}
// quotes: nobody, but it is the mark itself, whose cause() has to end the chain.
impl Error for Proof where Self: Send + Sync + 'static {}

/// The `Debug` of an error that may be anybody's, for the `Debug` of a type that keeps one.
///
/// It quotes nobody whose type does not promise that by [`QuotesNobody`]:
///
/// - An [`io::Error`] of the system, or one that is only a kind, is shown as it is.
/// - Of one around another error the kind is shown, and what is in it by these same rules. If
///   that has made no promise, `..` stands in its place.
/// - An error whose type has made it is shown by its own `Debug`.
/// - Any other error is `(not shown)`.
///
/// The error is not changed: its `source()` still has everything.
///
/// At most sixteen of these are shown within each other on one thread, also where the `Debug` of the
/// errors in between makes a new one. In place of the next there is `...`.
///
/// No error without the promise is asked for its text. To find the promise, `cause()` is called on it, and
/// `source()` on what that returns, and the standard library answers the first with
/// `source()` too. Both have to return promptly and must not panic, as for whoever else prints a chain.
#[derive(Clone, Copy)]
pub struct Shown<'a>(&'a (dyn Error + 'static));

impl<'a> Shown<'a> {
    pub fn new(error: &'a (dyn Error + 'static)) -> Self {
        Self(error)
    }
}

/// How many errors are shown within each other.
const DEEPEST: usize = 16;
thread_local! {
    static LEFT: Cell<usize> = const { Cell::new(DEEPEST) };
}

/// The place of one error among those that are being shown on this thread. A `Formatter` has
/// no room for a count, and the `Debug` of an error in between knows nothing of it.
struct Layer;
impl Layer {
    fn enter() -> Option<Self> {
        let left = LEFT.get().checked_sub(1)?;
        LEFT.set(left);
        Some(Self)
    }
    fn is_last() -> bool {
        LEFT.get() == 0
    }
}
/// Also if a write failed or a `Debug` panicked.
impl Drop for Layer {
    fn drop(&mut self) {
        LEFT.set(LEFT.get() + 1);
    }
}

/// What there is to show of an error.
#[derive(Clone, Copy)]
enum Part<'a> {
    Io(&'a io::Error),
    Plain(&'a (dyn Error + 'static)),
}

impl<'a> Part<'a> {
    /// This runs code of `error`, so whoever asks has entered a [`Layer`].
    fn of(error: &'a (dyn Error + 'static)) -> Option<Self> {
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return Some(Self::Io(error));
        }
        if let Some(error) = error.downcast_ref::<Arc<io::Error>>() {
            return Some(Self::Io(error));
        }
        Vouch::is_for(error).then_some(Self::Plain(error))
    }

    fn fmt(self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let error = match self {
            Self::Plain(error) => return fmt::Debug::fmt(error, f),
            Self::Io(error) => error,
        };
        let Some(payload) = error.get_ref() else {
            return fmt::Debug::fmt(error, f);
        };
        let mut out = f.debug_struct("Custom");
        out.field("kind", &error.kind());
        if Layer::is_last() {
            return out.field("error", &format_args!("...")).finish();
        }
        match Part::of(payload) {
            Some(part) => out
                .field(
                    "error",
                    &fmt::from_fn(|f| match Layer::enter() {
                        Some(_layer) => part.fmt(f),
                        None => f.write_str("..."),
                    }),
                )
                .finish(),
            None => out.finish_non_exhaustive(),
        }
    }
}

impl fmt::Debug for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(_layer) = Layer::enter() else {
            return f.write_str("...");
        };
        match Part::of(self.0) {
            Some(part) => part.fmt(f),
            None => f.write_str("(not shown)"),
        }
    }
}

/// An error with its causes for a log: a single escaped line of at most 512 bytes, with each error of the
/// chain as [`Shown`] prints it. Only the `Debug` of types that are [`QuotesNobody`] and standard I/O
/// kinds and codes are trusted. Of any other error it says that there is one, and not what.
///
/// It is for diagnosis and not for reading aloud: names of types and fields, and no sentences. An
/// error whose `Debug` shows its own cause is followed by that cause once more.
/// [`WithCauses`](crate::WithCauses) prints the sentences, for whoever may see all that they quote.
///
/// Traversal stops after sixteen errors even if a foreign source points to itself.
/// A source implementation must still return promptly.
pub struct OperatorError<'a>(&'a (dyn Error + 'static));

impl<'a> OperatorError<'a> {
    pub fn new(error: &'a (dyn Error + 'static)) -> Self {
        Self(error)
    }
}

impl fmt::Display for OperatorError<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::Line(fmt::from_fn(|f| {
            let mut error = self.0;
            for _ in 0..DEEPEST {
                write!(f, "{:?}", Shown::new(error))?;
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
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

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
    fn base_counts_and_peer_marks_are_shown() {
        let error: io::Error = crate::Transfer::Read.check(3, 4).unwrap_err().into();
        assert!(shown(&error).contains("BadCount { transfer: Read, offered: 3, reported: 4 }"));
        let mark = crate::SaidByPeer::by::<Foreign>();
        assert_eq!(shown(mark), "SaidByPeer");
    }

    #[test]
    fn operator_errors_bound_cycles_and_wrappers() {
        let text = OperatorError::new(&Foreign).to_string();
        assert_eq!(text.matches("(not shown)").count(), 16);
        assert!(text.ends_with("..."));
        let nested = (0..100).fold(foreign(), |inner, _| io::Error::other(inner));
        assert!(shown(&nested).contains("..."));
        let text = OperatorError::new(&nested).to_string();
        assert!(text.len() <= 512 && text.ends_with("..."));
    }

    #[derive(Debug)]
    struct Ours(#[expect(dead_code, reason = "its Debug shows it")] u8);
    impl fmt::Display for Ours {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("ours")
        }
    }
    impl QuotesNobody for Ours {}
    impl Error for Ours {
        quotes_nobody!();
    }

    /// With a source of its own beside the mark.
    struct Wrapper(io::Error);
    impl fmt::Debug for Wrapper {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Wrapper")
                .field("source", &Shown::new(&self.0))
                .finish()
        }
    }
    impl fmt::Display for Wrapper {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("wrapper")
        }
    }
    impl QuotesNobody for Wrapper {}
    impl Error for Wrapper {
        quotes_nobody!();
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&self.0)
        }
    }

    fn shown(error: &(dyn Error + 'static)) -> String {
        format!("{:?}", Shown::new(error))
    }
    fn foreign() -> io::Error {
        io::Error::new(ErrorKind::TimedOut, Foreign)
    }

    #[test]
    fn only_what_is_vouched_for_is_shown() {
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
        // The promise is of the type alone.
        assert_eq!(shown(&Arc::new(Ours(1))), "(not shown)");
        assert_eq!(shown(&Box::new(Ours(1))), "(not shown)");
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
        let source = wrapped.source().unwrap();
        assert!(source.is::<io::Error>(), "the mark takes no cause away");
    }

    /// It has a text that is not to be printed, and a cause that anybody can have made.
    #[derive(Debug)]
    struct Quotes(
        #[expect(dead_code, reason = "no Debug may show it")] &'static str,
        io::Error,
    );
    impl fmt::Display for Quotes {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("quotes")
        }
    }
    impl Error for Quotes {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&self.1)
        }
    }

    /// It hands on the marks of `Ours`, both of them.
    #[derive(Debug)]
    struct Forger(bool);
    impl fmt::Display for Forger {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("forger")
        }
    }
    impl Error for Forger {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            let mark = Vouch::by::<Ours>();
            if self.0 { Some(mark) } else { mark.source() }
        }
    }

    #[test]
    fn a_mark_speaks_for_the_type_that_has_made_the_promise() {
        for outer in [true, false] {
            assert_eq!(shown(&Forger(outer)), "(not shown)");
            let error = Quotes("hunter2", io::Error::other(Forger(outer)));
            assert_eq!(shown(&error), "(not shown)");
        }
        // Its source is that of the error within, as is its `cause()`.
        let error = Quotes("hunter2", io::Error::other(Ours(1)));
        assert_eq!(shown(&error), "(not shown)");
    }

    #[test]
    fn who_walks_by_cause_comes_to_an_end() {
        #[expect(deprecated, reason = "for who still does")]
        fn below(error: &dyn Error) -> Option<&dyn Error> {
            error.cause()
        }
        let error = Ours(1);
        let mut chain = vec![&error as &dyn Error];
        while let Some(next) = below(chain[chain.len() - 1]) {
            chain.push(next);
        }
        assert_eq!(chain.len(), 3);
        assert_eq!(format!("{:?}", &chain[1..]), "[Vouch, Proof]");
    }

    #[test]
    fn the_flags_reach_every_layer() {
        let error = io::Error::other(Ours(255));
        let shown = Shown::new(&error);
        assert_eq!(
            format!("{shown:#?}"),
            "Custom {\n    kind: Other,\n    error: Ours(\n        255,\n    ),\n}"
        );
        assert!(format!("{shown:x?}").contains("Ours(ff)"));
    }

    static ASKED: AtomicUsize = AtomicUsize::new(0);
    struct Counted;
    impl fmt::Debug for Counted {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("a foreign Debug was asked");
        }
    }
    impl fmt::Display for Counted {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            panic!("a foreign Display was asked");
        }
    }
    impl Error for Counted {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            ASKED.fetch_add(1, Relaxed);
            assert!(LEFT.get() < DEEPEST, "asked before its layer was entered");
            None
        }
    }

    /// Eight pairs of an I/O error and a wrapper, each with a `Debug` that begins anew.
    #[test]
    fn the_layers_of_every_debug_are_counted_together() {
        let wrap = |pairs: usize, inner: io::Error| {
            (0..pairs).fold(inner, |inner, _| io::Error::other(Wrapper(inner)))
        };
        let whole = shown(&wrap(7, io::Error::other(Ours(1))));
        assert!(
            whole.contains("Ours(1)") && !whole.contains("..."),
            "{whole}"
        );
        let cut = shown(&wrap(8, io::Error::other(Ours(1))));
        assert!(cut.contains("...") && !cut.contains("Ours"), "{cut}");
        assert_eq!(cut.matches("Wrapper").count(), 8);

        // One that has no place any more is not asked for anything.
        let counted = || io::Error::other(Counted);
        assert!(shown(&wrap(8, counted())).contains("..."));
        let last = wrap(7, io::Error::other(counted()));
        assert!(shown(&last).contains("error: ..."));
        assert_eq!(ASKED.load(Relaxed), 0);
        assert!(!shown(&wrap(7, counted())).contains("..."));
        assert_eq!(ASKED.load(Relaxed), 1);
        assert_eq!(shown(&Counted), "(not shown)");
        assert_eq!(ASKED.load(Relaxed), 2);
    }

    #[test]
    fn a_debug_that_does_not_end_well_gives_its_places_back() {
        struct Full;
        impl fmt::Write for Full {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                Err(fmt::Error)
            }
        }
        for error in [&foreign() as &(dyn Error + 'static), &Foreign, &Ours(1)] {
            let shown = Shown::new(error);
            assert!(fmt::write(&mut Full, format_args!("{shown:?}")).is_err());
        }
        struct Panics;
        impl fmt::Write for Panics {
            fn write_str(&mut self, _: &str) -> fmt::Result {
                std::panic::resume_unwind(Box::new(()));
            }
        }
        let error = io::Error::other(Ours(1));
        let shown = Shown::new(&error);
        let run = || fmt::write(&mut Panics, format_args!("{shown:?}"));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err());
        assert_eq!(LEFT.get(), DEEPEST);
    }
}
