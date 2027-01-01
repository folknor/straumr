use super::{Locks, Rank};
use std::{any::TypeId, cell::Cell, io::Write, panic::Location, process::abort};

/// What tells a crate from others, and its name.
type Of = (fn() -> TypeId, &'static str);

/// What a thread holds. All of it is of one crate, as nothing else can be taken with it.
pub(super) struct Held {
    /// Of the classes.
    pub bits: Cell<u32>,
    /// The crate of these, if there are any.
    pub of: Cell<Of>,
    /// Where a bit is set, the name of the class.
    pub names: [Cell<&'static str>; u32::BITS as usize],
}

thread_local! {
    /// Without a drop, so that it is there for the drops of other such values.
    pub(super) static HELD: Held = const {
        Held {
            bits: Cell::new(0),
            of: Cell::new((TypeId::of::<()>, "")),
            names: [const { Cell::new("") }; u32::BITS as usize],
        }
    };
}

#[track_caller]
pub(super) fn check<R: Rank>() {
    let at = Location::caller();
    HELD.with(|held| {
        let bits = held.bits.get();
        if bits & !R::UNDER != 0 || bits != 0 && held.of.get().0() != TypeId::of::<R::Of>() {
            violated(&format!("{} of {}", R::NAME, R::Of::OF), held, at);
        }
    });
}

#[track_caller]
pub(super) fn nothing() {
    let at = Location::caller();
    HELD.with(|held| {
        if held.bits.get() != 0 {
            violated("code of others", held, at);
        }
    });
}

/// The message is only an attempt. No panic hook, logger or observer is asked, which are code
/// of others too, but somebody can have standard error locked.
#[cold]
pub(super) fn violated(next: &str, held: &Held, at: &Location<'_>) -> ! {
    let bits = held.bits.get();
    let names = held.names.iter().enumerate();
    let names: Vec<_> = names
        .filter(|(n, _)| bits >> n & 1 == 1)
        .map(|(_, name)| name.get())
        .collect();
    let (names, of) = (names.join(", "), held.of.get().1);
    // One best-effort write. A backtrace can itself need locks.
    let message = format!("straumr: {next} with a lock held: {names} of {of}\nat {at}\n");
    // direct output: a lock violation must abort without invoking a logger or observer.
    end(std::io::stderr(), message.as_bytes())
}

pub(super) fn end(mut output: impl Write, message: &[u8]) -> ! {
    let _told = output.write(message);
    abort()
}
