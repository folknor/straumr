//! Nobody looks into this build: what `observed.rs` has for those that somebody does,
//! with nothing in it.
use super::Features;

macro_rules! nothing {
    ($($any:tt)*) => {};
}
pub(super) use nothing as token_table;
pub(super) use nothing as compiled_in;
pub(crate) use nothing as declare;

/// Does `$call`. The work is not evaluated.
macro_rules! record {
    ($id:ident $({$work:expr})? => $call:block) => {
        $call
    };
}
pub(crate) use record;

#[inline]
pub(super) fn answer(host: Features, needed: Features) -> bool {
    host.contains(needed)
}

#[inline]
pub(crate) fn uncounted<R>(f: impl FnOnce() -> R) -> R {
    f()
}
