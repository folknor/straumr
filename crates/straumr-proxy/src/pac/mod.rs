//! PAC scripts. Windows and macOS find, fetch and run them natively, macOS also
//! one that is given as text. Everything else needs the `pac` feature.
//!
//! Which engine is for which source is said in `pac_source`, and which of them a build has in
//! `engine`. Nothing else here goes by the system.
use crate::proxy::Route;

mod answer;
mod engine;
mod notice;
#[cfg(feature = "pac")]
mod script;
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
mod wpad;

pub use answer::{PacAnswer, PacRejection, decode_pac_result, parse_pac_result};
pub(crate) use engine::{Engine, Setup};
pub(crate) use notice::Generation;
#[cfg(feature = "pac")]
pub use script::PacScript;

/// What came of asking a script.
#[derive(Debug)]
#[cfg_attr(
    not(all(feature = "pac", any(test, not(target_os = "macos")))),
    expect(
        dead_code,
        reason = "only the portable engine can say that there is none, and without any engine nothing is asked"
    )
)]
pub(crate) enum Pac {
    Routes(Vec<Route>),
    /// A search of this crate's own that came to no script.
    Absent(Generation),
    /// There is no way to the server of the script. Where the engine of the system
    /// searches, that is also how it says that there is none on this network.
    Unreachable(crate::error::PacUnreachable, Generation),
}
