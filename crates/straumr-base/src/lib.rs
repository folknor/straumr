#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

#[doc(hidden)]
pub mod ambient;
#[doc(hidden)]
pub mod base64;
#[doc(hidden)]
pub mod calendar;
mod capacity;
mod causes;
#[cfg(target_os = "macos")]
#[doc(hidden)]
pub mod cf;
mod described;
#[cfg(feature = "entropy")]
pub mod entropy;
mod line;
mod lock;
mod locks;
#[doc(hidden)]
pub mod panics;
pub use panics::{IoCause, Shared, SharedCause};
mod peer;
#[cfg(feature = "shortage")]
#[doc(hidden)]
pub mod shortage;
mod shown;
#[doc(hidden)]
pub mod wakers;
pub mod wipe;

/// Every error type of the family says in its impl that it crosses threads. The compiler
/// refuses that of a type that does not, though nobody uses it:
///
/// ```compile_fail,E0277
/// #[derive(Debug)]
/// struct Mine(std::rc::Rc<()>);
/// impl std::fmt::Display for Mine {
///     fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         Ok(())
///     }
/// }
/// impl std::error::Error for Mine where Self: Send + Sync + 'static {}
/// ```
///
/// And it takes one that does:
///
/// ```
/// #[derive(Debug)]
/// struct Mine(std::sync::Arc<()>);
/// impl std::fmt::Display for Mine {
///     fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
///         Ok(())
///     }
/// }
/// impl std::error::Error for Mine where Self: Send + Sync + 'static {}
/// ```
#[cfg(doctest)]
struct ErrorsCrossThreads;

mod count;
pub use capacity::{Capacity, Full, Lease, Permit};
pub use causes::WithCauses;
pub use count::{BadCount, Transfer};
#[doc(hidden)]
pub use line::{Line, write_escaped};
#[doc(hidden)]
pub use lock::{Exclusive, Locks, Rank, Ranked, RankedGuard, Signal, nothing_locked};
pub use peer::SaidByPeer;
#[doc(hidden)]
pub use shown::Vouch;
pub use shown::{OperatorError, QuotesNobody, Shown};

mod stream;
pub mod time;
pub use stream::StreamId;

pub mod ids;
