#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod causes;
mod lock;
#[doc(hidden)]
pub mod panics;
mod peer;
mod shown;

pub use causes::WithCauses;
#[doc(hidden)]
pub use lock::{Lock, Signal};
pub use peer::SaidByPeer;
#[doc(hidden)]
pub use shown::{Known, Recogniser, Shown};
