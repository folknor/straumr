//! How a stream says what the traits of its interface have no word for, and how a driver says how
//! long its calls may wait.
//!
//! This module is for whoever drives a stream: what an error allows, whether `Pending` means that
//! there is nothing, who ends the wait once output is lost, and the bounds of a blocking call.
//! [`transport`] is for whoever makes one that blocks, and `Blocking` (with the feature `blocking`) makes one of a stream that
//! is polled.
//!
//! # Why the thread carries it
//!
//! Four things are known to a call of a stream and not to its arguments: that it was put off, that
//! output was lost, which transport may not wait, and until when the others may. They are marks of
//! the thread, beside the call, since the layers between a driver and its transport can be
//! somebody else's. Those know of `Read` and `Write`, or of their asynchronous twins, and hand on
//! only what these have. A trait of the family's own with the bounds as an argument and a richer
//! result would not replace the marks: below a foreign layer there can be another TLS stream, which has to
//! hear the same. It would be a second protocol that has to agree with this one wherever
//! the two meet.
//!
//! What that costs is that other work in the middle of a call would hear the marks too. So each is
//! bound to the call it was made for: [`apart`] takes all four away, and the family runs the
//! wakers, clocks, loggers and destructors of others so. What a foreign stream does on the side inside of its own
//! `read`, it has to do so itself.
mod apart;
mod ask;
#[cfg(feature = "blocking")]
mod blocking;
mod bounds;
mod budget;
mod ending;
mod exchange;
mod loss;
mod scopes;
mod suspension;
pub mod transport;
mod verdict;

pub use crate::tuning::LAST_ANSWER_TIME;
pub use apart::apart;
pub use ask::{Asked, ask, come_again, put_off};
#[cfg(feature = "blocking")]
pub use blocking::{Blocking, SelfDriven};
pub use bounds::{Bound, BoundedIo, Cut, NoWaitScope, Operation, TransportTimeout, WritePolicy};
pub use budget::Budget;
pub use ending::{Confirmation, Delivery, EndCall, OutputEnd, Punctual, WriteEnd};
pub use exchange::{Exchanged, Look, Step, exchange};
pub use loss::{ask_past_loss, read_past_loss, read_until_loss, say_loss, waits_past_loss};
pub use suspension::without_waiting;
pub(crate) use verdict::original_failure;
pub use verdict::{
    AfterRead, AfterWrite, Terminal, after_read, after_write, conclude, deferred, ended_by,
    lasting, news_of_loss, over, poll_again, poll_stream, recalled, terminal_timeout, timed_out,
};

#[cfg(test)]
mod tests;
