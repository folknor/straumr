//! Streaming connections and the message contract shared with applications.
// What a peer sends and the order in which calls come must not end in a panic. A state that
// has to be there is part of a type, or its absence is an error: docs/lints.md. Tests are
// left out, and so is the library as they are built with it.
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]
use crate::events::Whose;
use std::sync::Arc;
pub(crate) mod ahead;

mod blocks;
pub(crate) mod body;
mod chunks;
pub(crate) mod concurrency;
pub mod field;
mod filter;
mod held;
mod producer;
pub(crate) mod quiet;
mod refusal;
pub(crate) mod reply;
mod reports;
mod stage;
mod upload;
pub(crate) use reports::Reports;
pub(crate) mod request;
pub use crate::{Peer, threads::Threads};
pub use body::{BlockingBody, Body, BodyWatch};
use body::{Demand, Incoming, Packet, Piece};
pub use concurrency::{Concurrency, ManualQueueClock, NoPlace, Place};
pub use filter::BodyFilter;
pub use refusal::Refusal;
pub use reply::{MetadataOnly, Reply, SettledErrorTooLarge, Trailers};
use reply::{Producer, Reader, SyncReader, Upgrade};
pub use request::ContextInfo;
pub mod blocking;
pub(crate) mod drive;
pub(crate) mod established;
#[cfg(feature = "h2")]
mod h2;
#[cfg(feature = "h2")]
pub use h2::Http2;
#[cfg(unix)]
mod local;
pub(crate) mod outbox;
pub(crate) mod park;
pub(crate) mod sync;
mod values;
pub use drive::{Config, Handoff, OnDisconnect, Resources, Upgraded};
pub use established::OpeningError;
pub use sync::{NoWorker, Workers};
pub use values::{NoValue, Values};

#[cfg(feature = "tokio")]
pub mod runtime;
pub mod sse;
pub(crate) type Task<T> = std::pin::Pin<Box<dyn Future<Output = T> + Send>>;

/// All that connections ask of an application.
pub(crate) trait Service: Send + Sync + 'static {
    /// Whether its work can run on a driver without Tokio.
    fn check_blocking(&self) -> Result<(), crate::InvalidSetting>;
    /// Answer a request. What is synchronous may block the thread that polls this if `leave`
    /// holds there. Dropping it gives the request up.
    fn dispatch(
        &self,
        request: request::Delivery,
        leave: sync::Leave,
    ) -> std::pin::Pin<Box<dyn Future<Output = Reply> + Send + '_>>;
    /// What every answer of the application has, for one that the driver makes in its place.
    fn decorate(&self, reply: Reply) -> Reply;
}
