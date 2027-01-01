//! Streaming connections and the message contract shared with applications.
// What a peer sends and the order in which calls come must not end in a panic. A state that
// has to be there is part of a type, or its absence is an error: docs/lints.md.
#![deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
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
pub(crate) mod request;
mod stage;
mod upload;
pub use crate::issues::{MetadataOnly, NoPlace, NoValue, NoWorker, Refusal, SettledErrorTooLarge};
pub use crate::{Peer, threads::Threads};
pub use body::{BlockingBody, Body, BodyWatch};
use body::{Demand, Incoming, Packet, Piece};
pub use concurrency::{Concurrency, ManualQueueClock, Place};
pub use filter::BodyFilter;
use reply::{Producer, Reader, SyncReader, Upgrade};
pub use reply::{Reply, ReplyDecision, ReplyOutcome, Trailers};
pub use request::ContextInfo;
pub mod blocking;
pub(crate) mod caller;
mod config;
pub(crate) mod drive;
pub(crate) mod established;
#[cfg(feature = "h2")]
mod h2;
pub(crate) mod memory;
#[cfg(feature = "h2")]
pub use h2::Http2;
mod link;

pub(crate) mod sync;
mod values;
pub use config::{Config, OnDisconnect, Resources};
pub use drive::{Handoff, Upgraded};
pub use established::OpeningError;
pub use sync::Workers;
pub use values::Values;

#[cfg(feature = "tokio")]
pub mod runtime;
pub mod sse;
pub(crate) type Task<T> = std::pin::Pin<Box<dyn Future<Output = T> + Send>>;

/// All that connections ask of an application.
#[derive(Clone, Copy)]
pub(crate) enum Entry {
    Threads,
    BlockingStream,
    #[cfg(feature = "tokio")]
    TokioStream,
    #[cfg(feature = "tokio")]
    TokioServer,
}
impl Entry {
    pub fn supports(self, group: crate::Upgrades) -> bool {
        match self {
            Self::Threads => group.takeover || group.session,
            Self::BlockingStream => group.state,
            #[cfg(feature = "tokio")]
            Self::TokioStream => group.state,
            #[cfg(feature = "tokio")]
            Self::TokioServer => group.tokio,
        }
    }
}

pub(crate) trait Service: Send + Sync + 'static {
    /// Check declared handoffs and timer requirements before any input.
    fn check(&self, entry: Entry) -> Result<(), crate::InvalidSetting>;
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

#[cfg(test)]
mod tests;
