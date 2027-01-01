//! The end that is asked.

mod error;
mod opening;
mod policy;
mod request;
mod upgrade;

pub use error::{RequestRefusal, write_refusal};
pub use opening::{Accepted, Negotiated, Requested, ServerOpening};
pub use policy::{AcceptPolicy, Decision, Endpoint, OriginPolicy, ResponseFields};
pub use request::ServerHandshake;
pub use upgrade::{Upgrade, WrongUpgradeState};
