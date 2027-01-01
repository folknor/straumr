//! Issuing certificates, CRLs and OCSP responses.
//!
//! An [`Issuer`] is a certificate with its key. It says no more than its certificate permits it to:
//! a [`Profile`] outside of its path length, its purposes, its names or its time is refused before
//! there are any bytes to sign, by the rules that a relying party goes by. That is why this layer
//! stands above the validation of paths, and what it signs is encoded in [`x509`](crate::x509),
//! beside the readers.
//!
//! Trust in the issuer and allocation of unique serial numbers remain with the application.
mod crl;
mod error;
mod issuer;
mod loopback;
mod ocsp;
mod profile;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod fixtures;
#[cfg(test)]
mod tests;

pub use crl::Crl;
pub use error::IssueError;
pub use issuer::Issuer;
pub use ocsp::Response;
pub use profile::Profile;
