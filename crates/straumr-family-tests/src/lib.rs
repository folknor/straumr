//! Shared contracts for the process peers and integration tests.

pub mod sftp_contract;

/// The examples of the guides compile, and run unless they say `no_run`. The `workspace` script
/// finds a page with an example that is missing here.
#[cfg(doctest)]
mod guides {
    #[doc = include_str!("../../../docs/timeouts-and-errors.md")]
    mod timeouts_and_errors {}
    #[doc = include_str!("../../../docs/tls-trust.md")]
    mod tls_trust {}
}
