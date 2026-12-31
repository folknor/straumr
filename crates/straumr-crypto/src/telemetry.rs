//! Structured observations of crypto operations.
use straumr_diagnostics::{
    Level::{Debug, Error, Warn},
    Metadata as Meta,
};

straumr_diagnostics::events! {Event {
    /// A request for random bytes failed. The caller may recover or return an
    /// error.
    EntropyUnavailable => Meta::new(Warn, None),
    /// Another thread was at work with the same RSA key, so this operation made a blinding
    /// pair of its own. That is slower and as safe.
    RsaBlindingCacheBusy => Meta::new(Debug, None),
    /// A private operation with an RSA key gave a wrong result: the key is damaged
    /// in memory, or this machine miscomputed. Nothing of it was released. If
    /// `recovered`, a second computation without the CRT was right, which takes
    /// about four times as long. Reported for every such operation.
    RsaFault {
        recovered: bool,
    } => Meta::new(Error, None),
}}
