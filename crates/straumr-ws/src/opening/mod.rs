//! The opening handshake of both ends, without I/O: URLs and destinations, the request, its
//! answer, and the policy of a server. It makes connections of the engine, by their public
//! interface. Heads are read and written by HTTP core.
//!
//! An opening that reads its head in pieces is a value that each piece uses up, so what was
//! refused or is done cannot be asked again: see [`Fed`].

pub(crate) mod client;
mod error;
mod fields;
mod grammar;
mod head;
mod keys;
pub(crate) mod server;
mod url;

pub use error::{ConfigError, HeadError, HeaderFault, SubprotocolFault};
pub use grammar::Subprotocol;
pub use keys::{AcceptKey, accept_key};
pub use url::{Destination, UrlError, WsUrl};

/// What an opening has come to with the bytes it was fed.
#[derive(Debug)]
pub enum Fed<T, D> {
    /// The head is not complete. Feed the next bytes to this.
    More(T),
    /// The head is complete and valid.
    Done(D),
}

impl<T, D> Fed<T, D> {
    /// What is done, if it is.
    #[must_use]
    pub fn done(self) -> Option<D> {
        match self {
            Self::More(_) => None,
            Self::Done(done) => Some(done),
        }
    }
}
