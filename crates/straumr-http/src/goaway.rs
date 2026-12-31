//! What the requests on a connection keep of the `GOAWAY` of its peer. A build without HTTP/2 has
//! the same records, with a value in them that nobody can make, so nothing else depends on the
//! feature.

#[cfg(feature = "h2")]
mod word {
    pub(crate) use straumr_http_core::h2::conn::PeerGoAway;

    pub(crate) fn code(goaway: PeerGoAway) -> impl std::fmt::Display {
        goaway.code
    }
    pub(crate) fn number(goaway: PeerGoAway) -> u32 {
        goaway.code.value()
    }
}
#[cfg(not(feature = "h2"))]
mod word {
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum PeerGoAway {}

    pub(crate) fn code(goaway: PeerGoAway) -> &'static str {
        match goaway {}
    }
    pub(crate) fn number(goaway: PeerGoAway) -> u32 {
        match goaway {}
    }
}
pub(crate) use word::{PeerGoAway, code, number};
