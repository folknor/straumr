//! Driver identities for conformance and the subsets that can run a given fixture.
//! A Tokio listener and a Tokio stream have different handoff capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Driver {
    Callback,
    CallbackServer,
    Stub,
    Web,
    WebServer,
    Tokio,
    TokioServer,
    Memory,
}

macro_rules! subset {
    ($name:ident { $($(#[$attr:meta])* $variant:ident),+ }) => {
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub enum $name { $($(#[$attr])* $variant),+ }
        impl $name {
            pub const ALL:&'static [Self]=&[$($(#[$attr])* Self::$variant),+];
        }
        impl From<$name> for Driver {
            fn from(value:$name)->Self {
                match value { $($(#[$attr])* $name::$variant=>Self::$variant),+ }
            }
        }
    }
}
subset!(Listener {
    CallbackServer,
    WebServer,
    TokioServer
});
subset!(WebListener {
    WebServer,
    TokioServer
});
subset!(Caller {
    Callback,
    Web,
    Tokio
});
subset!(Streaming {
    WebServer,
    Web,
    #[cfg(feature = "tokio")]
    Tokio
});
subset!(Disconnect {
    TokioServer,
    WebServer,
    Web
});
/// Cleartext and TLS for every listener in a fixture.
pub fn transports<T: Copy>(drivers: &[T]) -> impl Iterator<Item = (T, bool)> {
    drivers
        .iter()
        .copied()
        .flat_map(|driver| [(driver, false), (driver, true)])
}

use Driver::*;
/// How the input reaches the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Each segment in one read.
    Whole,
    /// One byte per read.
    Drip,
    /// Over a real socket, in reads nobody controls.
    Tcp,
}
use Delivery::*;

pub const HTTP1: [(Driver, Delivery); 11] = [
    (Callback, Whole),
    (Callback, Drip),
    (CallbackServer, Tcp),
    (Stub, Tcp),
    (Web, Whole),
    (Web, Drip),
    (WebServer, Tcp),
    (Tokio, Whole),
    (Tokio, Drip),
    (TokioServer, Tcp),
    (Memory, Whole),
];

/// HTTP/2 listener tests have both prior knowledge and TLS fixtures.
pub fn http2() -> impl Iterator<Item = (WebListener, bool)> {
    transports(WebListener::ALL)
}
