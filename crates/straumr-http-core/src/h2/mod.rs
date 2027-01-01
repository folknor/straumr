//! Sans-IO HTTP/2 engine.

macro_rules! codepoints {
    ($ty:ident { $( $(#[$attr:meta])* $name:ident = $value:literal, )* }) => {
        impl $ty {
            $(
                $(#[$attr])*
                pub const $name: Self = Self($value);
            )*

            /// The registered name, or `None` for an unknown wire value.
            #[must_use]
            pub const fn name(self) -> Option<&'static str> {
                match self {
                    $(Self::$name => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

pub mod conn;
mod error;
pub mod frame;
pub mod hpack;
mod http_types;
mod request_meta;
mod tuning;

pub use error::{ErrorCode, FrameError};
pub use hpack::HpackError;
pub use tuning::{
    CONTROLS_PER_STREAM, LEAST_HEADER_BLOCK, LEAST_STREAMS, OUTGOING_SECTION, RESETS_PER_STREAM,
    SPARE_CONTINUATIONS,
};

#[cfg(test)]
mod tests {
    use super::conn::{ConnError, Connection, Role};
    use super::{frame, hpack};

    pub(super) fn sid(n: u32) -> frame::StreamId {
        frame::StreamId::new(n).unwrap()
    }

    pub(super) fn initial_encoder() -> hpack::Encoder {
        hpack::Encoder::new(
            crate::h2::hpack::TableSize::new(frame::INITIAL_HEADER_TABLE_SIZE as usize)
                .expect("valid HPACK table size"),
        )
    }

    pub(super) fn initial_decoder() -> hpack::Decoder {
        hpack::Decoder::new(
            crate::h2::hpack::TableSize::new(frame::INITIAL_HEADER_TABLE_SIZE as usize)
                .expect("valid HPACK table size"),
        )
    }

    /// For tests that need to poll the next event themselves.
    #[track_caller]
    pub(super) fn feed_all<R: Role>(conn: &mut Connection<R>, wire: &[u8]) {
        assert_eq!(conn.feed(wire), wire.len(), "short feed: {conn:?}");
    }

    /// Drain even on empty input. Only a reported connection error can
    /// leave a suffix behind. A full buffer gets one drain before retrying.
    #[track_caller]
    pub(super) fn deliver<R: Role>(
        conn: &mut Connection<R>,
        mut wire: &[u8],
        chunk: usize,
        mut drain: impl FnMut(&mut Connection<R>) -> Result<(), ConnError>,
    ) -> Result<(), ConnError> {
        assert_ne!(chunk, 0);
        let mut drained = false;
        loop {
            let n = conn.feed(&wire[..wire.len().min(chunk)]);
            wire = &wire[n..];
            drain(conn)?;
            if wire.is_empty() {
                return Ok(());
            }
            assert!(
                n > 0 || !drained,
                "{} bytes pending after drain: {conn:?}",
                wire.len()
            );
            drained = true;
        }
    }

    #[test]
    #[should_panic(expected = "bytes pending after drain")]
    fn delivery_stops_if_polling_never_makes_room() {
        let mut conn = super::conn::ServerConn::new(super::conn::Config::new());
        let wire = vec![0; 2 * (frame::HEADER_LEN + frame::DEFAULT_MAX_FRAME_SIZE as usize) + 1];
        // Simulate a driver that leaves the input buffer full.
        deliver(&mut conn, &wire, usize::MAX, |_| Ok(())).unwrap();
    }

    #[test]
    fn test_public_types_are_send_and_sync() {
        fn assert<T: Send + Sync>() {}
        assert::<crate::h2::ErrorCode>();
        assert::<crate::h2::frame::Frame<'_>>();
        assert::<crate::h2::hpack::Decoder>();
        assert::<crate::h2::hpack::Encoder>();
        assert::<crate::h2::hpack::HeaderList>();
    }
}
