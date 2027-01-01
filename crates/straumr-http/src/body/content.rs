use super::*;
/// A checked zero-length reader needs no upload but remains a one-shot source.
pub(crate) enum Content {
    Bytes(Given),
    VerifiedEmpty,
    Stream(Reader, Option<std::num::NonZeroU64>),
}
impl Content {
    pub(crate) fn length(&self) -> Option<u64> {
        match self {
            Self::Bytes(b) => Some(b.len() as u64),
            Self::VerifiedEmpty => Some(0),
            Self::Stream(_, n) => n.map(std::num::NonZeroU64::get),
        }
    }
    fn replay_bytes(&self) -> Option<Given> {
        match self {
            Self::Bytes(bytes) => Some(bytes.clone()),
            Self::VerifiedEmpty | Self::Stream(..) => None,
        }
    }
    pub(crate) fn again(&self) -> Option<Self> {
        self.replay_bytes().map(Self::Bytes)
    }
    pub(crate) fn redirect(&self) -> Option<Body> {
        Some(Body {
            source: Source::Bytes(self.replay_bytes()?),
        })
    }
    pub(crate) fn open(self) -> Option<Producer> {
        Some(Producer(match self {
            Self::Bytes(b) if !b.is_empty() => Producing::Bytes(Unread::new(b)),
            Self::Stream(source, n) => {
                Producing::Stream(Checked::new(source, n.map(std::num::NonZeroU64::get)))
            }
            _ => return None,
        }))
    }
}

/// Only the source can certify that a nonempty block is the last one.
pub(crate) struct Producer(Producing);
enum Producing {
    Bytes(Unread),
    Stream(Checked),
}
pub(crate) struct Block {
    pub size: usize,
    pub last: bool,
}
impl Producer {
    pub(crate) fn poll_block(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<Result<Block>> {
        debug_assert!(!buf.is_empty());
        let block = match &mut self.0 {
            Producing::Bytes(bytes) => Block {
                size: bytes.take(buf),
                last: bytes.is_empty(),
            },
            Producing::Stream(reader) => {
                let size = std::task::ready!(reader.poll_read(cx, buf))?;
                Block {
                    size,
                    last: size == 0 || (reader.confirmed()),
                }
            }
        };
        Poll::Ready(Ok(block))
    }
}
