/// A nonzero 31-bit HTTP/2 stream number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(std::num::NonZeroU32);
impl StreamId {
    pub const MAX: Self = Self::new(0x7fff_ffff).unwrap();
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        match std::num::NonZeroU32::new(value) {
            Some(n) if value <= 0x7fff_ffff => Some(Self(n)),
            _ => None,
        }
    }
    pub const fn masked(value: u32) -> Option<Self> {
        Self::new(value & 0x7fff_ffff)
    }
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0.get()
    }
    #[must_use]
    pub const fn is_client_initiated(self) -> bool {
        self.value() % 2 == 1
    }
}
