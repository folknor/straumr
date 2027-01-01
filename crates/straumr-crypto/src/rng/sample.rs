//! Uniform bounded draws for scalar generation and Miller-Rabin witnesses.
use super::{RngCore, RngError};
use crate::bignum::BoxedUint;
use crate::ct::ConstantTimeLess;
use straumr_base::wipe::Zeroizing;

/// A bounded draw fails either at its source or after a full run of rejected
/// candidates. Closed so that callers must distinguish these outcomes.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DrawError {
    Source(RngError),
    Exhausted,
}

impl core::fmt::Display for DrawError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Source(_) => f.write_str("random draw failed"),
            Self::Exhausted => f.write_str("random sampling retry limit exceeded"),
        }
    }
}
impl core::error::Error for DrawError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Source(error) => Some(error),
            Self::Exhausted => None,
        }
    }
}
impl straumr_base::QuotesNobody for DrawError {}

pub(crate) const DRAW_LIMIT: usize = 128;

/// Uniform in [low, upper). Mask unused bits before rejection so even a
/// 521-bit order accepts about half the draws or more. Both comparisons
/// run before revealing the verdict, independent of the accepted scalar.
pub(crate) fn uniform_below<R: RngCore>(
    low: u64,
    upper: &BoxedUint,
    rng: &mut R,
) -> Result<BoxedUint, DrawError> {
    let lower = BoxedUint::from_u64(low);
    draw(upper.public_bit_len(), rng, |bytes| {
        let base = BoxedUint::from_be_bytes(bytes);
        (!base.ct_lt(&lower) & base.ct_lt(upper))
            .declassify()
            .then_some(base)
    })
}

/// Draws numbers of at most `bits` bits, big-endian, until `accept` makes something of one,
/// or [`DRAW_LIMIT`] is reached. Every number is as likely as another, so if `accept` goes by
/// the number alone and takes each for something else, so is every result. How many
/// were refused is public.
///
/// The highest bits are cut off here. The nonces of RFC 6979 lose the lowest instead, so they do
/// not come from here.
pub(crate) fn draw<T, R: RngCore>(
    bits: usize,
    rng: &mut R,
    accept: impl Fn(&[u8]) -> Option<T>,
) -> Result<T, DrawError> {
    let mut bytes = Zeroizing::new(alloc::vec![0u8; bits.div_ceil(8)]);
    for _ in 0..DRAW_LIMIT {
        rng.try_fill_bytes(&mut bytes).map_err(DrawError::Source)?;
        if !bits.is_multiple_of(8) {
            bytes[0] &= (1 << (bits % 8)) - 1;
        }
        if let Some(accepted) = accept(&bytes) {
            return Ok(accepted);
        }
    }
    Err(DrawError::Exhausted)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_final_draw() {
        for success in [false, true] {
            let calls = core::cell::Cell::new(0);
            let result = draw(8, &mut crate::test_util::drbg(b"sample", b"nonce"), |_| {
                calls.set(calls.get() + 1);
                (success && calls.get() == DRAW_LIMIT).then_some(())
            });
            assert_eq!(calls.get(), DRAW_LIMIT);
            assert_eq!(
                result,
                if success {
                    Ok(())
                } else {
                    Err(DrawError::Exhausted)
                }
            );
        }
    }
}
