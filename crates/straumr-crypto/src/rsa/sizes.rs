//! Which sizes of modulus a caller takes. What a key may cost whatever its caller says is in
//! `super::work`.

use super::work::{MAX_MODULUS_BITS, MIN_MODULUS_BITS};

/// The sizes of RSA modulus, in bits, that a reader of keys accepts.
///
/// There is always one, and all of them are within [`SUPPORTED`](Self::SUPPORTED). Sizes are
/// only ever taken away, so whoever wants none has no value of this type but the `None` of
/// [`at_least`](Self::at_least) or [`up_to`](Self::up_to).
///
/// It is a bound on the key itself, and decides nothing about which signatures to trust.
/// Whoever decides that sets a floor of their own, which can well be above that of
/// [`DEFAULT`](Self::DEFAULT).
///
/// A key that is read may cost what one of the largest size accepted does, with a public
/// exponent of 256 bits and, if it is private, eight primes. Those two limits are the same for
/// everybody. To accept fewer primes, look at
/// [`factor_count`](super::RsaPrivateKey::factor_count) of the key, which by then has
/// been checked and paid for.
///
/// ```
/// use straumr_crypto::rsa::ModulusSizes;
/// const SIZES: Option<ModulusSizes> = ModulusSizes::DEFAULT.at_least(3072);
/// let sizes = SIZES.expect("the default goes further than that");
/// assert!(sizes.contains(4096) && !sizes.contains(2048));
/// // Nothing that is taken away comes back.
/// assert_eq!(sizes.at_least(1024), Some(sizes));
/// assert_eq!(sizes.up_to(2048), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModulusSizes {
    min: u32,
    max: u32,
}

impl ModulusSizes {
    /// **Insecure by itself.** Every size that the arithmetic takes, 256 to 16384 bits. The
    /// smallest are factored in minutes. This is for a caller that holds the key to a limit
    /// of its own afterwards, and for legacy stacks and test suites (PHP's ext/openssl
    /// tests use 512-bit keys).
    pub const SUPPORTED: Self = Self {
        min: MIN_MODULUS_BITS,
        max: MAX_MODULUS_BITS,
    };

    /// What a reader accepts that is told nothing else, 1024 to 16384 bits. The floor
    /// keeps PKCS#1 v1.5 padding arithmetic far from its `k < 11` edge and refuses
    /// obviously broken moduli from a hostile SPKI.
    pub const DEFAULT: Self = Self {
        min: 1024,
        max: MAX_MODULUS_BITS,
    };

    /// What [`RsaPrivateKey::try_generate`](super::RsaPrivateKey::try_generate) makes, 2048
    /// to 8192 bits.
    pub const GENERATION: Self = Self {
        min: 2048,
        max: 8192,
    };

    const fn new(min: u32, max: u32) -> Option<Self> {
        if min <= max {
            Some(Self { min, max })
        } else {
            None
        }
    }

    /// Those of these sizes that have `min` bits or more.
    #[must_use]
    pub const fn at_least(self, min: u32) -> Option<Self> {
        let min = if min > self.min { min } else { self.min };
        Self::new(min, self.max)
    }

    /// Those of these sizes that have `max` bits or fewer.
    #[must_use]
    pub const fn up_to(self, max: u32) -> Option<Self> {
        let max = if max < self.max { max } else { self.max };
        Self::new(self.min, max)
    }

    /// The smallest one.
    #[must_use]
    pub const fn min(self) -> u32 {
        self.min
    }

    /// The largest one.
    #[must_use]
    pub const fn max(self) -> u32 {
        self.max
    }

    /// Whether a modulus of `bits` bits is accepted.
    #[must_use]
    pub const fn contains(self, bits: u32) -> bool {
        self.min <= bits && bits <= self.max
    }
}

const _: () = {
    let supported = ModulusSizes::SUPPORTED;
    let (default, generation) = (ModulusSizes::DEFAULT, ModulusSizes::GENERATION);
    assert!(supported.contains(default.min) && supported.contains(default.max));
    assert!(default.contains(generation.min) && default.contains(generation.max));
    assert!(default.min <= default.max && generation.min <= generation.max);
};

impl Default for ModulusSizes {
    /// [`DEFAULT`](Self::DEFAULT)
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl core::fmt::Display for ModulusSizes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}..={}", self.min, self.max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both limits only take sizes away, wherever they are, and none are left as `None`.
    #[test]
    fn limits_intersect() {
        let all = ModulusSizes::SUPPORTED;
        let limits = [0, 1, 255, 256, 257, 2048, 16383, 16384, 16385, u32::MAX];
        for min in limits {
            for max in limits {
                let one = all.at_least(min).and_then(|sizes| sizes.up_to(max));
                let other = all.up_to(max).and_then(|sizes| sizes.at_least(min));
                assert_eq!(one, other, "{min} {max}");
                for bits in limits {
                    let expected = all.contains(bits) && min <= bits && bits <= max;
                    let contains = one.is_some_and(|sizes| sizes.contains(bits));
                    assert_eq!(contains, expected, "{bits} of {min}..={max}");
                }
                assert!(one.is_none_or(|sizes| sizes.min() <= sizes.max()));
            }
        }
    }
}
