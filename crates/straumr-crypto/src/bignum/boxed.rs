//! Runtime-sized unsigned big integers (heap-backed).
//!
//! [`BoxedUint`] stores its limbs on the heap, so its width is chosen at
//! runtime rather than in the type. This is used where a value's size is only
//! known at parse time - most importantly RSA public keys read from a
//! certificate, whose modulus size varies. The fixed-size [`Uint`](super::Uint)
//! remains the choice when the width is known at compile time.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::limbs::Limbs;
use super::mul::mac;
use super::uint::{LIMB_BITS, Limb, adc, sbb};
use crate::ct::{Choice, ConstantTimeEq, ConstantTimeGreater, ConstantTimeLess};
use alloc::vec;
use alloc::vec::Vec;

/// The requested encoding would discard nonzero high bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WidthError {
    /// Requested width in bytes. The magnitude is not exposed.
    pub width: usize,
}
impl core::fmt::Display for WidthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "integer does not fit in {} bytes", self.width)
    }
}
impl core::error::Error for WidthError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for WidthError {}

// `ConditionallySelectable` (used for the limb-wise select) requires `Copy`,
// which `Limb` satisfies; `BoxedUint` itself selects via an inherent method.

/// `a + b + carry` over equal-length limb slices, returning `(sum, carry_out)`.
/// Shared with [`super::boxed_montgomery`].
pub(super) fn adc_limbs(a: &[Limb], b: &[Limb], carry_in: Limb) -> (Limbs, Limb) {
    let mut out = Limbs::zeroed(a.len());
    let mut c = carry_in;
    for i in 0..a.len() {
        let (s, co) = adc(a[i], b[i], c);
        out[i] = s;
        c = co;
    }
    (out, c)
}

/// `a - b - borrow` over equal-length limb slices, returning `(diff, borrow_out)`.
/// Shared with [`super::boxed_montgomery`].
pub(super) fn sbb_limbs(a: &[Limb], b: &[Limb], borrow_in: Limb) -> (Limbs, Limb) {
    let mut out = Limbs::zeroed(a.len());
    let mut bo = borrow_in;
    for i in 0..a.len() {
        let (d, b) = sbb(a[i], b[i], bo);
        out[i] = d;
        bo = b;
    }
    (out, bo)
}

/// Selects `a` if `choice` is true, else `b`, limb-by-limb (constant time).
/// Shared with [`super::boxed_montgomery`].
pub(super) fn select_limbs(a: &[Limb], b: &[Limb], choice: Choice) -> Limbs {
    let mut out = Limbs::zeroed(a.len());
    crate::ct::select_limbs_into(a, b, choice, &mut out);
    out
}

/// Constant-time bitwise long division of `x` by `n` (`n.len()` limbs, top
/// limb nonzero), leaving the remainder in `r` (`n.len()` limbs). `scratch`
/// (`n.len()` limbs) holds the trial subtraction; `on_bit(i, bit, ge)` is told
/// each quotient bit, at limb `i` / bit `bit` of the quotient.
///
/// Allocation-free and in place: the old per-bit `adc_limbs` / `sbb_limbs` /
/// `select_limbs` returned three fresh `Vec`s per input bit. The top
/// `n.len() − 1` limbs of `x` are loaded into `r` directly - a value below
/// `2^(64·(n.len()−1)) ≤ n` is its own remainder with quotient bits zero - so
/// only the remaining limbs run the shift/subtract/select loop. Every branch
/// is on limb counts and bit positions (public widths), none on values.
fn long_divide(
    x: &[Limb],
    n: &[Limb],
    r: &mut [Limb],
    scratch: &mut [Limb],
    mut on_bit: impl FnMut(usize, u32, Choice),
) {
    let m = n.len();
    let pre = x.len().min(m - 1);
    let rest = x.len() - pre;
    r.fill(0);
    r[..pre].copy_from_slice(&x[rest..]);
    for i in (0..rest).rev() {
        let mut bit = LIMB_BITS as u32;
        while bit > 0 {
            bit -= 1;
            // r = (r << 1) | next bit of x
            let mut carry = (x[i] >> bit) & 1;
            for w in r.iter_mut() {
                let next = *w >> (LIMB_BITS - 1);
                *w = (*w << 1) | carry;
                carry = next;
            }
            // Subtract n when the shift overflowed or r >= n.
            let mut bo: Limb = 0;
            for j in 0..m {
                let (d, b) = sbb(r[j], n[j], bo);
                scratch[j] = d;
                bo = b;
            }
            let ge = Choice::from_bit((carry | (bo ^ 1)) as u8);
            crate::ct::assign_limbs(&mut r[..m], &scratch[..m], ge);
            on_bit(i, bit, ge);
        }
    }
}

/// An unsigned integer of any width, such as the modulus or a prime of an RSA key.
/// It is made from big-endian bytes and written as such.
///
/// Use this type for public numbers and [`SecretInt`] for private components.
/// Equality and [`bit_len`](Self::bit_len) take variable time. Internal arithmetic
/// also uses this storage for intermediates, so it wipes on drop and its debug
/// output reveals only the width. Numbers are equal if their values are, whatever
/// the number of bytes they were made from.
#[derive(Clone)]
pub struct BoxedUint {
    pub(super) limbs: Limbs,
}

impl core::fmt::Debug for BoxedUint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoxedUint")
            .field("limbs", &self.limbs.len())
            .finish_non_exhaustive()
    }
}

// Match der::unsigned_magnitude. On 32-bit targets the bytes can fit in memory
// even when their bit count would wrap into the range of ordinary key sizes.
fn magnitude_bits(lower_limbs: usize, top_zeros: u32) -> usize {
    lower_limbs
        .saturating_mul(LIMB_BITS)
        .saturating_add(LIMB_BITS - top_zeros as usize)
}

/// An integer whose value is secret. Only guarded fixed-width exports are available.
///
/// ```compile_fail
/// use straumr_crypto::bignum::SecretInt;
/// let d = SecretInt::from_be_bytes(&[3]);
/// let bits = d.bit_len();
/// ```
#[derive(Clone)]
pub struct SecretInt(BoxedUint);
impl SecretInt {
    /// Reads a secret without trimming leading zeros.
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        Self(BoxedUint::from_be_bytes(bytes))
    }
    /// Writes exactly the requested length into a buffer guarded even on error.
    pub fn to_be_bytes(&self, len: usize) -> Result<crate::secret::SecretBytes, WidthError> {
        let mut out = straumr_base::wipe::Zeroizing::new(vec![0u8; len]);
        self.0.write_be_bytes(&mut out)?;
        Ok(crate::secret::SecretBytes::new(out))
    }
    pub(crate) fn arithmetic(&self) -> &BoxedUint {
        &self.0
    }
    pub(crate) fn declassify(mut self) -> BoxedUint {
        crate::ct::declassify_mut(&mut self.0.limbs[..]);
        self.0
    }
}
impl core::fmt::Debug for SecretInt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretInt([REDACTED])")
    }
}
impl ConstantTimeEq for SecretInt {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}
impl BoxedUint {
    /// Moves this allocation into a secret integer without copying it.
    pub fn into_secret(self) -> SecretInt {
        SecretInt(self)
    }
}

impl straumr_base::wipe::ZeroizeOnDrop for SecretInt {}

impl BoxedUint {
    #[cfg(test)]
    /// The value zero, occupying `limbs` limbs.
    pub(crate) fn zero(limbs: usize) -> Self {
        BoxedUint {
            limbs: Limbs::zeroed(limbs.max(1)),
        }
    }

    /// Creates a `BoxedUint` from a single 64-bit value.
    pub(crate) fn from_u64(v: u64) -> Self {
        BoxedUint {
            limbs: Limbs::copied(&[v]),
        }
    }

    /// A copy of little-endian limbs. An empty slice is zero.
    pub(crate) fn from_slice(limbs: &[Limb]) -> Self {
        BoxedUint {
            limbs: if limbs.is_empty() {
                Limbs::zeroed(1)
            } else {
                Limbs::copied(limbs)
            },
        }
    }

    /// [`from_slice`](Self::from_slice) of a `Vec`, which nobody wipes. So this is for
    /// tests.
    #[cfg(test)]
    #[expect(
        clippy::needless_pass_by_value,
        reason = "for the numbers that tests spell out"
    )]
    pub(crate) fn from_limbs(limbs: Vec<Limb>) -> Self {
        Self::from_slice(&limbs)
    }

    /// Interprets `bytes` as a big-endian integer.
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let nlimbs = bytes.len().div_ceil(8).max(1);
        let mut limbs = Limbs::zeroed(nlimbs);
        let mut end = bytes.len();
        let mut i = 0;
        while end > 0 {
            let start = end.saturating_sub(8);
            let mut buf = [0u8; 8];
            let slice = &bytes[start..end];
            buf[8 - slice.len()..].copy_from_slice(slice);
            limbs[i] = Limb::from_be_bytes(buf);
            i += 1;
            end = start;
        }
        BoxedUint { limbs }
    }

    /// Encode a public integer with no leading zeroes. Zero occupies one byte.
    /// This reveals the magnitude.
    pub fn minimal_be_bytes(&self) -> Vec<u8> {
        self.to_be_bytes(self.bit_len().div_ceil(8).max(1))
            .expect("width from bit length")
    }

    /// Zero-pad to exactly `len` bytes, refusing truncation.
    pub fn to_be_bytes(&self, len: usize) -> Result<Vec<u8>, WidthError> {
        let mut out = vec![0u8; len];
        self.write_be_bytes(&mut out)?;
        Ok(out)
    }

    /// Refuse truncation before changing any output byte. Only the aggregate
    /// overflow verdict is public, never which high byte was nonzero.
    pub fn write_be_bytes(&self, out: &mut [u8]) -> Result<(), WidthError> {
        let len = out.len();
        let mut overflow = 0u8;
        for (i, &limb) in self.limbs.iter().enumerate() {
            let le = limb.to_le_bytes();
            for (b, &byte) in le.iter().enumerate() {
                let pos = i * 8 + b;
                if pos >= len {
                    overflow |= byte;
                }
            }
        }
        if crate::ct::declassify(overflow != 0) {
            return Err(WidthError { width: len });
        }
        out.fill(0);
        for (i, &limb) in self.limbs.iter().enumerate() {
            let le = limb.to_le_bytes();
            for (b, &byte) in le.iter().enumerate() {
                let pos = i * 8 + b; // byte significance from the right
                if pos < len {
                    out[len - 1 - pos] = byte;
                }
            }
        }
        Ok(())
    }

    /// The number of limbs in the current representation.
    #[inline]
    pub(crate) fn limbs(&self) -> usize {
        self.limbs.len()
    }

    /// The limbs (little-endian).
    #[inline]
    pub(crate) fn as_limbs(&self) -> &[Limb] {
        &self.limbs
    }

    /// The bit length (most-significant set bit + 1), zero for zero and capped
    /// at `usize::MAX` if the count cannot fit. Not constant time.
    pub fn bit_len(&self) -> usize {
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != 0 {
                return magnitude_bits(i, self.limbs[i].leading_zeros());
            }
        }
        0
    }

    /// [`bit_len`](Self::bit_len) of a value that is secret but for its size, which
    /// this releases and nothing else. The primes of a generated RSA key have the sizes
    /// that the modulus gives them. Those of a key that was read can have others, and
    /// that they show is accepted: they decide how much work each prime is. Zero for zero.
    pub(crate) fn public_bit_len(&self) -> usize {
        let limbs = self.significant_limbs();
        let top = crate::ct::declassify(self.limbs[limbs - 1].leading_zeros());
        magnitude_bits(limbs - 1, top)
    }

    /// Whether the value is odd.
    #[inline]
    pub(crate) fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|l| l & 1 == 1)
    }

    /// Whether the value is zero, for tests. **Not constant time** (stops at the
    /// first non-zero limb).
    #[cfg(test)]
    pub(crate) fn is_zero(&self) -> bool {
        self.limbs.iter().all(|&l| l == 0)
    }

    /// Constant-time zero test: ORs every limb with no short-circuit, so the
    /// position of the first non-zero limb does not leak.
    pub(crate) fn ct_is_zero(&self) -> Choice {
        let acc = self.limbs.iter().fold(0 as Limb, |acc, &l| acc | l);
        acc.ct_eq(&0)
    }

    /// The number of significant (non-leading-zero) limbs, at least one.
    ///
    /// Only ever applied to a modulus or divisor (and to a public exponent),
    /// whose width is public (for an RSA prime see
    /// [`public_bit_len`](Self::public_bit_len)), the same
    /// "widths are public" convention BoringSSL's constant-time bignum uses.
    /// The per-limb zero tests are therefore declassified; the limb values
    /// themselves never steer anything else here.
    pub(super) fn significant_limbs(&self) -> usize {
        let mut n = self.limbs.len();
        while n > 1 && crate::ct::declassify(self.limbs[n - 1] == 0) {
            n -= 1;
        }
        n
    }

    /// The limbs padded to the requested width, borrowed if widths agree
    /// (no allocation, no copy), otherwise a zero-padded copy that is wiped
    /// when dropped. Operands are routinely secret (RSA primes and residues),
    /// so a resized copy must not go back to the allocator intact. Branches only
    /// on the public storage widths.
    #[inline]
    pub(super) fn limbs_at(&self, n: usize) -> LimbsAt<'_> {
        assert!(self.limbs.len() <= n, "padding cannot truncate");
        if self.limbs.len() == n {
            LimbsAt::Borrowed(&self.limbs)
        } else {
            LimbsAt::Owned(self.limbs_resized(n))
        }
    }

    /// Returns the limbs padded or truncated to exactly `n` limbs.
    pub(super) fn limbs_resized(&self, n: usize) -> Limbs {
        let mut v = Limbs::zeroed(n);
        let copy = self.limbs.len().min(n);
        v[..copy].copy_from_slice(&self.limbs[..copy]);
        v
    }

    /// Wrapping subtraction `self - other` (the result is sized to the wider
    /// operand; an underflow wraps modulo `2^(64·limbs)`).
    pub(crate) fn sub(&self, other: &BoxedUint) -> BoxedUint {
        let n = self.limbs.len().max(other.limbs.len());
        let (limbs, _borrow) = sbb_limbs(&self.limbs_at(n), &other.limbs_at(n), 0);
        BoxedUint { limbs }
    }

    /// Returns `self >> shift` (logical right shift by `shift` bits).
    pub(crate) fn shr_bits(&self, shift: usize) -> BoxedUint {
        let limb_shift = shift / LIMB_BITS;
        let bit_shift = shift % LIMB_BITS;
        let n = self.limbs.len();
        let mut out = Limbs::zeroed(n);
        for (i, slot) in out.iter_mut().enumerate() {
            let src = i + limb_shift;
            if src < n {
                let mut val = self.limbs[src] >> bit_shift;
                if bit_shift > 0 && src + 1 < n {
                    val |= self.limbs[src + 1] << (LIMB_BITS - bit_shift);
                }
                *slot = val;
            }
        }
        BoxedUint { limbs: out }
    }

    /// Reduces `self` modulo `modulus` via constant-time bitwise long division.
    /// The schedule depends only on the bit widths, not the values. `modulus`
    /// must be nonzero.
    ///
    /// For an odd modulus a [`BoxedMontModulus`](super::BoxedMontModulus) at
    /// hand, [`BoxedMontModulus::reduce`](super::BoxedMontModulus::reduce) is
    /// far cheaper (a few Montgomery multiplications instead of one trial
    /// subtraction per input bit).
    ///
    /// # Panics
    /// Panics if `modulus` is zero. (Long division by zero would silently
    /// produce a meaningless result - every iteration "subtracts" because
    /// the borrow never fires - so the precondition is checked rather than
    /// returning garbage.)
    pub(crate) fn reduce(&self, modulus: &BoxedUint) -> BoxedUint {
        // The modulus may be secret (an RSA prime): test it without an early
        // exit. The verdict is public - it is a panic.
        assert!(
            !modulus.ct_is_zero().declassify(),
            "BoxedUint::reduce: modulus must be nonzero"
        );
        let m = modulus.significant_limbs();
        let n = &modulus.as_limbs()[..m];
        let mut r = Limbs::zeroed(m);
        let mut scratch = Limbs::zeroed(m);
        long_divide(&self.limbs, n, &mut r, &mut scratch, |_, _, _| {});
        BoxedUint { limbs: r }
    }

    /// Wrapping addition `self + other`, widened by one limb so no carry is
    /// lost.
    pub(crate) fn add(&self, other: &BoxedUint) -> BoxedUint {
        let n = self.limbs.len().max(other.limbs.len());
        let mut sum = Limbs::zeroed(n + 1);
        let mut c: Limb = 0;
        for i in 0..n {
            let a = self.limbs.get(i).copied().unwrap_or(0);
            let b = other.limbs.get(i).copied().unwrap_or(0);
            (sum[i], c) = adc(a, b, c);
        }
        sum[n] = c;
        BoxedUint { limbs: sum }
    }

    /// `self + v` in as many limbs as `self` has, and what is carried out of them. Goes
    /// through all of them whatever the values are.
    pub(crate) fn add_limb(&self, v: Limb) -> (BoxedUint, Limb) {
        let mut limbs = self.limbs.clone();
        let mut carry = v;
        for limb in limbs.iter_mut() {
            (*limb, carry) = adc(*limb, carry, 0);
        }
        (BoxedUint { limbs }, carry)
    }

    /// Widening multiply `self * other` (schoolbook).
    pub(crate) fn mul(&self, other: &BoxedUint) -> BoxedUint {
        #[cfg(test)]
        MULTIPLICATIONS.set(MULTIPLICATIONS.get() + 1);
        let a = &self.limbs;
        let b = &other.limbs;
        let mut out = Limbs::zeroed(a.len() + b.len());
        for (i, &ai) in a.iter().enumerate() {
            let mut carry: Limb = 0;
            for (j, &bj) in b.iter().enumerate() {
                let (s, c) = mac(out[i + j], ai, bj, carry);
                out[i + j] = s;
                carry = c;
            }
            out[i + b.len()] = out[i + b.len()].wrapping_add(carry);
        }
        BoxedUint { limbs: out }
    }

    /// Whether `self < other` (not constant time).
    pub(crate) fn lt(&self, other: &BoxedUint) -> bool {
        let n = self.limbs.len().max(other.limbs.len());
        let (_, borrow) = sbb_limbs(&self.limbs_at(n), &other.limbs_at(n), 0);
        borrow == 1
    }

    #[cfg(test)]
    /// Returns `(quotient, remainder)` for `self / divisor`, via bitwise long
    /// division. The schedule depends only on the bit widths; `divisor` must be
    /// nonzero.
    ///
    /// # Panics
    /// Panics if `divisor` is zero. (See [`BoxedUint::reduce`] for why this
    /// is checked rather than returning a meaningless result.)
    pub(crate) fn divrem(&self, divisor: &BoxedUint) -> (BoxedUint, BoxedUint) {
        assert!(
            !divisor.ct_is_zero().declassify(),
            "BoxedUint::divrem: divisor must be nonzero"
        );
        let m = divisor.significant_limbs();
        let d = &divisor.as_limbs()[..m];
        let mut q = Limbs::zeroed(self.limbs.len());
        let mut r = Limbs::zeroed(m);
        let mut scratch = Limbs::zeroed(m);
        // Each quotient bit lands at its own (public) position, so it is
        // OR-ed in place rather than shifting the whole quotient per bit.
        long_divide(&self.limbs, d, &mut r, &mut scratch, |i, bit, ge| {
            q[i] |= (ge.unwrap_u8() as Limb) << bit;
        });
        (BoxedUint { limbs: q }, BoxedUint { limbs: r })
    }

    /// Constant-time select: returns `a` if `choice` is true, else `b` (operands
    /// resized to the wider limb count). [`BoxedUint`] cannot implement
    /// [`ConditionallySelectable`](crate::ct::ConditionallySelectable) because
    /// that trait requires `Copy`, so this is an inherent method.
    pub(crate) fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let n = a.limbs.len().max(b.limbs.len());
        BoxedUint {
            limbs: select_limbs(&a.limbs_at(n), &b.limbs_at(n), choice),
        }
    }
}

#[cfg(test)]
impl BoxedUint {
    /// Reduces a value below twice the modulus with one masked subtraction.
    /// Returns the result at the modulus's limb width.
    pub(crate) fn reduce_once(&self, modulus: &Self) -> Self {
        let below = self.ct_lt(modulus);
        let result = Self::conditional_select(self, &self.sub(modulus), below);
        // The one selected is below the modulus, so it fits its width.
        Self::from_slice(&result.as_limbs()[..modulus.limbs()])
    }
}

impl ConstantTimeEq for BoxedUint {
    fn ct_eq(&self, other: &Self) -> Choice {
        let n = self.limbs.len().max(other.limbs.len());
        self.limbs_at(n).ct_eq(&*other.limbs_at(n))
    }
}

/// `self > other` as a [`Choice`]: one borrow chain over the wider of the two
/// (public) limb widths, with no branch on and no allocation for the values,
/// so either operand may be secret. Operands of different widths compare by
/// value (the narrower one reads as zero-extended).
impl ConstantTimeGreater for BoxedUint {
    fn ct_gt(&self, other: &Self) -> Choice {
        // self > other iff (other − self) borrows.
        let (a, b) = (&other.limbs, &self.limbs);
        let mut borrow: Limb = 0;
        for i in 0..a.len().max(b.len()) {
            let x = a.get(i).copied().unwrap_or(0);
            let y = b.get(i).copied().unwrap_or(0);
            borrow = sbb(x, y, borrow).1;
        }
        Choice::from_bit(borrow as u8)
    }
}

// ct_lt is provided by the default impl: `self < other` ⇔ `other > self`.
impl ConstantTimeLess for BoxedUint {}

impl PartialEq for BoxedUint {
    fn eq(&self, other: &Self) -> bool {
        let n = self.limbs.len().max(other.limbs.len());
        (0..n).all(|i| {
            self.limbs.get(i).copied().unwrap_or(0) == other.limbs.get(i).copied().unwrap_or(0)
        })
    }
}

impl Eq for BoxedUint {}

/// Read-only limbs at a requested width; see [`BoxedUint::limbs_at`].
pub(super) enum LimbsAt<'a> {
    Borrowed(&'a [Limb]),
    Owned(Limbs),
}

impl core::ops::Deref for LimbsAt<'_> {
    type Target = [Limb];
    #[inline]
    fn deref(&self) -> &[Limb] {
        match self {
            LimbsAt::Borrowed(l) => l,
            LimbsAt::Owned(l) => l,
        }
    }
}

// Its `Limbs` see to it.
impl straumr_base::wipe::ZeroizeOnDrop for BoxedUint {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn secret_exports_are_guarded_and_exact() {
        let d = SecretInt::from_be_bytes(&[1, 2]);
        let bytes: crate::secret::SecretBytes = d.to_be_bytes(3).unwrap();
        assert_eq!(&*bytes, &[0, 1, 2]);
        assert!(d.to_be_bytes(1).is_err());
        assert_eq!(d.declassify(), BoxedUint::from_u64(258));
    }

    #[test]
    #[should_panic(expected = "padding cannot truncate")]
    fn padding_rejects_truncation() {
        let x = BoxedUint::from_limbs(vec![1, 2]);
        let _ = x.limbs_at(1);
    }

    #[test]
    fn byte_roundtrip_and_properties() {
        let bytes = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10];
        let u = BoxedUint::from_be_bytes(&bytes);
        assert_eq!(u.to_be_bytes(9).unwrap(), bytes);
        // Zero-extends on a longer buffer.
        let mut padded = [0u8; 16];
        padded[7..].copy_from_slice(&bytes);
        assert_eq!(u.to_be_bytes(16).unwrap(), padded);

        assert_eq!(BoxedUint::from_u64(0).bit_len(), 0);
        assert_eq!(BoxedUint::from_u64(1).bit_len(), 1);
        assert_eq!(BoxedUint::from_u64(0xff).bit_len(), 8);
        assert!(BoxedUint::from_u64(3).is_odd());
        assert!(!BoxedUint::from_u64(4).is_odd());
        assert!(BoxedUint::zero(4).is_zero());
    }

    #[test]
    fn bit_lengths_saturate_only_when_the_count_overflows() {
        // Model the top limb without allocating the entire integer.
        let last = usize::MAX / LIMB_BITS;
        assert_eq!(magnitude_bits(last, 2), usize::MAX - 1);
        assert_eq!(magnitude_bits(last, 1), usize::MAX);
        assert_eq!(magnitude_bits(last, 0), usize::MAX);
        assert_eq!(magnitude_bits(last + 1, 63), usize::MAX);

        for (limbs, expected) in [([0, 0, 0], 0), ([1, 0, 0], 1), ([0, 2, 0], 66)] {
            let value = BoxedUint::from_slice(&limbs);
            assert_eq!(value.bit_len(), expected);
            assert_eq!(value.public_bit_len(), expected);
        }
    }

    #[test]
    fn equality_ignores_leading_zero_limbs() {
        let a = BoxedUint::from_limbs(vec![5]);
        let b = BoxedUint::from_limbs(vec![5, 0, 0]);
        assert_eq!(a, b);
        assert_ne!(a, BoxedUint::from_limbs(vec![6]));
    }

    /// `add` widens by exactly one limb and keeps the carry.
    #[test]
    fn add_widens_by_one_limb() {
        let a = BoxedUint::from_limbs(vec![Limb::MAX, Limb::MAX]);
        let b = BoxedUint::from_limbs(vec![1]);
        let s = a.add(&b);
        assert_eq!(*s.limbs, [0, 0, 1]);
        let t = b.add(&a);
        assert_eq!(t, s);
        // No carry out: the top limb is zero but still present.
        let u = BoxedUint::from_u64(2).add(&BoxedUint::from_u64(3));
        assert_eq!(*u.limbs, [5, 0]);
    }

    #[test]
    fn add_limb_keeps_the_width() {
        for (limbs, v, sum, carried) in [
            ([Limb::MAX, 7], 1, [0, 8], 0),
            ([Limb::MAX, Limb::MAX], 2, [1, 0], 1),
            ([3, 0], 4, [7, 0], 0),
        ] {
            let (got, carry) = BoxedUint::from_slice(&limbs).add_limb(v);
            assert_eq!((got.as_limbs(), carry), (&sum[..], carried));
        }
    }

    #[test]
    fn ct_is_zero_matches_is_zero() {
        for limbs in [
            vec![0],
            vec![0, 0, 0],
            vec![1],
            vec![0, 0, 1],
            vec![1, 0, 0],
            vec![Limb::MAX, Limb::MAX],
        ] {
            let u = BoxedUint::from_limbs(limbs);
            assert_eq!(bool::from(u.ct_is_zero()), u.is_zero());
        }
    }

    /// The pre-optimization bit-serial `divrem` (fresh buffers per bit, no
    /// preloaded prefix), kept as the differential oracle.
    fn divrem_oracle(x: &BoxedUint, divisor: &BoxedUint) -> (BoxedUint, BoxedUint) {
        let m = divisor.significant_limbs();
        let d = divisor.limbs_resized(m);
        let mut q = Limbs::zeroed(x.limbs.len());
        let mut r = Limbs::zeroed(m);
        for i in (0..x.limbs.len()).rev() {
            for bit in (0..LIMB_BITS).rev() {
                let (mut shifted, carry) = adc_limbs(&r, &r, 0);
                shifted[0] |= (x.limbs[i] >> bit) & 1;
                let (diff, borrow) = sbb_limbs(&shifted, &d, 0);
                let ge = Choice::from_bit((carry | (borrow ^ 1)) as u8);
                r = select_limbs(&diff, &shifted, ge);
                let (mut q_shifted, _) = adc_limbs(&q, &q, 0);
                q_shifted[0] |= ge.unwrap_u8() as Limb;
                q = q_shifted;
            }
        }
        (BoxedUint { limbs: q }, BoxedUint { limbs: r })
    }

    #[test]
    fn reduce_and_divrem_match_oracle() {
        let mut rng = straumr_test_support::random::Stream::seeded(0xD1B5_4A32_D192_ED03);
        let mut cases: Vec<(BoxedUint, BoxedUint)> = Vec::new();
        for xl in 1..=12usize {
            for nl in 1..=8usize {
                for k in 0..3 {
                    let x: Vec<Limb> = (0..xl).map(|_| rng.word()).collect();
                    let mut n: Vec<Limb> = (0..nl).map(|_| rng.word()).collect();
                    match k {
                        0 => n[nl - 1] |= 1 << 63,
                        1 => n[nl - 1] = (n[nl - 1] >> 50).max(1),
                        // Padded divisor storage (leading zero limbs).
                        _ => n.push(0),
                    }
                    if n.iter().all(|&l| l == 0) {
                        n[0] = 1;
                    }
                    cases.push((BoxedUint::from_limbs(x), BoxedUint::from_limbs(n)));
                }
            }
        }
        // Edge values: all-ones, x = n, x = n - 1, divisor 1, power of two.
        let ones = BoxedUint::from_limbs(vec![Limb::MAX; 6]);
        let n3 = BoxedUint::from_limbs(vec![5, 0, 7]);
        cases.push((ones.clone(), BoxedUint::from_u64(1)));
        cases.push((ones.clone(), ones.clone()));
        cases.push((n3.clone(), n3.clone()));
        cases.push((n3.sub(&BoxedUint::from_u64(1)), n3.clone()));
        cases.push((ones, BoxedUint::from_limbs(vec![0, 0, 1])));
        for (x, n) in &cases {
            let (q, r) = divrem_oracle(x, n);
            let input = (x.as_limbs(), n.as_limbs());
            assert_eq!(x.divrem(n), (q, r.clone()), "x, n = {input:x?}");
            assert_eq!(x.reduce(n), r, "x, n = {input:x?}");
        }
    }

    #[test]
    fn debug_does_not_print_the_value() {
        let secret = BoxedUint::from_limbs(vec![0xC005_0001_2345_6789, 0x1234_5678_9ABC_DEF0]);
        assert_eq!(alloc::format!("{secret:?}"), "BoxedUint { limbs: 2, .. }");
        assert_eq!(alloc::format!("{secret:x?}"), "BoxedUint { limbs: 2, .. }");
    }

    #[test]
    fn reduce_matches_u128() {
        // A wide value reduced modulo a smaller modulus.
        let value = BoxedUint::from_be_bytes(&0x1234_5678_9abc_def0u64.to_be_bytes());
        let modulus = BoxedUint::from_u64(1_000_003);
        let got = value.reduce(&modulus);
        let expected = (0x1234_5678_9abc_def0u128 % 1_000_003) as u64;
        assert_eq!(got, BoxedUint::from_u64(expected));

        // Reducing a value already smaller than the modulus is the identity.
        assert_eq!(
            BoxedUint::from_u64(7).reduce(&modulus),
            BoxedUint::from_u64(7)
        );
    }

    #[test]
    fn reduce_wide_then_mod_is_consistent() {
        // (2^128 - 1) mod 97, computed against u128.
        let mut bytes = [0xffu8; 16];
        bytes[0] = 0xff;
        let value = BoxedUint::from_be_bytes(&bytes);
        let got = value.reduce(&BoxedUint::from_u64(97));
        assert_eq!(got, BoxedUint::from_u64(((u128::MAX) % 97) as u64));
    }

    #[test]
    fn sub_wraps_and_subtracts() {
        assert_eq!(
            BoxedUint::from_u64(10).sub(&BoxedUint::from_u64(3)),
            BoxedUint::from_u64(7)
        );
        // Used to form modulus-2 for Fermat inversion.
        let p = BoxedUint::from_u64(0xffff_fffe_ffff_fc2f); // secp256k1 low limb-ish
        assert_eq!(
            p.sub(&BoxedUint::from_u64(2)).as_limbs()[0],
            0xffff_fffe_ffff_fc2d
        );
    }

    #[test]
    fn conditional_select_and_ct_eq() {
        let a = BoxedUint::from_u64(0xAAAA);
        let b = BoxedUint::from_u64(0xBBBB);
        assert_eq!(
            BoxedUint::conditional_select(&a, &b, Choice::from_bit(1)),
            a
        );
        assert_eq!(
            BoxedUint::conditional_select(&a, &b, Choice::from_bit(0)),
            b
        );

        assert!(bool::from(a.ct_eq(&BoxedUint::from_limbs(vec![0xAAAA, 0]))));
        assert!(!bool::from(a.ct_eq(&b)));
    }

    #[test]
    #[should_panic(expected = "modulus must be nonzero")]
    fn reduce_zero_modulus_panics() {
        // A zero divisor used to silently produce a meaningless result;
        // now it must panic so the caller cannot consume garbage data.
        let _ = BoxedUint::from_u64(5).reduce(&BoxedUint::zero(2));
    }

    #[test]
    #[should_panic(expected = "divisor must be nonzero")]
    fn divrem_zero_divisor_panics() {
        let _ = BoxedUint::from_u64(5).divrem(&BoxedUint::zero(1));
    }

    #[test]
    fn fixed_width_refuses_truncation_before_writing() {
        let n = BoxedUint::from_u64(0x1_0000);
        let mut out = [7; 2];
        assert_eq!(n.write_be_bytes(&mut out), Err(WidthError { width: 2 }));
        assert_eq!(out, [7; 2]);
        assert_eq!(n.to_be_bytes(2), Err(WidthError { width: 2 }));
        assert_eq!(n.minimal_be_bytes(), [1, 0, 0]);
        assert_eq!(BoxedUint::from_u64(0).minimal_be_bytes(), [0]);
    }

    #[test]
    fn to_be_bytes_exact_fit_succeeds() {
        // The boundary case: the value uses exactly the supplied byte count.
        assert_eq!(
            BoxedUint::from_u64(0xff).to_be_bytes(1).unwrap(),
            vec![0xff]
        );
        // Larger buffers still zero-pad.
        assert_eq!(
            BoxedUint::from_u64(0xff).to_be_bytes(4).unwrap(),
            vec![0, 0, 0, 0xff]
        );
        // High zero limbs do not trigger the truncation panic.
        let u = BoxedUint::from_limbs(vec![0x42, 0, 0]);
        assert_eq!(u.to_be_bytes(1).unwrap(), vec![0x42]);
    }
}

#[cfg(test)]
std::thread_local! {
    static MULTIPLICATIONS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn multiplications() -> usize {
    MULTIPLICATIONS.get()
}
