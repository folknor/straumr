//! Constant-time Montgomery modular arithmetic for [`BoxedUint`].
//!
//! What RSA runs on. The CIOS multiplication is that of
//! [`MontModulus`](super::MontModulus), over scratch on the heap so the modulus
//! width is chosen at runtime, and the fixed-window exponentiations are only here.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

type PowerProduct<'a> = (
    &'a BoxedUint,
    SecretExponent<'a>,
    &'a BoxedUint,
    SecretExponent<'a>,
);

use super::boxed::{BoxedUint, LimbsAt, adc_limbs, sbb_limbs, select_limbs};
use super::limbs::Limbs;
use super::montgomery::{inv_mod_2_64, mont_mul_kernel, mont_sqr_kernel};
use super::uint::{Limb, adc, sbb};
use crate::bignum::{PublicExponent, SecretExponent};
use crate::ct::{Choice, ConstantTimeEq};
use crate::zeroize::Zeroizing;

#[cfg(target_arch = "x86_64")]
use super::ifma::{self, IfmaModulus, Job};

/// `width` bits of `e` from bit `pos`, with bits at or above `bound` read
/// as zero. Every index and shift is a public position.
#[inline(always)]
pub(super) fn window(e: &[Limb], pos: usize, width: usize, bound: usize) -> usize {
    if pos >= bound {
        return 0;
    }
    let w = width.min(bound - pos);
    let (li, sh) = (pos / 64, pos % 64);
    let lo = e.get(li).copied().unwrap_or(0) >> sh;
    let hi = if sh + w > 64 {
        e.get(li + 1).copied().unwrap_or(0) << (64 - sh)
    } else {
        0
    };
    ((lo | hi) & ((1u64 << w) - 1)) as usize
}

#[cfg(test)]
/// `(a + b) mod n` for equal-length `a, b < n`.
fn add_mod_limbs(n: &[Limb], a: &[Limb], b: &[Limb]) -> Limbs {
    let (sum, carry) = adc_limbs(a, b, 0);
    let (diff, borrow) = sbb_limbs(&sum, n, 0);
    let subtract = carry | (borrow ^ 1);
    select_limbs(&diff, &sum, Choice::from(subtract as u8))
}

/// `out ← (a + b) mod n` for equal-length `a, b < n`, where `a` is consumed as
/// the sum buffer - the allocation-free form of [`add_mod_limbs`].
fn add_mod_in_place(n: &[Limb], a: &mut [Limb], b: &[Limb], out: &mut [Limb]) {
    let mut c: Limb = 0;
    for (x, &y) in a.iter_mut().zip(b) {
        let (s, co) = adc(*x, y, c);
        *x = s;
        c = co;
    }
    let mut bo: Limb = 0;
    for j in 0..n.len() {
        let (d, b) = sbb(a[j], n[j], bo);
        out[j] = d;
        bo = b;
    }
    // Keep the difference when the add carried or the sum is >= n; else
    // take the sum back. One opaque mask for the whole select.
    let subtract = Choice::from((c | (bo ^ 1)) as u8);
    crate::ct::assign_limbs(&mut out[..n.len()], &a[..n.len()], !subtract);
}

/// `(a - b) mod n` for equal-length `a, b < n`.
pub(super) fn sub_mod_limbs(n: &[Limb], a: &[Limb], b: &[Limb]) -> Limbs {
    let (diff, borrow) = sbb_limbs(a, b, 0);
    let (wrapped, _) = adc_limbs(&diff, n, 0);
    select_limbs(&wrapped, &diff, Choice::from(borrow as u8))
}

/// Runtime-width Montgomery parameters for an odd modulus.
///
/// The modulus is frequently a *secret*: the RSA CRT path builds one context
/// per prime factor, so `n` here is `p` or `q`. Consequently every field that
/// tells of it wipes itself, and `Debug` never prints them.
#[derive(Clone)]
pub(crate) struct BoxedMontModulus {
    n: Limbs,
    n_prime: Zeroizing<Limb>,
    r2: Limbs,
    limbs: usize,
    /// The AVX-512 IFMA form of the modulus, built when the CPU has IFMA
    /// (see `bignum::ifma`); the exponentiations use it whenever it is there.
    #[cfg(target_arch = "x86_64")]
    ifma: Option<IfmaModulus>,
}

// The modulus may be a secret prime (RSA CRT), so never format the limbs:
// derived Debug would expose the prime and its Montgomery parameters.
impl core::fmt::Debug for BoxedMontModulus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BoxedMontModulus")
            .field("limbs", &self.limbs)
            .finish_non_exhaustive()
    }
}

impl crate::zeroize::ZeroizeOnDrop for BoxedMontModulus {}

/// Sixteen numbers as wide as a modulus, for a choice among them that is a secret.
pub(crate) struct PowerTable {
    entries: Limbs,
    /// Limbs of each.
    width: usize,
}

impl PowerTable {
    const LEN: usize = 16;

    fn zeroed(width: usize) -> Self {
        PowerTable {
            entries: Limbs::zeroed(Self::LEN * width),
            width,
        }
    }

    /// Entry `i`, where `i` is **public**.
    fn entry(&self, i: usize) -> &[Limb] {
        &self.entries[i * self.width..(i + 1) * self.width]
    }

    /// Copies entry `i`, a secret, to `out`. Every entry is read and the match kept
    /// by a mask. The index comparison goes through `ct_eq` (branch-free by
    /// construction) rather than a `==` the compiler may lower to a branch on the
    /// secret, with one opaque mask per entry OR-accumulated across its limbs.
    fn gather_into(&self, i: usize, out: &mut [Limb]) {
        out.fill(0);
        for (j, entry) in self.entries.chunks_exact(self.width).enumerate() {
            let mask = crate::ct::limb_mask(j.ct_eq(&i));
            for (o, e) in out.iter_mut().zip(entry) {
                *o |= e & mask;
            }
        }
    }

    /// Entry `i`, a secret, found by reading them all.
    pub(crate) fn gather(&self, i: usize) -> BoxedUint {
        let mut limbs = Limbs::zeroed(self.width);
        self.gather_into(i, &mut limbs);
        BoxedUint { limbs }
    }
}

/// The kernel of the exponentiations modulo an RSA-2048 prime in this process, for the
/// bench instruments: that of a modulus of this width, so what decides is
/// [`BoxedMontModulus::new`].
#[cfg(straumr_bench)]
pub(crate) fn bench_kernel() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        let modulus = BoxedUint::from_slice(&[Limb::MAX; 1024 / 64]);
        if BoxedMontModulus::new(&modulus).ifma.is_some() {
            return "avx512ifma";
        }
    }
    "scalar"
}

impl BoxedMontModulus {
    /// Builds parameters for an odd `modulus`.
    ///
    /// # Panics
    /// Panics if `modulus` is even or zero.
    pub(crate) fn new(modulus: &BoxedUint) -> Self {
        // Zero is even, so the odd-modulus assertion below also catches it;
        // we check explicitly first to give a precise diagnostic and to
        // document that a zero modulus is rejected rather than silently
        // producing a meaningless parameter set.
        //
        // The modulus may be secret (an RSA prime, a Miller-Rabin
        // candidate): both checks are branch-free until their verdict, which
        // is public - it is a panic.
        assert!(
            !modulus.ct_is_zero().declassify(),
            "BoxedMontModulus::new: modulus must be nonzero"
        );
        let limbs = modulus.significant_limbs();
        let n = modulus.limbs_resized(limbs);
        assert!(
            crate::ct::declassify(n[0] & 1 == 1),
            "Montgomery modulus must be odd"
        );
        let n_prime = Zeroizing::new(inv_mod_2_64(n[0]).wrapping_neg());

        let mut m = BoxedMontModulus {
            n,
            n_prime,
            r2: Limbs::zeroed(limbs),
            limbs,
            #[cfg(target_arch = "x86_64")]
            ifma: None,
        };
        m.r2 = m.compute_r2();
        #[cfg(target_arch = "x86_64")]
        if let Some(isa) = crate::cpu::Avx512Ifma::get() {
            // The bit length is public (see `compute_r2`).
            let top = crate::ct::declassify(m.n[limbs - 1].leading_zeros()) as usize;
            let bits = 64 * limbs - top;
            m.ifma = IfmaModulus::new(isa, &m.n, bits, |e| {
                // 2^e mod n through the portable Horner reduction.
                let mut x = Limbs::zeroed(e / 64 + 1);
                x[e / 64] = 1 << (e % 64);
                m.reduce(&BoxedUint { limbs: x }).limbs
            });
        }
        m
    }

    /// Both backends convert any base below their radix by multiplying
    /// by R² mod n. Only wider storage needs a separate reduction. Never
    /// inspect the significant width of a secret base.
    fn power_base<'a>(&self, base: &'a BoxedUint) -> LimbsAt<'a> {
        if base.limbs() > self.limbs {
            LimbsAt::Owned(self.reduce(base).limbs)
        } else {
            base.limbs_at(self.limbs)
        }
    }

    /// `R² mod n` for `R = 2^(64·l)`, `l = limbs`, without the `2·64·l`
    /// modular doublings of the textbook loop (and without an allocation
    /// per step).
    ///
    /// Writing `M(x) = x·R mod n` for the Montgomery form, a modular doubling
    /// maps `M(2^e)` to `M(2^(e+1))` and a Montgomery squaring maps it to
    /// `M(2^(2e))`; the target `R² = M(2^(64·l))`. Starting from
    /// `2^(bits−1)` - below `n`, which has that bit set - `64·l − bits + 1 + l`
    /// doublings reach `M(2^l)`, and six squarings (`64 = 2^6`) reach
    /// `M(2^(64·l))`. Six is about where another squaring stops paying for
    /// the doublings it replaces (a doubling is ~3 limb operations, a
    /// squaring ~l² multiplies): `l + 1` doublings for a full-width modulus
    /// is a fraction of one squaring, against the 65 doublings and
    /// `log₂(64·l)` (11 at 2048 bits) squarings of the previous chain.
    ///
    /// Constant time in `n`: the only branches are on `limbs` and on the
    /// bit length of `n`, both public by the width convention documented at
    /// [`BoxedUint::significant_limbs`]. Every doubling and squaring is the
    /// masked-select arithmetic used everywhere else.
    fn compute_r2(&self) -> Limbs {
        let l = self.limbs;
        // The bit length of a modulus is public, an RSA prime's included (see
        // `BoxedUint::public_bit_len`); declassified, like the limb count, so
        // the doubling count may depend on it.
        let top = crate::ct::declassify(self.n[l - 1].leading_zeros()) as usize;
        let bits = 64 * l - top;
        let mut x = Limbs::zeroed(l);
        if bits == 1 {
            // R² mod 1 = 0. Doubling requires a reduced starting value.
            return x;
        }
        x[(bits - 1) / 64] = 1 << ((bits - 1) % 64);
        let mut tmp = Limbs::zeroed(2 * l);
        for _ in 0..(64 * l - bits + 1 + l) {
            self.double_in_place(&mut x, &mut tmp);
        }
        let mut out = Limbs::zeroed(l);
        for _ in 0..6 {
            self.mont_sqr_to(&x, &mut tmp, &mut out);
            core::mem::swap(&mut x, &mut out);
        }
        x
    }

    /// `x ← 2x mod n` for `x < n`, using `tmp` (at least `limbs` long) as the
    /// trial-subtraction buffer. Same masked conditional subtraction as
    /// [`add_mod_limbs`], minus its three allocations.
    fn double_in_place(&self, x: &mut [Limb], tmp: &mut [Limb]) {
        let mut carry: Limb = 0;
        for w in x.iter_mut() {
            let next = *w >> 63;
            *w = (*w << 1) | carry;
            carry = next;
        }
        let mut bo: Limb = 0;
        for j in 0..self.limbs {
            let (d, b) = sbb(x[j], self.n[j], bo);
            tmp[j] = d;
            bo = b;
        }
        // Subtract when the shift overflowed or the shifted value is >= n.
        let ge = Choice::from((carry | (bo ^ 1)) as u8);
        crate::ct::assign_limbs(&mut x[..self.limbs], &tmp[..self.limbs], ge);
    }

    /// The modulus width in limbs.
    #[inline]
    pub(crate) fn limbs(&self) -> usize {
        self.limbs
    }

    /// CIOS Montgomery multiplication of two `limbs`-wide values into `out`,
    /// with caller-provided scratch `t` (at least `limbs` limbs) - no
    /// allocation, so the exponentiation ladders can reuse two buffers
    /// across their thousands of multiplies instead of hitting the allocator
    /// on each one. The arithmetic is the shared
    /// [`mont_mul_kernel`](super::montgomery::mont_mul_kernel) (merged CIOS
    /// rows, two per pass).
    ///
    /// `out` may alias `a` and/or `b`: the accumulation only reads them, and
    /// `out` is written exclusively in the final-subtraction step, after the
    /// last read. (Rust's borrow rules forbid literal aliasing anyway;
    /// callers ping-pong two buffers and `mem::swap`.) `t` must not alias
    /// anything.
    #[inline]
    fn mont_mul_to(&self, a: &[Limb], b: &[Limb], t: &mut [Limb], out: &mut [Limb]) {
        mont_mul_kernel(&self.n, *self.n_prime, a, b, t, out);
    }

    /// Montgomery squaring of a `limbs`-wide value into `out`, with
    /// caller-provided scratch `t` of at least `2 * limbs` limbs: the shared
    /// [`mont_sqr_kernel`](super::montgomery::mont_sqr_kernel), bit-identical
    /// to `mont_mul_to(a, a, ..)` at roughly half the multiplies.
    ///
    /// `out` may alias `a`: `a` is only read while the square is accumulated
    /// into `t`, and `out` is written exclusively in the final-subtraction
    /// step. `t` must not alias anything.
    #[inline]
    fn mont_sqr_to(&self, a: &[Limb], t: &mut [Limb], out: &mut [Limb]) {
        mont_sqr_kernel(&self.n, *self.n_prime, a, t, out);
    }

    /// CIOS Montgomery multiplication of two `limbs`-wide values.
    fn mont_mul_limbs(&self, a: &[Limb], b: &[Limb]) -> Limbs {
        let mut t = Limbs::zeroed(self.limbs);
        let mut out = Limbs::zeroed(self.limbs);
        self.mont_mul_to(a, b, &mut t, &mut out);
        out
    }

    fn to_mont_limbs(&self, x: &[Limb]) -> Limbs {
        self.mont_mul_limbs(x, &self.r2)
    }

    fn demont_limbs(&self, x: &[Limb]) -> Limbs {
        let mut one = Limbs::zeroed(self.limbs);
        one[0] = 1;
        self.mont_mul_limbs(x, &one)
    }

    /// Converts a plain value `< n` into the Montgomery domain.
    pub(crate) fn to_mont(&self, x: &BoxedUint) -> BoxedUint {
        BoxedUint {
            limbs: self.to_mont_limbs(&x.limbs_at(self.limbs)),
        }
    }

    #[cfg(test)]
    /// Converts a Montgomery-domain value back to a plain value.
    pub(crate) fn demont(&self, x: &BoxedUint) -> BoxedUint {
        BoxedUint {
            limbs: self.demont_limbs(&x.limbs_at(self.limbs)),
        }
    }

    /// Montgomery-domain multiply: given `a, b` in Montgomery form, returns
    /// `a·b` in Montgomery form (a single CIOS reduction).
    pub(crate) fn mont_mul(&self, a: &BoxedUint, b: &BoxedUint) -> BoxedUint {
        BoxedUint {
            limbs: self.mont_mul_limbs(&a.limbs_at(self.limbs), &b.limbs_at(self.limbs)),
        }
    }

    /// Reduces `x` (of any width) modulo `n` - the result is `limbs` wide.
    ///
    /// Horner over `limbs`-sized chunks `c_i` of `x = Σ c_i·R^i` in the
    /// Montgomery domain: `M(c) = mont_mul(c, R²)` holds for *any* `c < R`
    /// (CIOS only needs one operand below `n` for its `< 2n` output bound),
    /// and `M(acc·R) = mont_mul(M(acc), R²)`, so each chunk costs two
    /// Montgomery multiplications plus a modular addition, and one final
    /// multiplication by 1 undoes the domain. For the RSA CRT split (a 2048-bit value
    /// mod a 1024-bit prime) that is five half-width multiplies instead of
    /// the 2048 trial subtractions of [`BoxedUint::reduce`].
    ///
    /// Constant time: the chunk count and every loop bound are functions of
    /// the (public) widths of `x` and `n`; the arithmetic is the masked CIOS
    /// and add/select code, so neither the value of `x` nor of a secret `n`
    /// steers anything.
    pub(crate) fn reduce(&self, x: &BoxedUint) -> BoxedUint {
        let l = self.limbs;
        let xl = x.as_limbs();
        let chunks = xl.len().div_ceil(l);
        let mut t = Limbs::zeroed(l);
        let mut acc = Limbs::zeroed(l);
        let mut c = Limbs::zeroed(l);
        let mut cm = Limbs::zeroed(l);
        for i in (0..chunks).rev() {
            for (j, cj) in c.iter_mut().enumerate() {
                *cj = xl.get(i * l + j).copied().unwrap_or(0);
            }
            self.mont_mul_to(&c, &self.r2, &mut t, &mut cm);
            if i + 1 == chunks {
                core::mem::swap(&mut acc, &mut cm);
            } else {
                // acc ← M(prefix·R), then add M(c_i).
                self.mont_mul_to(&acc, &self.r2, &mut t, &mut c);
                add_mod_in_place(&self.n, &mut c, &cm, &mut acc);
            }
        }
        // Out of the Montgomery domain: multiply by plain 1 (`cm` reused as the constant).
        cm.fill(0);
        cm[0] = 1;
        self.mont_mul_to(&acc, &cm, &mut t, &mut c);
        BoxedUint { limbs: c }
    }

    /// Montgomery-domain squaring: given `a` in Montgomery form, returns `a²`
    /// in Montgomery form - [`mont_mul`](Self::mont_mul)`(a, a)` with the
    /// dedicated squaring's roughly halved multiply count.
    pub(crate) fn mont_sqr(&self, a: &BoxedUint) -> BoxedUint {
        let mut t = Limbs::zeroed(2 * self.limbs);
        let mut out = Limbs::zeroed(self.limbs);
        self.mont_sqr_to(&a.limbs_at(self.limbs), &mut t, &mut out);
        BoxedUint { limbs: out }
    }

    /// Returns `(a * b) mod n` for `a, b < n`.
    pub(crate) fn mul_mod(&self, a: &BoxedUint, b: &BoxedUint) -> BoxedUint {
        let t = self.mont_mul_limbs(&a.limbs_at(self.limbs), &b.limbs_at(self.limbs));
        BoxedUint {
            limbs: self.mont_mul_limbs(&t, &self.r2),
        }
    }

    /// Computes `base^exp mod n` in constant time (fixed-window
    /// square-and-multiply-always over every bit of `exp`'s storage).
    ///
    /// The exponent is zero-padded to at least `self.limbs` 64-bit limbs, so
    /// the loop runs over `max(self.limbs, exp.limbs())` limbs: the storage
    /// width, which is public, never the position of the exponent's top set
    /// bit. The RSA case (`d < n`) is exactly `self.limbs`; a wider exponent
    /// keeps every bit rather than being silently truncated to
    /// `exp mod 2^(64·self.limbs)`. A caller whose secret exponent has a
    /// smaller public bound should use [`pow_bits`](Self::pow_bits) to skip
    /// the padding.
    pub(crate) fn pow(
        &self,
        base: &BoxedUint,
        SecretExponent(exp): SecretExponent<'_>,
    ) -> BoxedUint {
        // `exp.limbs()` (the storage width) is public; `significant_limbs()`
        // would scan the secret exponent's leading zero limbs.
        let exp_width = exp.limbs().max(self.limbs);
        self.pow_bits(base, SecretExponent(exp), 64 * exp_width)
    }

    /// Computes `base^exp mod n` in constant time for a secret `exp` known to
    /// be below `2^bits`, where `bits` is a **public** bound (for example,
    /// the key width). The ladder runs
    /// `⌈bits/4⌉` windows, independent of the exponent's value. Bits of `exp`
    /// at or above `bits` are ignored, so the bound must hold - `exp < 2^bits`
    /// is the caller's precondition.
    ///
    /// Fixed 4-bit window: precompute `base^0 ... base^15` (Montgomery form)
    /// once, then consume the exponent four bits at a time - four squarings
    /// and one multiply by the window's value per nibble. The table value is
    /// chosen by scanning all 16 entries with a constant-time select (no
    /// secret-indexed memory access) and the per-nibble multiply is
    /// unconditional, so the operation sequence is a function of `bits`
    /// only, leaking nothing about `base` or the exponent's bits.
    ///
    /// On x86_64 CPUs with AVX-512 IFMA the same ladder runs on the 52-bit
    /// radix kernels of `bignum::ifma` (5-bit windows, 32-entry table), with
    /// the identical constant-time structure.
    pub(crate) fn pow_bits(
        &self,
        base: &BoxedUint,
        SecretExponent(exp): SecretExponent<'_>,
        bits: usize,
    ) -> BoxedUint {
        #[cfg(target_arch = "x86_64")]
        if let Some(im) = &self.ifma {
            let mut out = Limbs::zeroed(self.limbs);
            let job = Job::Pow {
                base: &self.power_base(base),
                exp: exp.as_limbs(),
                bits,
            };
            ifma::run([im], [job], [&mut out]);
            return BoxedUint { limbs: out };
        }
        self.pow_bits_portable(base, exp, bits)
    }

    /// The first sixteen powers of `base`, which is in Montgomery form and below `n`.
    /// So are they, the first of them the one of that form.
    pub(crate) fn powers(&self, base: &BoxedUint) -> PowerTable {
        let l = self.limbs;
        let mut table = PowerTable::zeroed(l);
        let mut t = Limbs::zeroed(l);
        let mut one = Limbs::zeroed(l);
        one[0] = 1;
        self.mont_mul_to(&one, &self.r2, &mut t, &mut table.entries[..l]);
        table.entries[l..2 * l].copy_from_slice(&base.limbs_at(l));
        for i in 2..PowerTable::LEN {
            let (done, rest) = table.entries.split_at_mut(i * l);
            self.mont_mul_to(
                &done[(i - 1) * l..],
                &done[l..2 * l],
                &mut t,
                &mut rest[..l],
            );
        }
        table
    }

    /// `base` of any width in Montgomery form.
    fn power_base_to_mont(&self, base: &BoxedUint) -> BoxedUint {
        BoxedUint {
            limbs: self.to_mont_limbs(&self.power_base(base)),
        }
    }

    /// The portable (64-bit-limb CIOS) body of [`pow_bits`](Self::pow_bits).
    fn pow_bits_portable(&self, base: &BoxedUint, exp: &BoxedUint, bits: usize) -> BoxedUint {
        let table = self.powers(&self.power_base_to_mont(base));
        let exp = exp.as_limbs();
        let windows = bits.div_ceil(4).max(1);
        self.window_ladder(&table, windows, 4, |w| window(exp, 4 * w, 4, bits))
    }

    /// Computes `a^x · b^y mod n` in constant time, for secret `x, y` below
    /// `2^bits` (`bits` public, as in [`pow_bits`](Self::pow_bits)), with one
    /// shared chain of squarings (Straus/Shamir): a 2-bit joint window over
    /// the table `a^i·b^j`, `i, j ∈ 0..4`, so `bits` squarings plus `bits/2`
    /// multiplies instead of the `2·bits` squarings two separate ladders
    /// would spend.
    ///
    /// The RSA CRT half uses it to fold the Fermat inverse of the blinder
    /// (`r^(p−2)`) into the exponentiation it unblinds. Same constant-time
    /// discipline as `pow_bits`: the 16-entry table is gathered by a full
    /// masked scan and every window multiplies unconditionally.
    pub(crate) fn pow2_bits(
        &self,
        a: &BoxedUint,
        SecretExponent(x): SecretExponent<'_>,
        b: &BoxedUint,
        SecretExponent(y): SecretExponent<'_>,
        bits: usize,
    ) -> BoxedUint {
        #[cfg(target_arch = "x86_64")]
        if let Some(im) = &self.ifma {
            let mut out = Limbs::zeroed(self.limbs);
            let job = Job::Pow2 {
                a: &self.power_base(a),
                x: x.as_limbs(),
                b: &self.power_base(b),
                y: y.as_limbs(),
                bits,
            };
            ifma::run([im], [job], [&mut out]);
            return BoxedUint { limbs: out };
        }
        self.pow2_bits_portable(a, x, b, y, bits)
    }

    /// The portable body of [`pow2_bits`](Self::pow2_bits).
    fn pow2_bits_portable(
        &self,
        a: &BoxedUint,
        x: &BoxedUint,
        b: &BoxedUint,
        y: &BoxedUint,
        bits: usize,
    ) -> BoxedUint {
        let l = self.limbs;
        // Entry i + 4j = a^i · b^j, in Montgomery form.
        let mut joint = PowerTable::zeroed(l);
        let table = &mut joint.entries;
        let mut t = Limbs::zeroed(l);
        let mut one = Limbs::zeroed(l);
        one[0] = 1;
        self.mont_mul_to(&one, &self.r2, &mut t, &mut table[..l]);
        self.mont_mul_to(&self.power_base(a), &self.r2, &mut t, &mut table[l..2 * l]);
        self.mont_mul_to(
            &self.power_base(b),
            &self.r2,
            &mut t,
            &mut table[4 * l..5 * l],
        );
        // Entry 8 = b², entry 12 = b³.
        for (dst, src) in [(8usize, 4usize), (12, 8)] {
            let (done, rest) = table.split_at_mut(dst * l);
            self.mont_mul_to(
                &done[src * l..(src + 1) * l],
                &done[4 * l..5 * l],
                &mut t,
                &mut rest[..l],
            );
        }
        // Within each row j: entry 4j+i = entry 4j+i−1 · a.
        for j in 0..4 {
            for i in 1..4 {
                if j == 0 && i == 1 {
                    continue;
                }
                let k = 4 * j + i;
                let (done, rest) = table.split_at_mut(k * l);
                self.mont_mul_to(
                    &done[(k - 1) * l..],
                    &done[l..2 * l],
                    &mut t,
                    &mut rest[..l],
                );
            }
        }
        let (x, y) = (x.as_limbs(), y.as_limbs());
        let windows = bits.div_ceil(2).max(1);
        self.window_ladder(&joint, windows, 2, |w| {
            window(x, 2 * w, 2, bits) | (window(y, 2 * w, 2, bits) << 2)
        })
    }

    /// The shared fixed-window ladder: `windows` windows of `width` bits,
    /// most significant first, where `digit(w)` is the (secret) table index
    /// of window `w`. The accumulator starts at the top window's entry (saving
    /// the squarings of 1); each later window squares `width` times and
    /// multiplies by its entry. Entries are taken by the full masked scan of
    /// [`PowerTable::gather_into`], and every multiply is unconditional, so the
    /// operation sequence depends only on `windows` and `width`.
    fn window_ladder(
        &self,
        table: &PowerTable,
        windows: usize,
        width: usize,
        digit: impl Fn(usize) -> usize,
    ) -> BoxedUint {
        let l = self.limbs;
        // Reused scratch: accumulator `t` (sized 2·limbs for the squaring's
        // full product; `mont_mul_to` uses its low half), ping-pong output
        // `nxt`, and the gather buffer `sel`.
        let mut t = Limbs::zeroed(2 * l);
        let mut nxt = Limbs::zeroed(l);
        let mut sel = Limbs::zeroed(l);
        let mut w = windows - 1;
        let mut acc = Limbs::zeroed(l);
        table.gather_into(digit(w), &mut acc);
        while w > 0 {
            w -= 1;
            for _ in 0..width {
                self.mont_sqr_to(&acc, &mut t, &mut nxt);
                core::mem::swap(&mut acc, &mut nxt);
            }
            table.gather_into(digit(w), &mut sel);
            self.mont_mul_to(&acc, &sel, &mut t, &mut nxt);
            core::mem::swap(&mut acc, &mut nxt);
        }
        BoxedUint {
            limbs: self.demont_limbs(&acc),
        }
    }

    /// Computes `base^exp mod n` for a **public** exponent, sized to the
    /// exponent's actual bit length rather than the modulus width.
    ///
    /// Variable time in `exp` only - **`exp` must be public** (an RSA public
    /// exponent, a group order); never call it
    /// with a secret exponent, use [`pow`](Self::pow) /
    /// [`pow_bits`](Self::pow_bits) for those. The sequence of squarings and
    /// multiplications, and the table entry each multiply reads, are
    /// functions of `exp` alone, so a secret `base` is still protected:
    /// nothing branches on or is indexed by a base-derived value.
    ///
    /// Exponents up to 64 bits (RSA `e = 65537`: 16 squarings and one
    /// multiply) run left-to-right binary, multiplying only on set bits;
    /// wider ones a fixed 4-bit window that skips zero windows.
    pub(crate) fn pow_public(
        &self,
        base: &BoxedUint,
        PublicExponent(exp): PublicExponent<'_>,
    ) -> BoxedUint {
        #[cfg(target_arch = "x86_64")]
        if exp.bit_len() <= 64
            && let Some(im) = self.ifma.as_ref()
        {
            let l = self.limbs;
            let b = self.power_base(base);
            let mut out = Limbs::zeroed(l);
            let e = exp.as_limbs().first().copied().unwrap_or(0);
            ifma::pow_public_u64(im, &b, e, &mut out);
            return BoxedUint { limbs: out };
        }
        self.pow_public_portable(base, exp)
    }

    /// The portable body of [`pow_public`](Self::pow_public).
    fn pow_public_portable(&self, base: &BoxedUint, exp: &BoxedUint) -> BoxedUint {
        let l = self.limbs;
        let bits = exp.bit_len();
        if bits == 0 {
            // base^0 = 1.
            let mut one = Limbs::zeroed(l);
            one[0] = 1;
            return BoxedUint {
                limbs: self.demont_limbs(&self.to_mont_limbs(&one)),
            };
        }
        let exp = exp.as_limbs();
        let bit = |i: usize| (exp[i / 64] >> (i % 64)) & 1 == 1;
        let base_m = self.power_base_to_mont(base);
        let mut t = Limbs::zeroed(2 * l);
        let mut nxt = Limbs::zeroed(l);
        let mut acc;
        if bits <= 64 {
            acc = base_m.limbs.clone();
            for i in (0..bits - 1).rev() {
                self.mont_sqr_to(&acc, &mut t, &mut nxt);
                core::mem::swap(&mut acc, &mut nxt);
                if bit(i) {
                    self.mont_mul_to(&acc, &base_m.limbs, &mut t, &mut nxt);
                    core::mem::swap(&mut acc, &mut nxt);
                }
            }
        } else {
            let table = self.powers(&base_m);
            let digit = |w: usize| ((exp[w / 16] >> (4 * (w % 16))) & 0xf) as usize;
            let mut w = (bits - 1) / 4;
            acc = Limbs::copied(table.entry(digit(w))); // the top window is nonzero
            while w > 0 {
                w -= 1;
                for _ in 0..4 {
                    self.mont_sqr_to(&acc, &mut t, &mut nxt);
                    core::mem::swap(&mut acc, &mut nxt);
                }
                let d = digit(w);
                if d != 0 {
                    self.mont_mul_to(&acc, table.entry(d), &mut t, &mut nxt);
                    core::mem::swap(&mut acc, &mut nxt);
                }
            }
        }
        BoxedUint {
            limbs: self.demont_limbs(&acc),
        }
    }

    /// Two independent constant-time exponentiations, `base_a^exp_a mod a`
    /// and `base_b^exp_b mod b`, each as [`pow_bits`](Self::pow_bits) with
    /// the same public bound `bits`. On the IFMA backend, two moduli of the
    /// same width run in lock step (the RSA CRT halves); otherwise this is
    /// two `pow_bits` calls.
    pub(crate) fn pow_bits_pair(
        ma: &Self,
        base_a: &BoxedUint,
        SecretExponent(exp_a): SecretExponent<'_>,
        mb: &Self,
        base_b: &BoxedUint,
        SecretExponent(exp_b): SecretExponent<'_>,
        bits: usize,
    ) -> (BoxedUint, BoxedUint) {
        #[cfg(target_arch = "x86_64")]
        if let (Some(ia), Some(ib)) = (&ma.ifma, &mb.ifma)
            && ia.pairs_with(ib)
        {
            let mut oa = Limbs::zeroed(ma.limbs);
            let mut ob = Limbs::zeroed(mb.limbs);
            ifma::run(
                [ia, ib],
                [
                    Job::Pow {
                        base: &ma.power_base(base_a),
                        exp: exp_a.as_limbs(),
                        bits,
                    },
                    Job::Pow {
                        base: &mb.power_base(base_b),
                        exp: exp_b.as_limbs(),
                        bits,
                    },
                ],
                [&mut oa, &mut ob],
            );
            return (BoxedUint { limbs: oa }, BoxedUint { limbs: ob });
        }
        (
            ma.pow_bits(base_a, SecretExponent(exp_a), bits),
            mb.pow_bits(base_b, SecretExponent(exp_b), bits),
        )
    }

    /// Two independent [`pow2_bits`](Self::pow2_bits), run in lock step on
    /// the IFMA backend when the moduli have the same width.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn pow2_bits_pair(
        ma: &Self,
        (a1, SecretExponent(x1), b1, SecretExponent(y1)): PowerProduct<'_>,
        mb: &Self,
        (a2, SecretExponent(x2), b2, SecretExponent(y2)): PowerProduct<'_>,
        bits: usize,
    ) -> (BoxedUint, BoxedUint) {
        #[cfg(target_arch = "x86_64")]
        if let (Some(ia), Some(ib)) = (&ma.ifma, &mb.ifma)
            && ia.pairs_with(ib)
        {
            let mut oa = Limbs::zeroed(ma.limbs);
            let mut ob = Limbs::zeroed(mb.limbs);
            ifma::run(
                [ia, ib],
                [
                    Job::Pow2 {
                        a: &ma.power_base(a1),
                        x: x1.as_limbs(),
                        b: &ma.power_base(b1),
                        y: y1.as_limbs(),
                        bits,
                    },
                    Job::Pow2 {
                        a: &mb.power_base(a2),
                        x: x2.as_limbs(),
                        b: &mb.power_base(b2),
                        y: y2.as_limbs(),
                        bits,
                    },
                ],
                [&mut oa, &mut ob],
            );
            return (BoxedUint { limbs: oa }, BoxedUint { limbs: ob });
        }
        (
            ma.pow2_bits(a1, SecretExponent(x1), b1, SecretExponent(y1), bits),
            mb.pow2_bits(a2, SecretExponent(x2), b2, SecretExponent(y2), bits),
        )
    }

    #[cfg(test)]
    /// Returns `(a + b) mod n` for residues below `n`.
    pub(crate) fn add_mod(&self, a: &BoxedUint, b: &BoxedUint) -> BoxedUint {
        BoxedUint {
            limbs: add_mod_limbs(&self.n, &a.limbs_at(self.limbs), &b.limbs_at(self.limbs)),
        }
    }

    /// Returns `(a - b) mod n` for residues below `n`, as the CRT has them. One
    /// conditional addition of `n` suffices to correct a borrow.
    pub(crate) fn sub_residues(&self, a: &BoxedUint, b: &BoxedUint) -> BoxedUint {
        BoxedUint {
            limbs: sub_mod_limbs(&self.n, &a.limbs_at(self.limbs), &b.limbs_at(self.limbs)),
        }
    }
}

#[cfg(test)]
mod tests;
