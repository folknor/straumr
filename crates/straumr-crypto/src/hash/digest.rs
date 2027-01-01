pub(super) mod sealed {
    use straumr_base::wipe::Zeroizing;

    pub trait Array: AsRef<[u8]> + AsMut<[u8]> + Copy + straumr_base::wipe::Zeroize {
        const LEN: usize;
        const ZERO: Self;
    }
    impl<const N: usize> Array for [u8; N] {
        const LEN: usize = N;
        const ZERO: Self = [0; N];
    }

    // The chaining value immediately after a normalized HMAC pad.
    // What it computes is secret, so it only writes into guards.
    pub trait Implementation<O: straumr_base::wipe::Zeroize, B>: Sized {
        type Keyed: Clone + straumr_base::wipe::ZeroizeOnDrop;
        fn absorb_pad(block: &B) -> Self::Keyed;
        fn resume(key: &Self::Keyed) -> Self;
        /// Puts the whole tag into `tag` and returns true, or leaves it as it is.
        fn short(&self, outer: &Self::Keyed, parts: &[&[u8]], tag: &mut Zeroizing<O>) -> bool;
        fn iterate(
            inner: &Self::Keyed,
            outer: &Self::Keyed,
            u: &mut Zeroizing<O>,
            acc: &mut Zeroizing<O>,
            rounds: u32,
        );
    }
}
use sealed::Array;
use straumr_base::wipe::Zeroizing;

/// A cryptographic hash function with an incremental (streaming) interface.
///
/// Feed data with repeated [`update`](Digest::update) calls, then consume the
/// hasher with [`finalize`](Digest::finalize) to obtain the digest. The result
/// is identical regardless of how the input is chunked across `update` calls.
/// Where the digest is a secret, as that of a key or a password is, use
/// [`finalize_secret`](Digest::finalize_secret) or
/// [`digest_secret`](Digest::digest_secret).
///
/// Sealed to hashers that wipe their state on drop.
pub trait Digest:
    straumr_base::wipe::ZeroizeOnDrop
    + Clone
    + sealed::Implementation<<Self as Digest>::Output, <Self as Digest>::Block>
{
    /// The fixed-size output type, e.g. `[u8; 32]` for SHA-256. It is a plain array,
    /// which nothing wipes.
    type Output: Array;

    /// A block-sized byte buffer (`[u8; BLOCK_LEN]`), used by block-oriented
    /// constructions such as HMAC that cannot name `[u8; BLOCK_LEN]` directly
    /// in generic code on stable Rust.
    type Block: Array;

    /// Digest output length, in bytes.
    const OUTPUT_LEN: usize = Self::Output::LEN;

    /// Internal block length, in bytes (the unit the compression function
    /// consumes).
    const BLOCK_LEN: usize = Self::Block::LEN;

    /// Creates a hasher in its initial state.
    fn new() -> Self;

    /// Returns a zeroed [block buffer](Digest::Block).
    fn zeroed_block() -> Self::Block {
        Self::Block::ZERO
    }

    /// Returns a zeroed [output buffer](Digest::Output). Useful to seed
    /// fixed-size state generically (e.g. HMAC-DRBG's `K`/`V`).
    fn zeroed_output() -> Self::Output {
        Self::Output::ZERO
    }

    /// Feeds `data` into the hasher. Across all calls, keep SHA-1 and SHA-256
    /// inputs below 2^61 bytes and SHA-384 and SHA-512 inputs below 2^125
    /// bytes. Include any HMAC pad block in these totals. This infallible
    /// interface encodes the low 64 or 128 bits of the bit count even outside
    /// that domain, where the result is no longer a standard SHA digest.
    /// Legacy digests with eight-byte lengths encode the count modulo 2^64.
    /// SHA-3 absorbs blocks without a length field.
    fn update(&mut self, data: &[u8]);

    /// Consumes the hasher and overwrites every byte of `out` with the digest, whatever
    /// was there. To wipe a secret one is up to the owner of `out`. This is the way to put
    /// it where it is to stay: a guard that is moved can leave a copy behind.
    fn finalize_into(self, out: &mut Self::Output);

    /// Consumes the hasher and returns the final digest, which is public.
    #[inline]
    fn finalize(self) -> Self::Output {
        let mut out = Self::zeroed_output();
        self.finalize_into(&mut out);
        out
    }

    /// Consumes the hasher and returns a digest that is secret. It is written into the
    /// guard that wipes it.
    #[inline]
    fn finalize_secret(self) -> Zeroizing<Self::Output> {
        let mut out = Zeroizing::new(Self::zeroed_output());
        self.finalize_into(&mut out);
        out
    }

    /// Hashes `data` in a single call. The digest is public.
    #[inline]
    fn digest(data: &[u8]) -> Self::Output {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Hashes `data` in a single call to a digest that is secret, as
    /// [`finalize_secret`](Digest::finalize_secret) does.
    #[inline]
    fn digest_secret(data: &[u8]) -> Zeroizing<Self::Output> {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize_secret()
    }
}

/// An extendable-output function (XOF): like a hash, but it produces an output
/// stream of arbitrary length.
///
/// Feed data with [`update`](ExtendableOutput::update), then call
/// [`finalize_xof`](ExtendableOutput::finalize_xof) to obtain a
/// [`XofReader`] from which any number of output bytes can be squeezed.
pub trait ExtendableOutput: straumr_base::wipe::ZeroizeOnDrop + Clone {
    /// The reader that squeezes output bytes after finalization.
    type Reader: XofReader + straumr_base::wipe::ZeroizeOnDrop;

    /// Internal block length (rate), in bytes - the unit HMAC-style
    /// constructions key on.
    const BLOCK_LEN: usize;

    /// Creates an XOF in its initial state.
    fn new() -> Self;

    /// Feeds `data` into the XOF. May be called any number of times.
    fn update(&mut self, data: &[u8]);

    /// Finalizes absorption and returns a reader for the output stream.
    fn finalize_xof(self) -> Self::Reader;

    /// Convenience: finalize and squeeze exactly `out.len()` bytes.
    #[inline]
    fn finalize_into(self, out: &mut [u8]) {
        self.finalize_xof().read(out);
    }

    /// One-shot: hash `data` and squeeze `out.len()` output bytes.
    #[inline]
    fn xof(data: &[u8], out: &mut [u8]) {
        let mut x = Self::new();
        x.update(data);
        x.finalize_into(out);
    }
}

/// A reader over an [`ExtendableOutput`] result. Successive [`read`](XofReader::read)
/// calls yield consecutive bytes of the same output stream.
pub trait XofReader {
    /// Fills `out` with the next output bytes.
    fn read(&mut self, out: &mut [u8]);
}
