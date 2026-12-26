//! Random number generation.
//!
//! [`RngCore`] is the byte-source interface; [`CryptoRng`] marks generators
//! that are cryptographically secure. [`HmacDrbg`] is a deterministic
//! SP 800-90A generator built on our HMAC, and [`OsRng`] draws
//! directly from the operating system's entropy pool. The OS-side source
//! varies by target:
//!
//! * **Apple** (macOS, iOS, tvOS, watchOS, visionOS): `getentropy(3)`
//!   from `libSystem`.
//! * **Windows**: `ProcessPrng` from `bcryptprimitives.dll`.
//! * **Linux** uses `getrandom(2)` on supported architectures. An
//!   unsupported architecture or an `ENOSYS` result falls back to the
//!   process-wide `/dev/urandom` file descriptor. Other syscall errors are
//!   returned by [`RngCore::try_fill_bytes`].
//! * **Other Unix** (FreeBSD, OpenBSD, NetBSD, etc.): `/dev/urandom`.
//!
//! On Linux, Android and NetBSD `/dev/urandom` answers even before the kernel
//! has seeded its generator. There the first use reads a byte from
//! `/dev/random`, which waits for the seed, and fails if it cannot.

mod hmac_drbg;
#[cfg(target_os = "linux")]
mod linux_getrandom;
// NIST PQCgenKAT AES-256 CTR_DRBG, for reproducing official PQC `.rsp` KATs.
#[cfg(test)]
pub(crate) mod nist_kat;

// On wasm32-unknown-unknown, the embedder supplies the entropy import.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod wasm;
// Chunked, sentinel-checked filling for the browser/generic-host import
// backend. Pure logic, so it is also compiled natively under `test` to keep
// its fail-closed checks unit-tested with mock hosts.
#[cfg(any(all(target_arch = "wasm32", target_os = "unknown"), test))]
mod host_fill;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use wasm::OsRng;

pub use hmac_drbg::HmacDrbg;
pub(crate) use hmac_drbg::rfc6979;

/// The requested random output could not be produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RngError {
    /// A system call or device operation returned an OS error.
    Os(i32),
    /// Linux getrandom failed.
    Getrandom(i32),
    /// The WebAssembly embedder returned a nonzero status.
    Host(i32),
    /// An entropy device operation failed.
    Device {
        /// Operation and device name.
        operation: &'static str,
        /// Native error number when supplied by the OS.
        errno: Option<i32>,
        /// Portable classification, including unexpected EOF.
        kind: std::io::ErrorKind,
    },
    /// The entropy provider failed without a more specific diagnostic.
    Unavailable,
    /// Instantiation or reseeding received no entropy.
    EmptyEntropy,
    /// The deterministic generator must be reseeded before it can generate more bytes.
    ReseedRequired,
    /// Rejection sampling exhausted its retry limit.
    RetryLimitExceeded,
    /// The WebAssembly host reported success but did not fill the buffer.
    HostUnwritten(Unwritten),
    /// The OS returned zero bytes or a count larger than the requested buffer.
    InvalidReadCount,
    /// Windows `ProcessPrng` reported failure.
    ProcessPrngFailed,
}

/// What gave away that the host had not filled a buffer: see
/// [`RngError::HostUnwritten`]. These are observations, and text of nobody else's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unwritten {
    /// The buffer was as it had been before the call.
    Unchanged,
    /// The end of the buffer was as it had been before the call.
    UnchangedTail,
    /// Every byte of the output was zero.
    AllZero,
    /// Every byte of the output was the same nonzero one.
    Constant,
}

impl core::fmt::Display for Unwritten {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unchanged => "it is as it was before the call",
            Self::UnchangedTail => "its end is as it was before the call",
            Self::AllZero => "it holds only zeros",
            Self::Constant => "it holds only one repeated byte",
        })
    }
}

impl core::fmt::Display for RngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Os(code) => {
                let error = std::io::Error::from_raw_os_error(*code);
                let source = if cfg!(target_vendor = "apple") {
                    "getentropy"
                } else {
                    "OS entropy"
                };
                write!(f, "{source} failed: {error}")
            }
            Self::Getrandom(code) => {
                let error = std::io::Error::from_raw_os_error(*code);
                write!(f, "getrandom failed: {error}")
            }
            Self::Host(status) => write!(f, "WebAssembly entropy host returned status {status}"),
            Self::Device {
                operation,
                errno,
                kind,
            } => {
                let error = errno.map_or_else(
                    || std::io::Error::from(*kind),
                    std::io::Error::from_raw_os_error,
                );
                write!(f, "{operation} failed: {error}")
            }
            Self::Unavailable => f.write_str("entropy source unavailable"),
            Self::EmptyEntropy => f.write_str("HMAC-DRBG requires non-empty entropy"),
            Self::ReseedRequired => f.write_str("random generator requires reseeding"),
            Self::RetryLimitExceeded => f.write_str("random sampling retry limit exceeded"),
            Self::HostUnwritten(sign) => {
                write!(f, "the host did not fill the entropy buffer: {sign}")
            }
            Self::InvalidReadCount => f.write_str("getrandom returned an invalid byte count"),
            Self::ProcessPrngFailed => f.write_str("Windows ProcessPrng failed"),
        }
    }
}

impl core::error::Error for RngError {}

/// A source of random bytes.
///
/// There is one way to draw, and it can fail, so a source that fails has to say
/// so. Whoever has no use for the error unwraps it.
pub trait RngCore {
    /// Fills all of `dest` with random bytes.
    ///
    /// An implementation returns `Ok` only once every byte is written. If it
    /// cannot do that, it returns an error, and does not panic or pass off
    /// other bytes as random. After an error `dest` can hold anything, and the
    /// caller discards it.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError>;
}

/// Marker for generators that are cryptographically secure - suitable for keys,
/// nonces, and other secret material.
///
/// This is a promise about the implementation, not something the type system
/// can verify; do not implement it for non-CSPRNGs.
pub trait CryptoRng {}

// Forwarding impls so a `&mut R` (and therefore a `&mut dyn RngCore`) can be
// used anywhere an `R: RngCore` is expected by value. Generic primitives in the
// crate take a sized RNG, including a mutable reference to a trait object.
impl<R: RngCore + ?Sized> RngCore for &mut R {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        (**self).try_fill_bytes(dest)
    }
}

impl<R: CryptoRng + ?Sized> CryptoRng for &mut R {}

/// A shared source of cryptographically secure bytes: [`OsRng`], or one that the
/// application brings, such as the generator of a TPM or HSM.
///
/// Implementations MUST be cryptographically secure - the bytes seed keys,
/// nonces, and signature salts. There is one way to draw, and it can fail, so a
/// source that fails has to say so. It takes `&self` (not `&mut self` as
/// [`RngCore`] does) so whoever draws can share one source behind an `Arc`.
pub trait EntropySource: Send + Sync {
    /// Fills all of `dest` with cryptographically secure random bytes.
    ///
    /// An implementation returns `Ok` only once every byte is written. If it
    /// cannot do that, it returns an error, and does not panic or pass off
    /// other bytes as random. After an error `dest` can hold anything, and the
    /// caller discards it.
    ///
    /// Calls can come from several threads at once. The implementation owns
    /// any synchronization that its source needs.
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError>;
}

/// Best-effort OS entropy for defence-in-depth paths that must stay
/// infallible (currently the RSA blinding salts).
///
/// Fills `dest` and returns `true` when the target has an [`OsRng`] (unix,
/// windows, or the wasm host backend) and it succeeded. On a target without
/// one, or when the OS source fails, it returns `false` (`dest` may be
/// partly written) and the caller falls back to its deterministic
/// derivation. Deliberately not a `Result`: these callers sit inside
/// infallible key constructors and private operations, and a missing OS
/// source must degrade to the still constant-time key-derived blinder
/// rather than abort an operation.
pub(crate) fn try_os_entropy(dest: &mut [u8]) -> bool {
    platform::fill(dest)
}

/// [`OsRng`] as a source to share, or `None` where this crate knows of none and the
/// application has to bring one. That there is one does not mean that it will answer.
pub(crate) fn platform_source() -> Option<std::sync::Arc<dyn EntropySource>> {
    platform::source()
}

/// Operating-system entropy source.
///
/// `getentropy(3)` on Apple targets, `getrandom(2)` on supported Linux
/// architectures, and `/dev/urandom` otherwise (see the module docs).
#[cfg(unix)]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

// One process-wide `/dev/urandom` handle, opened on first use: the open
// dominates the cost of a small entropy draw, and a per-thread handle would
// hold one descriptor per thread that ever drew entropy. `&File` is `Read`,
// and concurrent reads of `/dev/urandom` are safe. An open failure is not
// cached: the next draw retries. Apple uses the system entropy call.
#[cfg(all(unix, not(target_vendor = "apple")))]
static URANDOM: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

#[cfg(all(unix, target_vendor = "apple"))]
mod os_apple {
    #![allow(unsafe_code)]
    use super::RngError;

    unsafe extern "C" {
        fn getentropy(buf: *mut core::ffi::c_void, len: usize) -> i32;
    }

    pub(super) fn fill(dest: &mut [u8]) -> Result<(), RngError> {
        // getentropy accepts at most 256 bytes per call.
        for chunk in dest.chunks_mut(256) {
            // SAFETY: chunk is writable for exactly the requested length.
            if unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) } != 0 {
                let error = std::io::Error::last_os_error();
                return Err(error
                    .raw_os_error()
                    .map_or(RngError::Unavailable, RngError::Os));
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
impl RngCore for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        if dest.is_empty() {
            return Ok(());
        }

        #[cfg(target_vendor = "apple")]
        {
            os_apple::fill(dest)
        }

        #[cfg(not(target_vendor = "apple"))]
        {
            // Linux: try the syscall
            // first; fall back to /dev/urandom on ENOSYS or unsupported
            // arch, report any other errno.
            #[cfg(target_os = "linux")]
            match linux_getrandom::try_getrandom(dest) {
                Ok(()) => return Ok(()),
                Err(linux_getrandom::Error::NotImplemented) => {} // fall through
                Err(linux_getrandom::Error::Other(e)) => {
                    return Err(RngError::Getrandom(e));
                }
                Err(linux_getrandom::Error::BadCount) => {
                    return Err(RngError::InvalidReadCount);
                }
            }

            urandom_fill(dest)
        }
    }
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn device_error(operation: &'static str) -> impl FnOnce(std::io::Error) -> RngError {
    move |error| RngError::Device {
        operation,
        errno: error.raw_os_error(),
        kind: error.kind(),
    }
}

/// Opens the device `urandom`. Where it does not wait for the kernel to seed
/// its generator, a byte is read from the device `random` first, which does.
/// Bytes from before that can be the same on every boot of an image.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn open_seeded(random: &str, urandom: &str) -> Result<std::fs::File, RngError> {
    use std::io::Read;

    // The byte is discarded. An old kernel counts what it hands out here, so
    // ask for no more than one.
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "netbsd"
    )) {
        std::fs::File::open(random)
            .map_err(device_error("open /dev/random"))?
            .read_exact(&mut [0])
            .map_err(device_error("read /dev/random"))?;
    }
    // File::open sets close-on-exec with the target's own flags.
    // Even within Linux the O_CLOEXEC bit differs on SPARC.
    std::fs::File::open(urandom).map_err(device_error("open /dev/urandom"))
}

#[cfg(all(unix, not(target_vendor = "apple")))]
fn urandom_fill(dest: &mut [u8]) -> Result<(), RngError> {
    use std::io::Read;

    let file = match URANDOM.get() {
        Some(file) => file,
        None => {
            let opened = open_seeded("/dev/random", "/dev/urandom")?;
            // A racing thread may have set it first; either handle serves,
            // and the loser's is closed here.
            URANDOM.get_or_init(|| opened)
        }
    };
    let mut reader: &std::fs::File = file;
    reader
        .read_exact(dest)
        .map_err(device_error("read /dev/urandom"))
}

#[cfg(unix)]
impl CryptoRng for OsRng {}

/// Operating-system entropy source for Windows, via the Win32 system CSPRNG.
///
/// Unlike Unix's `/dev/urandom`, Windows has no file-based entropy, so this
/// calls `ProcessPrng` (bcryptprimitives.dll) directly, behind a module-level
/// `#![allow(unsafe_code)]`.
#[cfg(windows)]
mod os_windows {
    #![allow(unsafe_code)]
    use super::{CryptoRng, RngCore, RngError};

    // `BOOL ProcessPrng(PBYTE pbData, SIZE_T cbData)` - documented to always
    // succeed (it returns TRUE), drawing from the same CSPRNG as BCryptGenRandom.
    // `kind = "raw-dylib"` synthesizes the import from the DLL directly: the
    // Windows SDK ships bcryptprimitives.dll but no import `.lib` for it (this is
    // the approach the `getrandom` crate uses for the same function).
    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    unsafe extern "system" {
        fn ProcessPrng(data: *mut u8, len: usize) -> i32;
    }

    /// Operating-system entropy source.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct OsRng;

    impl RngCore for OsRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            if dest.is_empty() {
                return Ok(());
            }
            // SAFETY: dest exclusively provides exactly dest.len() writable bytes
            // for this synchronous call. ProcessPrng does not retain the pointer.
            let ok = unsafe { ProcessPrng(dest.as_mut_ptr(), dest.len()) };
            if ok == 0 {
                return Err(RngError::ProcessPrngFailed);
            }
            Ok(())
        }
    }

    impl CryptoRng for OsRng {}
}

#[cfg(windows)]
pub use os_windows::OsRng;

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;

    #[test]
    fn os_rng_fills_and_varies() {
        let mut rng = OsRng;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        rng.try_fill_bytes(&mut a).unwrap();
        rng.try_fill_bytes(&mut b).unwrap();
        // Astronomically unlikely to be all-zero or identical.
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    /// What a source says reaches a generic caller through a trait object.
    #[test]
    fn a_borrowed_source_passes_its_error_on() {
        struct Dry(usize);
        impl RngCore for Dry {
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
                self.0 += 1;
                Err(RngError::Os(5))
            }
        }
        fn draw<R: RngCore>(mut source: R) -> Result<(), RngError> {
            source.try_fill_bytes(&mut [0; 4])
        }

        let mut dry = Dry(0);
        let source: &mut dyn RngCore = &mut dry;
        assert_eq!(draw(source), Err(RngError::Os(5)));
        assert_eq!(dry.0, 1);
    }

    /// The fallback device is not opened until the waiting one has given a
    /// byte. Stand-ins show it: one that has a byte, one at its end, and one
    /// that is not there.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_fallback_waits_for_a_seeded_kernel() {
        use std::io::Read;

        let mut byte = [0xff];
        let mut opened = open_seeded("/dev/zero", "/dev/zero").unwrap();
        opened.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [0]);
        let error = open_seeded("/dev/null", "/dev/zero").unwrap_err();
        assert!(matches!(
            error,
            RngError::Device {
                operation: "read /dev/random",
                kind: std::io::ErrorKind::UnexpectedEof,
                ..
            }
        ));
        let error = open_seeded("/dev/straumr-no-such-device", "/dev/zero").unwrap_err();
        assert!(matches!(
            error,
            RngError::Device {
                operation: "open /dev/random",
                kind: std::io::ErrorKind::NotFound,
                ..
            }
        ));
    }

    // Open via the fallback even on Linux hosts with getrandom support.
    #[cfg(all(unix, not(target_vendor = "apple")))]
    #[test]
    fn urandom_fd_is_cloexec() {
        use std::os::fd::AsRawFd;

        urandom_fill(&mut [0; 16]).unwrap();
        let fd = URANDOM.get().expect("cached fd").as_raw_fd();

        // F_GETFD = 1, FD_CLOEXEC = 1 (both fixed across Unix). Use raw
        // libc-style probe via a tiny extern; we deliberately don't pull
        // a libc dep, so spell it inline.
        #[allow(unsafe_code)]
        mod probe {
            unsafe extern "C" {
                pub(super) fn fcntl(fd: i32, cmd: i32, ...) -> i32;
            }
        }
        const F_GETFD: i32 = 1;
        const FD_CLOEXEC: i32 = 1;
        #[allow(unsafe_code)]
        // SAFETY: F_GETFD takes no third argument. The file owns fd through this call.
        let flags = unsafe { probe::fcntl(fd, F_GETFD) };
        assert!(flags >= 0, "fcntl(F_GETFD) failed");
        assert!(
            flags & FD_CLOEXEC != 0,
            "/dev/urandom fd missing FD_CLOEXEC (got flags = {flags:#x})"
        );
    }
}

#[cfg(any(unix, windows, all(target_arch = "wasm32", target_os = "unknown")))]
mod platform {
    use super::{EntropySource, OsRng, RngCore, RngError};
    use std::sync::Arc;

    pub(super) fn source() -> Option<Arc<dyn EntropySource>> {
        Some(Arc::new(OsRng))
    }

    pub(super) fn fill(dest: &mut [u8]) -> bool {
        OsRng.try_fill_bytes(dest).is_ok()
    }

    impl EntropySource for OsRng {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
            OsRng.try_fill_bytes(dest)
        }
    }
}

#[cfg(not(any(unix, windows, all(target_arch = "wasm32", target_os = "unknown"))))]
mod platform {
    pub(super) fn source() -> Option<std::sync::Arc<dyn super::EntropySource>> {
        None
    }

    pub(super) fn fill(_: &mut [u8]) -> bool {
        false
    }
}

#[cfg(test)]
mod diagnostics {
    use super::RngError;
    use alloc::string::ToString;

    #[test]
    fn host_status_is_distinct_from_errno() {
        assert_eq!(
            RngError::Host(1).to_string(),
            "WebAssembly entropy host returned status 1"
        );
        let error = std::io::Error::from_raw_os_error(1);
        assert_eq!(
            RngError::Getrandom(1).to_string(),
            alloc::format!("getrandom failed: {error}")
        );
    }
}
