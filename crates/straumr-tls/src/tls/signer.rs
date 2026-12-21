//! Transparent pluggable private keys (`std` only).
//!
//! The sans-I/O engine already supports out-of-process signing via the
//! [`SigningKey::External`](super::config::SigningKey::External) primitive plus
//! [`Connection::signature_request`](super::Connection::signature_request) /
//! [`provide_signature`](super::Connection::provide_signature). That primitive
//! is `alloc`-only and fully `no_std`-compatible, but it makes the caller
//! hand-broker each signature.
//!
//! This module layers a *transparent* API on top of it: the caller installs one
//! [`HandshakeSigner`] trait object on the [`Config`](super::Config) via
//! [`ConfigBuilder::private_key`](super::ConfigBuilder::private_key) and then
//! drives the handshake with [`Connection::drive`](super::Connection::drive),
//! never branching on what kind of key it is. An in-process RSA key, a local
//! TPM, and a network HSM all look identical to the caller.
//!
//! The key owns its own device transport. When a device is slow it must not
//! block the engine, so [`SignOp`] is itself a non-blocking state machine:
//! [`resume`](SignOp::resume) advances one step and returns [`SignProgress`],
//! and while it is [`Pending`](SignProgress::Pending) the op exposes an opaque
//! [`Readiness`] token the caller folds into the event loop it already runs -
//! `poll(2)`/epoll for a synchronous loop, or
//! [`AsyncFd`](https://docs.rs/tokio/latest/tokio/io/unix/struct.AsyncFd.html)
//! for an async one. In-process keys never go [`Pending`] and so never block.
//!
//! On Unix, [`Readiness`] wraps an OS file descriptor.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::config::SigningKey;
use super::error::Error;

/// A TLS handshake-signer plugin for the local endpoint, usable whether the key
/// lives in this process or behind a device (TPM/HSM/PKCS#11) driver crate.
///
/// Install one on a [`Config`](super::Config) with
/// [`ConfigBuilder::private_key`](super::ConfigBuilder::private_key). The engine
/// calls [`start_sign`](Self::start_sign) when the handshake reaches the
/// identity signature (the TLS 1.3 `CertificateVerify`) and pumps the returned [`SignOp`] to completion.
///
/// `&self` (not `&mut self`) so one key can be shared across connections behind
/// an `Arc`; per-signature state lives in the [`SignOp`] returned by
/// `start_sign`. In-process keys can be obtained from a
/// [`SigningKey`](super::config::SigningKey) via
/// [`LocalSigner`].
pub trait HandshakeSigner: Send + Sync {
    /// The IANA `SignatureScheme` code points (RFC 8446 §4.2.3) this key can
    /// produce, most-preferred first. Advertised to the peer; the engine
    /// negotiates the concrete scheme against the peer's offer and passes it
    /// back to [`start_sign`](Self::start_sign).
    fn schemes(&self) -> Vec<u16>;

    /// Begin signing `message` under `scheme`. `message` is the exact bytes to
    /// sign (the signer applies the scheme's own hash/padding); the engine has
    /// already framed them. Returns a non-blocking [`SignOp`] driving the work.
    /// The connection supplies its configured entropy source. A device
    /// with its own random generator may ignore it.
    fn start_sign(
        &self,
        scheme: u16,
        message: &[u8],
        entropy: &dyn super::EntropySource,
    ) -> Result<Box<dyn SignOp>, Error>;

    /// The DER `SubjectPublicKeyInfo` of the public half of this key, when the
    /// signer can produce it.
    ///
    /// Used by
    /// [`ConfigBuilder::try_private_key`](super::ConfigBuilder::try_private_key)
    /// to verify up front that the key belongs to the leaf certificate it is
    /// installed with, instead of letting the mismatch surface as an opaque
    /// signature failure on the peer. The default is `None` ("unknown"), which
    /// skips the check - a device driver that can read the public key back
    /// (PKCS#11 `CKA_PUBLIC_KEY_INFO`, a TPM `ReadPublic`) should override it.
    /// [`LocalSigner`] always returns it.
    fn public_key_spki(&self) -> Option<Vec<u8>> {
        None
    }
}

/// One in-flight signing operation: a non-blocking state machine that owns its
/// device transport.
///
/// The engine calls [`resume`](Self::resume) repeatedly; while it returns
/// [`SignProgress::Pending`] the caller waits on [`readiness`](Self::readiness)
/// before the next call, so a slow device never blocks the engine.
pub trait SignOp: Send {
    /// Advance the operation one non-blocking step.
    fn resume(&mut self) -> Result<SignProgress, Error>;

    /// An opaque readiness token to wait on while the last
    /// [`resume`](Self::resume) returned [`Pending`](SignProgress::Pending).
    /// `None` means "no waitable I/O - just call `resume` again"; in-process
    /// keys return `None` and complete on the first `resume`.
    fn readiness(&self) -> Option<Readiness> {
        None
    }
}

/// The outcome of one [`SignOp::resume`] step.
#[non_exhaustive]
pub enum SignProgress {
    /// The operation is waiting on its device. Wait on
    /// [`SignOp::readiness`] (if any), then call [`SignOp::resume`] again.
    Pending,
    /// The signature is ready: the raw `signatureValue` bytes for the
    /// negotiated scheme (e.g. an ECDSA `Ecdsa-Sig-Value` DER `SEQUENCE`, or
    /// RSA-PSS / EdDSA raw bytes).
    Done(Vec<u8>),
}

/// An opaque "wait until the device can make progress" token, exposed by
/// [`SignOp::readiness`].
///
/// On unix it wraps a raw file descriptor. Two ways to use it, neither of which
/// reveals what device is behind it:
///
/// - **Synchronous** callers block on it with [`wait`][Self::wait] - no fd ever
///   surfaces.
/// - **Asynchronous** callers register it with their reactor through the std fd
///   traits: `Readiness` implements [`AsFd`][std::os::fd::AsFd] and
///   [`AsRawFd`][std::os::fd::AsRawFd] (unix), so it drops straight into
///   `tokio::io::unix::AsyncFd::new(readiness)` or `mio::unix::SourceFd`. The
///   reactor then signals readability and the caller re-enters
///   [`Connection::drive`](super::Connection::drive).
///
/// Clones share ownership of the descriptor. A reactor can retain a token
/// across resume calls, even after the operation ends. The peer may see EOF
/// only once the last token and any other descriptors have been dropped.
#[derive(Clone)]
pub struct Readiness {
    #[cfg(unix)]
    fd: alloc::sync::Arc<std::os::fd::OwnedFd>,
}

impl Readiness {
    /// Takes ownership of a device descriptor. A signer that needs its own
    /// handle can duplicate it once when starting the operation.
    #[cfg(unix)]
    pub fn new(fd: std::os::fd::OwnedFd) -> Self {
        Self {
            fd: alloc::sync::Arc::new(fd),
        }
    }

    /// Block until the descriptor is readable (synchronous callers). Retries on
    /// `EINTR`. Async callers should ignore this and drive readiness through
    /// their reactor via the [`AsFd`](std::os::fd::AsFd) /
    /// [`AsRawFd`](std::os::fd::AsRawFd) impls instead.
    ///
    /// `std` only (it blocks on `poll(2)` and returns [`std::io::Result`]). On
    /// non-unix `std` it is a no-op (device keys there report no readiness).
    pub fn wait(&self) -> std::io::Result<()> {
        while !self.wait_timeout(None)? {}
        Ok(())
    }

    /// [`wait`](Self::wait) for at most `limit` (`None`: no limit). Whether
    /// the descriptor became ready. The limit bounds the whole call, `EINTR`
    /// retries included: each retry polls only for the time that is left.
    pub fn wait_timeout(&self, limit: Option<core::time::Duration>) -> std::io::Result<bool> {
        #[cfg(unix)]
        {
            // Wait for readability OR an error/hangup; the SignOp interprets
            // what actually happened on the next resume().
            let want = sys::POLLIN | sys::POLLPRI | sys::POLLERR | sys::POLLHUP;
            let deadline = limit.map(|l| std::time::Instant::now() + l);
            loop {
                let timeout = match deadline {
                    None => -1,
                    Some(at) => {
                        let left = at.saturating_duration_since(std::time::Instant::now());
                        // Round up so a sub-millisecond remainder still waits.
                        i32::try_from(left.as_micros().div_ceil(1000)).unwrap_or(i32::MAX)
                    }
                };
                let mut pfd = sys::Pollfd {
                    fd: std::os::fd::AsRawFd::as_raw_fd(&*self.fd),
                    events: want,
                    revents: 0,
                };
                // SAFETY: `pfd` is a single valid pollfd; nfds = 1; `timeout`
                // is -1 (block) or a non-negative millisecond count. `poll`
                // only writes `revents`.
                #[allow(unsafe_code)]
                let rc = unsafe { sys::poll(&mut pfd as *mut sys::Pollfd, 1, timeout) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(rc > 0);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = limit;
            Ok(true)
        }
    }
}

// The std fd traits are the async integration seam: an `AsyncFd`/`SourceFd`
// takes the `Readiness` token directly, so the caller registers readiness with
// its reactor without learning what device is behind the file descriptor.
#[cfg(unix)]
impl std::os::fd::AsRawFd for Readiness {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for Readiness {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(unix)]
mod sys {
    //! Minimal direct `poll(2)` binding. Declared inline rather than via a
    //! foreign crate, matching the `arc4random_buf` extern in `crate::rng`. The
    //! `#![allow(unsafe_code)]` scope is local - the rest of the module stays
    //! safe.
    #![allow(unsafe_code)]

    use core::ffi::c_int;

    // `nfds_t` is `unsigned long` on Linux/glibc but `unsigned int` on the
    // BSDs and Apple; match each so the C ABI is correct.
    #[cfg(any(
        target_os = "linux",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "haiku",
        target_os = "hurd",
        target_os = "redox",
        target_os = "l4re"
    ))]
    pub(super) type NfdsT = core::ffi::c_ulong;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "illumos",
        target_os = "solaris",
        target_os = "haiku",
        target_os = "hurd",
        target_os = "redox",
        target_os = "l4re"
    )))]
    pub(super) type NfdsT = core::ffi::c_uint;

    pub(super) const POLLIN: core::ffi::c_short = 0x0001;
    pub(super) const POLLPRI: core::ffi::c_short = 0x0002;
    pub(super) const POLLERR: core::ffi::c_short = 0x0008;
    pub(super) const POLLHUP: core::ffi::c_short = 0x0010;

    #[repr(C)]
    pub(super) struct Pollfd {
        pub(super) fd: c_int,
        pub(super) events: core::ffi::c_short,
        pub(super) revents: core::ffi::c_short,
    }

    unsafe extern "C" {
        pub(super) fn poll(fds: *mut Pollfd, nfds: NfdsT, timeout: c_int) -> c_int;
    }
}

/// A [`HandshakeSigner`] backed by an in-process [`SigningKey`].
///
/// Lets the uniform [`Connection::drive`](super::Connection::drive) loop work
/// for ordinary in-process keys too, so callers need only one code path. Its
/// [`SignOp`] computes the signature eagerly and is [`Done`](SignProgress::Done)
/// on the first [`resume`](SignOp::resume) - it never blocks and exposes no
/// [`Readiness`].
///
/// A connection supplies its configured entropy for RSA-PSS salts.
pub struct LocalSigner {
    key: SigningKey,
}

impl LocalSigner {
    /// Wrap an in-process [`SigningKey`]. Intended for the in-process variants
    /// (`Rsa`/`Ecdsa`/`Ed25519`); wrapping
    /// [`SigningKey::External`](super::config::SigningKey::External) is a
    /// misuse and fails at sign time.
    pub fn new(key: SigningKey) -> Self {
        LocalSigner { key }
    }
}

impl HandshakeSigner for LocalSigner {
    fn schemes(&self) -> Vec<u16> {
        if matches!(self.key, SigningKey::External { .. }) {
            return Vec::new();
        }
        self.key
            .schemes(super::ProtocolVersion::TLSv1_3, None)
            .into_iter()
            .map(|s| s.0)
            .collect()
    }

    fn start_sign(
        &self,
        scheme: u16,
        message: &[u8],
        entropy: &dyn super::EntropySource,
    ) -> Result<Box<dyn SignOp>, Error> {
        struct Source<'a>(&'a dyn super::EntropySource);
        impl crate::rng::RngCore for Source<'_> {
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                self.0.fill(dest);
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
                self.0.try_fill(dest)
            }
        }
        let mut rng = Source(entropy);
        let sig = self.key.sign(
            super::ProtocolVersion::TLSv1_3,
            super::codec::SignatureScheme(scheme),
            message,
            Some(&mut rng),
        )?;
        Ok(Box::new(ReadySignOp { sig: Some(sig) }))
    }

    fn public_key_spki(&self) -> Option<Vec<u8>> {
        // `None` only for the misuse case of wrapping `SigningKey::External`.
        self.key.public_key().map(|pk| pk.to_spki_der())
    }
}

/// A trivial [`SignOp`] holding an already-computed signature.
struct ReadySignOp {
    sig: Option<Vec<u8>>,
}

impl SignOp for ReadySignOp {
    fn resume(&mut self) -> Result<SignProgress, Error> {
        match self.sig.take() {
            Some(sig) => Ok(SignProgress::Done(sig)),
            // resume() after Done: the driver clears the op on Done, so this is
            // only reachable on misuse.
            None => Err(Error::InappropriateState),
        }
    }
}
