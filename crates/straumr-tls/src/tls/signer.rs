//! Transparent pluggable private keys.
//!
//! The sans-I/O engine already supports out-of-process signing via the
//! [`SigningKey::External`](super::SigningKey::External) primitive plus
//! [`Connection::signature_request`](super::Connection::signature_request) /
//! [`provide_signature`](super::Connection::provide_signature). The caller
//! handles each signature explicitly.
//!
//! This module layers a *transparent* API on top of it: the caller installs one
//! [`HandshakeSigner`] trait object in an [`Identity`](super::Identity) via
//! [`Identity::with_signer`](super::Identity::with_signer) and then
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

use crate::signature_registry::SignatureScheme;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;

use super::SigningKey;
use super::error::Error;

/// A TLS handshake-signer plugin for the local endpoint, usable whether the key
/// lives in this process or behind a device (TPM/HSM/PKCS#11) driver crate.
///
/// It goes into an [`Identity`](super::Identity) with
/// [`Identity::with_signer`](super::Identity::with_signer). The engine
/// calls [`start_sign`](Self::start_sign) when the handshake reaches the
/// identity signature (the TLS 1.3 `CertificateVerify`) and pumps the returned [`SignOp`] to completion.
///
/// A signer that cannot sign says so with
/// [`Error::SignerFailed`], made from a [`SignerFailure`] with any cause. Whatever other
/// error it returns becomes the cause of one, since it is not about this connection. The peer
/// gets `internal_error`. A signer at a client can ask its owner and refuse for them: the
/// server has not been sent the certificate by then, and will not be.
///
/// `&self` (not `&mut self`) so one key can be shared across connections behind
/// an `Arc`; per-signature state lives in the [`SignOp`] returned by
/// `start_sign`. In-process keys can be obtained from a
/// [`SigningKey`](super::SigningKey) via
/// [`LocalSigner`].
pub trait HandshakeSigner: Send + Sync {
    /// The IANA `SignatureScheme` code points (RFC 8446 §4.2.3) this key can
    /// produce, most-preferred first. The engine passes the first one that
    /// fits the leaf, the policy and the peer's offer to [`start_sign`](Self::start_sign).
    /// The schemes advertised to the peer come from the verification policy.
    fn schemes(&self) -> Vec<SignatureScheme>;

    /// Whether the key is in this process and signs without waiting for a
    /// device. Return `true` only if the first [`SignOp::resume`] always
    /// completes or fails. Drivers that cannot wait for a signer rely on
    /// this declaration. An unknown signer is treated as external.
    fn is_local(&self) -> bool {
        false
    }

    /// Begin signing `message` under `scheme`. `message` is the exact bytes to
    /// sign (the signer applies the scheme's own hash/padding); the engine has
    /// already framed them. Returns a non-blocking [`SignOp`] driving the work.
    /// The connection supplies its configured entropy source. A device
    /// with its own random generator may ignore it.
    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        entropy: &dyn super::EntropySource,
    ) -> Result<Box<dyn SignOp>, Error>;

    /// The DER `SubjectPublicKeyInfo` of the public half of this key, when the
    /// signer can produce it.
    ///
    /// Used by [`Identity::with_signer`](super::Identity::with_signer)
    /// to verify up front that the key belongs to the leaf certificate it is
    /// installed with, instead of letting the mismatch surface as an opaque
    /// signature failure on the peer. The default is `None` ("unknown"), which
    /// skips the check - a device driver that can read the public key back
    /// (PKCS#11 `CKA_PUBLIC_KEY_INFO`, a TPM `ReadPublic`) should override it.
    /// [`LocalSigner`] returns it for every in-process key.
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
///
/// If the signature is not needed any more, since the peer has given up, a deadline has
/// passed or the handshake was cancelled, the operation is dropped. That is the time to take down a
/// prompt. It says nothing about the device, which may still be busy. A descriptor can be
/// held for a moment longer by whoever waits on it.
///
/// No method may wait, nor may [`start_sign`](HandshakeSigner::start_sign) or the drop: they
/// run on an executor, or on a thread whose deadline nobody can keep meanwhile.
/// [`readiness`](Self::readiness) should mean that a call makes progress. One that is always
/// ready has the operation called again and again.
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

/// A [`HandshakeSigner`] that did not sign, and why.
///
/// Two of them are equal if they are the same failure, reported twice. `Debug` shows the
/// cause only if it is known to quote nothing. `source()` gives it in any case.
#[derive(Clone)]
pub struct SignerFailure(Arc<dyn core::error::Error + Send + Sync>);

impl SignerFailure {
    /// The signer could not sign because of `cause`.
    pub fn new(cause: impl Into<Box<dyn core::error::Error + Send + Sync + 'static>>) -> Self {
        Self(Arc::from(cause.into()))
    }

    /// What a signer returned, as an event of its own.
    pub(crate) fn of(error: Error) -> Error {
        match error {
            Error::SignerFailed(_) => error,
            other => Self::new(other).into(),
        }
    }
}

impl From<SignerFailure> for Error {
    fn from(failure: SignerFailure) -> Self {
        Self::SignerFailed(failure)
    }
}

impl PartialEq for SignerFailure {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SignerFailure {}

impl core::fmt::Debug for SignerFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut out = f.debug_struct("SignerFailure");
        if let Some(cause) = self.0.downcast_ref::<Error>() {
            out.field("cause", cause);
        } else if let Some(cause) = self.0.downcast_ref::<std::io::Error>() {
            // The system's own text, or the kind of somebody else's error.
            match cause.get_ref() {
                None => out.field("cause", cause),
                Some(_) => out.field("kind", &cause.kind()),
            };
        } else {
            return out.finish_non_exhaustive();
        }
        out.finish()
    }
}

impl core::fmt::Display for SignerFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the handshake signer did not sign")
    }
}

impl core::error::Error for SignerFailure {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&*self.0)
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
    /// the raw bytes of RSA-PSS).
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
    /// On non-Unix platforms it is a no-op (device keys there report no
    /// readiness).
    pub fn wait(&self) -> std::io::Result<()> {
        self.wait_timeout(Duration::MAX).map(drop)
    }

    /// [`wait`](Self::wait) no longer than `limit`, which `Duration::MAX` turns
    /// off. Any other limit is finite and bounds the whole call, `EINTR`
    /// retries included, though the system waits in whole milliseconds,
    /// rounded up, and may return a little late. Whether the descriptor became ready, which is asked
    /// at least once, also with a zero limit.
    pub fn wait_timeout(&self, limit: Duration) -> std::io::Result<bool> {
        #[cfg(unix)]
        {
            poll_until_ready(limit, std::time::Instant::now, |timeout| {
                let mut pfd = sys::Pollfd {
                    fd: std::os::fd::AsRawFd::as_raw_fd(&*self.fd),
                    // Readability OR an error/hangup; the SignOp interprets
                    // what actually happened on the next resume().
                    events: sys::POLLIN | sys::POLLPRI | sys::POLLERR | sys::POLLHUP,
                    revents: 0,
                };
                // SAFETY: `pfd` is a single valid pollfd; nfds = 1; `timeout`
                // is -1 (block) or a non-negative millisecond count. `poll`
                // only writes `revents`.
                #[allow(unsafe_code)]
                let rc = unsafe { sys::poll(&mut pfd as *mut sys::Pollfd, 1, timeout) };
                if rc < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(rc > 0)
                }
            })
        }
        #[cfg(not(unix))]
        {
            let _ = limit;
            Ok(true)
        }
    }
}

/// Asks `poll`, which takes a `poll(2)` timeout and says whether the
/// descriptor is ready, until it is or `limit` has passed on `clock`. A
/// distant deadline takes several polls.
#[cfg(unix)]
fn poll_until_ready(
    limit: Duration,
    mut clock: impl FnMut() -> std::time::Instant,
    mut poll: impl FnMut(core::ffi::c_int) -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    let mut now = clock();
    let deadline = straumr_time::Deadline::after(now, limit);
    loop {
        let timeout = deadline.wake(now).map_or(-1, |wake| {
            // Rounded up, so that less than a millisecond still waits.
            let left = wake.saturating_duration_since(now).as_nanos();
            core::ffi::c_int::try_from(left.div_ceil(1_000_000)).unwrap_or(core::ffi::c_int::MAX)
        });
        match poll(timeout) {
            Ok(false) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            result => return result,
        }
        now = clock();
        if deadline.passed(now) {
            return Ok(false);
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
    //! foreign crate, matching the `getentropy` extern in `crate::rng`. The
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
/// A connection supplies its configured entropy for RSA and ML-DSA signing.
pub struct LocalSigner {
    key: SigningKey,
}

impl LocalSigner {
    /// Wrap an in-process [`SigningKey`]. Intended for the in-process variants
    /// (`Rsa`/`Ecdsa`/`MlDsa`); wrapping
    /// [`SigningKey::External`](super::SigningKey::External) is a
    /// misuse. It offers no schemes and cannot sign.
    pub fn new(key: SigningKey) -> Self {
        LocalSigner { key }
    }
}

impl HandshakeSigner for LocalSigner {
    fn is_local(&self) -> bool {
        !matches!(self.key, SigningKey::External { .. })
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        if !self.is_local() {
            return Vec::new();
        }
        self.key.schemes(super::ProtocolVersion::TLSv1_3, None)
    }

    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        entropy: &dyn super::EntropySource,
    ) -> Result<Box<dyn SignOp>, Error> {
        struct Source<'a>(&'a dyn super::EntropySource);
        // EntropySource requires a cryptographically secure source.
        impl crate::rng::CryptoRng for Source<'_> {}
        impl crate::rng::RngCore for Source<'_> {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
                self.0.try_fill(dest)
            }
        }
        let mut rng = Source(entropy);
        let sig = self.key.sign(
            super::ProtocolVersion::TLSv1_3,
            scheme,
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use core::cell::Cell;
    use std::io::{ErrorKind, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    const DAY_MS: i32 = 24 * 60 * 60 * 1000;

    /// What one scripted poll does after the given time.
    enum Then {
        Ready,
        Idle,
        Interrupted,
    }

    /// Runs the wait against scripted polls. Returns its answer and the
    /// timeouts it polled with. Every poll in the script must be used.
    fn scripted(limit: Duration, script: Vec<(Duration, Then)>) -> (bool, Vec<i32>) {
        let start = Instant::now();
        let elapsed = Cell::new(Duration::ZERO);
        let mut timeouts = Vec::new();
        let mut script = script.into_iter();
        let ready = poll_until_ready(
            limit,
            || start + elapsed.get(),
            |timeout| {
                timeouts.push(timeout);
                let (takes, then) = script.next().expect("one poll too many");
                elapsed.set(elapsed.get() + takes);
                match then {
                    Then::Ready => Ok(true),
                    Then::Idle => Ok(false),
                    Then::Interrupted => Err(ErrorKind::Interrupted.into()),
                }
            },
        )
        .unwrap();
        assert!(script.next().is_none(), "a poll was left out");
        (ready, timeouts)
    }

    #[test]
    fn a_limit_that_is_off_waits_until_ready() {
        let day = Duration::from_secs(24 * 60 * 60);
        assert_eq!(
            scripted(
                Duration::MAX,
                alloc::vec![(day * 400, Then::Interrupted), (day, Then::Ready)]
            ),
            (true, alloc::vec![-1, -1])
        );
        let (device, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"x").unwrap();
        let readiness = Readiness::new(device.into());
        assert!(readiness.wait_timeout(Duration::MAX).unwrap());
        readiness.wait().unwrap();
    }

    /// `poll` takes at most `i32::MAX` milliseconds, under 25 days. A longer
    /// limit used to end with the first poll.
    #[test]
    fn a_limit_beyond_one_poll_is_waited_out_in_steps() {
        let day = Duration::from_secs(24 * 60 * 60);
        let polls = (0..30).map(|_| (day, Then::Idle)).collect();
        assert_eq!(scripted(day * 30, polls), (false, alloc::vec![DAY_MS; 30]));
        // The longest finite limit is no different, and does not overflow.
        assert_eq!(
            scripted(
                Duration::MAX - Duration::from_nanos(1),
                alloc::vec![(day, Then::Idle), (day, Then::Ready)]
            ),
            (true, alloc::vec![DAY_MS; 2])
        );
    }

    #[test]
    fn interruptions_and_roundings_stay_within_the_limit() {
        let ms = Duration::from_millis(1);
        // Only the time left is waited for, and an interruption does not
        // outlive the limit.
        assert_eq!(
            scripted(
                ms * 10,
                alloc::vec![(ms * 4, Then::Interrupted), (ms * 6, Then::Interrupted)]
            ),
            (false, alloc::vec![10, 6])
        );
        // Less than a millisecond is not a spin with a timeout of zero.
        let ns = Duration::from_nanos(1);
        assert_eq!(
            scripted(ns, alloc::vec![(ms, Then::Idle)]),
            (false, alloc::vec![1])
        );
        assert_eq!(
            scripted(ms + ns, alloc::vec![(ms * 2, Then::Idle)]),
            (false, alloc::vec![2])
        );
    }

    #[test]
    fn a_zero_limit_asks_once() {
        let (device, mut peer) = UnixStream::pair().unwrap();
        let readiness = Readiness::new(device.into());
        assert!(!readiness.wait_timeout(Duration::ZERO).unwrap());
        peer.write_all(b"x").unwrap();
        assert!(readiness.wait_timeout(Duration::ZERO).unwrap());
        assert_eq!(
            scripted(Duration::ZERO, alloc::vec![(Duration::ZERO, Then::Idle)]),
            (false, alloc::vec![0])
        );
    }

    #[test]
    fn another_failure_of_poll_is_returned_at_once() {
        let error = poll_until_ready(Duration::MAX, Instant::now, |_| {
            Err(ErrorKind::InvalidInput.into())
        });
        assert_eq!(error.unwrap_err().kind(), ErrorKind::InvalidInput);
    }
}
