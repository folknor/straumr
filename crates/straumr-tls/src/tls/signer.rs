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
//! and while it is [`Pending`](SignProgress::Pending) the op can expose an opaque
//! [`Readiness`] token the caller folds into the event loop it already runs -
//! `poll(2)`/epoll for a synchronous loop, or
//! [`AsyncFd`](https://docs.rs/tokio/latest/tokio/io/unix/struct.AsyncFd.html)
//! for an async one. In-process keys never go [`Pending`] and so never block.
//!
//! Only Unix has [`Readiness`] descriptors. Without one, poll after a [`SignerPause`](crate::SignerPause).

use crate::signature_registry::SignatureScheme;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(all(test, unix))]
use core::time::Duration;
use straumr_base::Shown;
use straumr_base::entropy::EntropySource;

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
/// On Unix a device can signal progress through [`SignOp::readiness`]. On Windows
/// and other non-Unix systems the driver polls a pending operation instead.
///
/// A signer that cannot sign says so with
/// [`SignerFailure`] carrying its own cause. The connection reports
/// [`Error::SignerFailed`] and the peer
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
    /// completes or fails. No driver here relies on it: each of them waits for any
    /// signer. An application that cannot wait can ask
    /// [`Identity::is_external`](super::Identity::is_external), which goes by this
    /// declaration. An unknown signer is treated as external.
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
        entropy: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, SignerFailure>;

    /// The public half of this key, when the signer can produce it. A driver
    /// reading DER should use [`straumr_crypto::keys::AnyPublicKey::parse_spki`]
    /// and preserve any RSA-PSS restrictions. Return a [`SignerFailure`] for
    /// a failed read or parse, even if no key was obtained.
    ///
    /// Used by [`Identity::with_signer`](super::Identity::with_signer)
    /// to verify up front that the key belongs to the leaf certificate it is
    /// installed with, instead of letting the mismatch surface as an opaque
    /// signature failure on the peer. The default is `Ok(None)` ("unknown"), which
    /// skips the check - a device driver that can read the public key back
    /// (PKCS#11 `CKA_PUBLIC_KEY_INFO`, a TPM `ReadPublic`) should override it.
    /// [`LocalSigner`] returns it for every in-process key.
    fn public_key(&self) -> Result<Option<straumr_crypto::keys::AnyPublicKey>, SignerFailure> {
        Ok(None)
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
/// run on an executor, or on a thread whose deadline nobody can keep meanwhile. They run apart from
/// the read or write of the connection, so a stream of the signer's own has none of its timeouts.
/// [`readiness`](Self::readiness) should mean that a call makes progress. One that is always
/// ready has the operation called again and again.
pub trait SignOp: Send {
    /// Advance the operation one non-blocking step.
    fn resume(&mut self) -> Result<SignProgress, SignerFailure>;

    /// An opaque readiness token to wait on while the last
    /// [`resume`](Self::resume) returned [`Pending`](SignProgress::Pending).
    /// Only Unix supports a token. On Windows and other non-Unix systems return `None`.
    /// After `Pending` with no handle, whoever drives the handshake asks again after a
    /// pause of [`SignerPause`](crate::SignerPause). In-process keys return `None` and
    /// complete on the first `resume`.
    fn readiness(&self) -> Option<Readiness> {
        None
    }
}

/// A [`HandshakeSigner`] that failed to read its key or sign, and why.
///
/// Two of them are equal if they are the same failure, reported twice. `Debug` shows the
/// cause only if it is known to quote nothing. `source()` gives it in any case.
#[derive(Clone)]
pub struct SignerFailure(Arc<dyn core::error::Error + Send + Sync>);

impl SignerFailure {
    /// The signer failed because of `cause`.
    pub fn new(cause: impl Into<Box<dyn core::error::Error + Send + Sync + 'static>>) -> Self {
        Self(Arc::from(cause.into()))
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
        f.debug_struct("SignerFailure")
            .field("cause", &Shown::new(&*self.0))
            .finish()
    }
}

impl core::fmt::Display for SignerFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the handshake signer failed")
    }
}

impl core::error::Error for SignerFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&*self.0)
    }
}
impl straumr_base::QuotesNobody for SignerFailure {}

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
/// Only Unix has a constructor. On Windows and other non-Unix systems a driver
/// polls pending operations with [`SignerPause`](crate::SignerPause).
///
/// On Unix the token owns a file descriptor. There are two ways to use it:
///
/// - **Synchronous** callers block on it with [`wait`][Self::wait] - no fd ever
///   surfaces.
/// - **Asynchronous** callers register it with their reactor through the std fd
///   traits: `Readiness` implements [`AsFd`][std::os::fd::AsFd] and
///   [`AsRawFd`][std::os::fd::AsRawFd]. For Tokio's unsafe
///   `tokio::io::unix::AsyncFd::register` or `register_with_interest`, pass the
///   token by value. While the reactor owns it, every call to `as_raw_fd` returns
///   the same open descriptor referring to the same file description. The
///   reactor should watch normal and priority input (see `Readiness::poll_fd`).
///   On either event, error or hangup the caller re-enters
///   [`Connection::drive`](super::Connection::drive).
///
/// Clones share ownership of the descriptor. A reactor can retain a token
/// across resume calls, even after the operation ends. The peer may see EOF
/// only once the last token and any other descriptors have been dropped.
#[derive(Clone)]
pub struct Readiness {
    #[cfg(unix)]
    fd: alloc::sync::Arc<std::os::fd::OwnedFd>,
    #[cfg(not(unix))]
    unavailable: core::convert::Infallible,
}

impl Readiness {
    /// Poll for normal and priority input. Resume on either, error or hangup.
    #[cfg(unix)]
    pub fn poll_fd(&self) -> rustix::event::PollFd<'_> {
        use rustix::event::{PollFd, PollFlags};

        PollFd::new(self, PollFlags::IN | PollFlags::PRI)
    }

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
    pub fn wait(&self) -> std::io::Result<()> {
        // real-time: this is the blocking descriptor adapter.
        self.wait_timeout(straumr_base::time::Timeout::Off)
            .map(drop)
    }

    /// [`wait`](Self::wait) no longer than `limit`, which `straumr_base::time::Timeout::Off` turns
    /// off. Any other limit is finite and bounds the whole call, `EINTR`
    /// retries included, though the system may return a little late. Whether the
    /// descriptor became ready, which is asked at least once, also with a zero limit.
    pub fn wait_timeout(
        &self,
        limit: impl Into<straumr_base::time::Timeout>,
    ) -> std::io::Result<bool> {
        let limit: straumr_base::time::Timeout = limit.into();
        #[cfg(unix)]
        {
            // real-time: the system does the waiting.
            poll_until_ready(limit, straumr_base::time::Reading::system, |timeout| {
                use rustix::event::poll;

                // SignOp interprets readability, errors and hangups on resume().
                let mut fds = [self.poll_fd()];
                let timespec = match timeout {
                    straumr_base::time::Remaining::For(span) => Some(span),
                    straumr_base::time::Remaining::Unlimited => None,
                }
                .map(rustix::event::Timespec::try_from)
                .transpose()
                // A wait of a day at most fits.
                .map_err(std::io::Error::other)?;
                // real-time: as above.
                Ok(poll(&mut fds, timespec.as_ref())? > 0)
            })
        }
        #[cfg(not(unix))]
        {
            let _ = limit;
            match self.unavailable {}
        }
    }
}

/// Asks `poll`, which waits no longer than it is told and says whether the
/// descriptor is ready, until it is or `limit` has passed on `clock`. A
/// distant deadline takes several polls, and an unlimited wait needs no timer.
#[cfg(unix)]
fn poll_until_ready(
    limit: impl Into<straumr_base::time::Timeout>,
    mut clock: impl FnMut() -> straumr_base::time::Reading,
    mut poll: impl FnMut(straumr_base::time::Remaining) -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    let mut now = clock();
    let deadline = straumr_base::time::Deadline::after(now, limit);
    loop {
        match poll(
            deadline
                .step(now)
                .ok_or_else(|| std::io::Error::other("readiness clock changed"))?,
        ) {
            Ok(false) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            result => return result,
        }
        now = clock();
        if deadline
            .passed(now)
            .ok_or_else(|| std::io::Error::other("readiness clock changed"))?
        {
            return Ok(false);
        }
    }
}

// AsyncFd::register relies on this descriptor staying open and unchanged.
// Every token holds the same OwnedFd through its Arc and cannot replace it.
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

/// Only a private key held here can make a local signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalKeyRequired;
impl core::fmt::Display for LocalKeyRequired {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a local signer requires an in-process private key")
    }
}
impl core::error::Error for LocalKeyRequired
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for LocalKeyRequired {}

impl LocalSigner {
    /// Wraps an in-process key. A manual signing request has no private key.
    pub fn new(key: SigningKey) -> Result<Self, LocalKeyRequired> {
        match key {
            SigningKey::External { .. } | SigningKey::Device { .. } => Err(LocalKeyRequired),
            SigningKey::Rsa(_) | SigningKey::Ecdsa(_) | SigningKey::MlDsa(_) => Ok(Self { key }),
        }
    }
}

impl HandshakeSigner for LocalSigner {
    fn is_local(&self) -> bool {
        true
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.key.preferences(super::ProtocolVersion::TLSv1_3)
    }

    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        entropy: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, SignerFailure> {
        let mut rng = entropy;
        let sig = self
            .key
            .sign(
                super::ProtocolVersion::TLSv1_3,
                scheme,
                message,
                Some(&mut rng),
            )
            .map_err(SignerFailure::new)?;
        Ok(Box::new(ReadySignOp { sig: Some(sig) }))
    }

    fn public_key(&self) -> Result<Option<straumr_crypto::keys::AnyPublicKey>, SignerFailure> {
        Ok(self.key.public_key())
    }
}

/// A trivial [`SignOp`] holding an already-computed signature.
struct ReadySignOp {
    sig: Option<Vec<u8>>,
}

impl SignOp for ReadySignOp {
    fn resume(&mut self) -> Result<SignProgress, SignerFailure> {
        match self.sig.take() {
            Some(sig) => Ok(SignProgress::Done(sig)),
            // A connection drops the operation once it is done. But `LocalSigner` is public, so
            // whoever starts one of these can ask it again, and that is misuse by the caller.
            None => Err(SignerFailure::new(Error::InappropriateState)),
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use std::io::{ErrorKind, Write};
    use std::os::unix::net::UnixStream;

    const DAY: Duration = straumr_base::time::MAX_WAIT;

    /// What one scripted poll does after the given time.
    enum Then {
        Ready,
        Idle,
        Interrupted,
    }

    /// Runs the wait against scripted polls. Returns its answer and the
    /// timeouts it polled with. Every poll in the script must be used.
    fn scripted(
        limit: impl Into<straumr_base::time::Timeout>,
        script: Vec<(Duration, Then)>,
    ) -> (bool, Vec<straumr_base::time::Remaining>) {
        let start = straumr_base::time::Reading::system();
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
        assert_eq!(
            scripted(
                straumr_base::time::Timeout::Off,
                alloc::vec![(DAY * 400, Then::Interrupted), (DAY, Then::Ready)]
            ),
            (
                true,
                alloc::vec![straumr_base::time::Remaining::Unlimited;2]
            )
        );
        let (device, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"x").unwrap();
        let readiness = Readiness::new(device.into());
        assert!(
            readiness
                .wait_timeout(straumr_base::time::Timeout::Off)
                .unwrap()
        );
        readiness.wait().unwrap();
    }

    /// Old Linux kernels refuse a wait past 24 days. A longer limit used to end
    /// with the first poll.
    #[test]
    fn a_limit_beyond_one_poll_is_waited_out_in_steps() {
        let polls = (0..30).map(|_| (DAY, Then::Idle)).collect();
        assert_eq!(
            scripted(DAY * 30, polls),
            (
                false,
                alloc::vec![straumr_base::time::Remaining::For(DAY); 30]
            )
        );
        // The longest finite limit is no different, and does not overflow.
        assert_eq!(
            scripted(
                Duration::MAX,
                alloc::vec![(DAY, Then::Idle), (DAY, Then::Ready)]
            ),
            (
                true,
                alloc::vec![straumr_base::time::Remaining::For(DAY); 2]
            )
        );
    }

    #[test]
    fn interruptions_and_fractions_stay_within_the_limit() {
        let ms = Duration::from_millis(1);
        // Only the time left is waited for, and an interruption does not
        // outlive the limit.
        assert_eq!(
            scripted(
                ms * 10,
                alloc::vec![(ms * 4, Then::Interrupted), (ms * 6, Then::Interrupted)]
            ),
            (
                false,
                alloc::vec![
                    straumr_base::time::Remaining::For(ms * 10),
                    straumr_base::time::Remaining::For(ms * 6)
                ]
            )
        );
        // Less than a millisecond is waited for as it is, and is no spin with a timeout
        // of zero.
        let ns = Duration::from_nanos(1);
        assert_eq!(
            scripted(ns, alloc::vec![(ms, Then::Idle)]),
            (false, alloc::vec![straumr_base::time::Remaining::For(ns)])
        );
        assert_eq!(
            scripted(ms + ns, alloc::vec![(ms * 2, Then::Idle)]),
            (
                false,
                alloc::vec![straumr_base::time::Remaining::For(ms + ns)]
            )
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
            (
                false,
                alloc::vec![straumr_base::time::Remaining::For(Duration::ZERO)]
            )
        );
    }

    #[test]
    fn another_failure_of_poll_is_returned_at_once() {
        let error = poll_until_ready(
            straumr_base::time::Timeout::Off,
            straumr_base::time::Reading::system,
            |_| Err(ErrorKind::InvalidInput.into()),
        );
        assert_eq!(error.unwrap_err().kind(), ErrorKind::InvalidInput);
    }
}
