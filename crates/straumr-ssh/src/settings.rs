//! Inputs owned by the application. Trust and identity are supplied by the
//! verifier and the credential provider respectively.
use crate::limits;
use std::{
    num::NonZeroU16,
    pin::Pin,
    task::{Context, Poll},
};
use straumr_base::wipe::Zeroizing;

/// The intended name and port are independent of the connected socket.
/// Name normalization belongs to the host store.
pub struct Server {
    pub host: String,
    pub port: NonZeroU16,
}

pub struct Settings<Trust, Identity> {
    pub server: Server,
    pub trust: Trust,
    pub login: Login<Identity>,
}

/// Application-prepared UTF-8. Sent verbatim, without normalization.
pub struct Password(pub Zeroizing<String>);
pub struct Passphrase(pub Zeroizing<Vec<u8>>);

pub enum Credential<I> {
    NoCredentials,
    Password(Password),
    PublicKey(I),
}

pub struct Login<I> {
    user: String,
    attempts: Vec<Credential<I>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    MissingUser,
    MissingCredential,
    TooManyAttempts,
}

impl<I> Login<I> {
    /// The application supplies the exact UTF-8 username for every attempt.
    pub fn new(user: String, attempts: Vec<Credential<I>>) -> Result<Self, LoginError> {
        if user.is_empty() {
            return Err(LoginError::MissingUser);
        }
        if attempts.is_empty() {
            return Err(LoginError::MissingCredential);
        }
        if attempts.len() > limits::ATTEMPTS {
            return Err(LoginError::TooManyAttempts);
        }
        Ok(Self { user, attempts })
    }

    pub(crate) fn into_parts(self) -> (String, Vec<Credential<I>>) {
        (self.user, self.attempts)
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn attempts(&self) -> &[Credential<I>] {
        &self.attempts
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    P384,
    RsaSha512,
    RsaSha256,
}

impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Self::P384 => "ecdsa-sha2-nistp384",
            Self::RsaSha512 => "rsa-sha2-512",
            Self::RsaSha256 => "rsa-sha2-256",
        }
    }
}

/// The full signing input and public key blobs, borrowed for start only.
/// The client supplies the host key after verification on this connection.
pub struct SignRequest<'a> {
    pub server: &'a Server,
    pub host_key: &'a [u8],
    pub identity: &'a [u8],
    pub scheme: Scheme,
    pub message: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignError {
    Refused,
    Failed,
}

/// Each operation belongs to exactly one attempt. Start, resume and drop
/// must return promptly. Drop cancels outstanding work.
pub trait LoginSigner: Send + Sync {
    fn start_sign(&self, request: SignRequest<'_>) -> Result<SignOp, SignError>;
}

/// Scheme signature bytes without the outer SSH algorithm and string.
/// P-384 returns the two positive SSH mpints r and s. RSA returns the
/// PKCS#1 v1.5 signature octets with the selected SHA-2 digest.
/// The client verifies the signature against the request before sending it.
pub type Answer = Result<Zeroizing<Vec<u8>>, SignError>;

/// The future registers the latest waker before returning pending. A
/// completed or cancelled operation leaves no handle to resume.
pub struct SignOp(Pin<Box<dyn Future<Output = Answer> + Send>>);

pub enum SignProgress {
    Pending(SignOp),
    Ready(Answer),
}

impl SignOp {
    pub fn new(operation: impl Future<Output = Answer> + Send + 'static) -> Self {
        Self(Box::pin(operation))
    }

    pub fn resume(mut self, cx: &mut Context<'_>) -> SignProgress {
        match straumr_base::ambient::foreign(|| self.0.as_mut().poll(cx)) {
            Poll::Pending => SignProgress::Pending(self),
            Poll::Ready(answer) => SignProgress::Ready(answer),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_wakes_and_only_pending_returns_the_operation() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::task::{Wake, Waker};

        struct Signal(AtomicBool);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }
        let signal = Arc::new(Signal(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        let mut first = true;
        let op = SignOp::new(std::future::poll_fn(move |cx| {
            if std::mem::take(&mut first) {
                straumr_base::time::repoll(cx.waker());
                Poll::Pending
            } else {
                Poll::Ready(Err(SignError::Refused))
            }
        }));
        let SignProgress::Pending(op) = op.resume(&mut cx) else {
            panic!("expected suspension")
        };
        assert!(signal.0.load(Ordering::Acquire));
        assert!(matches!(
            op.resume(&mut cx),
            SignProgress::Ready(Err(SignError::Refused))
        ));
    }

    #[test]
    fn no_implicit_login_or_silent_truncation() {
        let plan = |n| {
            Login::new(
                String::from("user"),
                (0..n).map(Credential::PublicKey).collect(),
            )
        };
        assert!(matches!(plan(0), Err(LoginError::MissingCredential)));
        assert!(matches!(plan(7), Err(LoginError::TooManyAttempts)));
        assert!(plan(5).is_ok());
        let login = plan(6).unwrap();
        assert_eq!(login.user(), "user");
        assert!(matches!(
            login.attempts(),
            [Credential::PublicKey(0), .., Credential::PublicKey(5)]
        ));
        assert!(matches!(
            Login::<()>::new(String::new(), vec![Credential::NoCredentials]),
            Err(LoginError::MissingUser)
        ));
    }
}
