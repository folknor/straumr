//! Negotiate and NTLM from the Windows security support provider.
#![allow(unsafe_code)]
use crate::auth::{Exchange, LoginError as Error, LoginPolicy, LoginProvider, LoginScheme, Proof};
use crate::credentials::Credentials;
use crate::model::SspiCleanup;
use crate::proxy::Proxy;
use crate::secret::LoginToken;
use crate::windows_text::wide;
use std::{fmt, ptr};
use straumr_base::wipe::Zeroizing;
use windows_sys::Win32::{
    Foundation::{SEC_E_LOGON_DENIED, SEC_E_OK, SEC_I_CONTINUE_NEEDED},
    Security::{Authentication::Identity::*, Credentials::SecHandle},
    System::Rpc::{SEC_WINNT_AUTH_IDENTITY_UNICODE, SEC_WINNT_AUTH_IDENTITY_W},
};

type Result<T> = std::result::Result<T, Error>;

/// What Windows was asked for when a login failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SspiOperation {
    /// `AcquireCredentialsHandleW`.
    Acquire,
    /// `InitializeSecurityContextW`.
    Step,
}

/// Why [`Sspi`] could not log in. It is the source of a
/// [`LoginDenied`](crate::HandshakeError::LoginDenied) if Windows says that the logon was
/// denied, and otherwise of a [`LoginProvider`](crate::HandshakeError::LoginProvider) error.
/// Neither is something that the proxy said.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SspiFailure {
    pub operation: SspiOperation,
    /// The `SECURITY_STATUS`.
    pub status: i32,
}
impl fmt::Display for SspiFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.operation {
            SspiOperation::Acquire => "gave no identity for the login",
            SspiOperation::Step => "could not go on with the login",
        };
        write!(f, "Windows {what} (status {:#010x})", self.status)
    }
}
impl std::error::Error for SspiFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for SspiFailure {}
impl From<SspiFailure> for Error {
    fn from(failure: SspiFailure) -> Self {
        // It need not mean that anybody has looked at the password, but whoever
        // did may count, and the next attempt would say no less.
        if failure.status == SEC_E_LOGON_DENIED {
            Self::denied(failure)
        } else {
            Self::other(failure)
        }
    }
}

/// Logs in to the proxies its policy names: with the credentials of the
/// proxy when it has any, otherwise as the user who is logged on.
#[derive(Debug, Clone)]
pub struct Sspi {
    policy: LoginPolicy,
}
impl Sspi {
    pub fn new(policy: LoginPolicy) -> Self {
        Self { policy }
    }
}
impl LoginProvider for Sspi {
    fn select(&self, proxy: &Proxy) -> Option<crate::credentials::LoginIdentity> {
        if self.policy.allows(proxy) {
            Some(
                crate::credentials::LoginIdentity::configured(proxy)
                    .unwrap_or(crate::credentials::LoginIdentity::INDEPENDENT),
            )
        } else {
            None
        }
    }

    fn start(&self, scheme: LoginScheme, proxy: &Proxy) -> Result<Box<dyn Exchange>> {
        if !self.policy.allows(proxy) {
            return Err(Error::AuthenticationRequired);
        }
        Ok(Box::new(Client::new(
            scheme,
            &proxy.host(),
            proxy.http_password(),
        )?))
    }
}

const EMPTY: SecHandle = SecHandle {
    dwLower: 0,
    dwUpper: 0,
};
struct Client {
    /// Of the tokens given out. Which mechanism Negotiate has chosen only they tell.
    proof: Proof,
    credential: SecHandle,
    context: Option<SecHandle>,
    target: Vec<u16>,
    done: bool,
}
// SAFETY: SSPI handles are not bound to a thread, and this one is used by one
// thread at a time.
unsafe impl Send for Client {}

impl Client {
    fn new(scheme: LoginScheme, host: &str, login: Option<&Credentials>) -> Result<Self> {
        let text = |bytes| {
            std::str::from_utf8(bytes)
                .map_err(|_| Error::Invalid(crate::error::HandshakeInput::WindowsCredentials))
        };
        // No character takes more units than bytes, so the buffer never grows, which
        // would leave a copy behind.
        let units = |text: &str| {
            let mut units = Zeroizing::new(Vec::with_capacity(text.len()));
            units.extend(text.encode_utf16());
            units
        };
        let mut parts = login
            .map(|c| {
                let (domain, user) = crate::auth::windows_account(text(&c.user)?);
                Ok::<_, Error>((units(user), units(domain), units(text(&c.password)?)))
            })
            .transpose()?;
        let length = |len| {
            u32::try_from(len)
                .map_err(|_| Error::Invalid(crate::error::HandshakeInput::WindowsCredentials))
        };
        let identity = parts
            .as_mut()
            .map(|(user, domain, password)| {
                Ok::<_, Error>(SEC_WINNT_AUTH_IDENTITY_W {
                    User: user.as_mut_ptr(),
                    UserLength: length(user.len())?,
                    Domain: domain.as_mut_ptr(),
                    DomainLength: length(domain.len())?,
                    Password: password.as_mut_ptr(),
                    PasswordLength: length(password.len())?,
                    Flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
                })
            })
            .transpose()?;
        let package = wide(scheme.name());
        let mut credential = EMPTY;
        let mut expiry = 0;
        // SAFETY: the package name and the identity with its three buffers
        // outlive the call, and both outputs are valid for writes.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                ptr::null(),
                identity
                    .as_ref()
                    .map_or(ptr::null(), |i| ptr::from_ref(i).cast()),
                None,
                ptr::null(),
                &mut credential,
                &mut expiry,
            )
        };
        if status != SEC_E_OK {
            let operation = SspiOperation::Acquire;
            return Err(SspiFailure { operation, status }.into());
        }
        Ok(Self {
            proof: Proof::None,
            credential,
            context: None,
            target: wide(&format!("HTTP/{host}")),
            done: false,
        })
    }
}
impl Exchange for Client {
    fn initial(&mut self) -> Result<crate::auth::LoginOutput> {
        self.output(None)
    }
    fn respond(&mut self, token: &[u8]) -> Result<crate::auth::LoginOutput> {
        self.output(Some(token))
    }
    fn finish(mut self: Box<Self>, token: &[u8]) -> Result<()> {
        let reply = self.step(Some(token))?;
        if !self.done || reply.is_some() {
            return Err(Error::AuthenticationRejected);
        }
        Ok(())
    }
}
impl Client {
    fn output(&mut self, challenge: Option<&[u8]>) -> Result<crate::auth::LoginOutput> {
        let token = self.step(challenge)?.ok_or(if challenge.is_some() {
            Error::AuthenticationRejected
        } else {
            Error::AuthenticationRequired
        })?;
        Ok(crate::auth::LoginOutput {
            token,
            proof: self.proof,
        })
    }
    fn step(&mut self, token: Option<&[u8]>) -> Result<Option<LoginToken>> {
        if self.done {
            return Ok(None);
        }
        let mut input = token
            .map(|t| {
                Ok::<_, Error>(SecBuffer {
                    cbBuffer: u32::try_from(t.len()).map_err(|_| {
                        Error::Protocol(crate::error::ProxyViolation::SspiTokenLength)
                    })?,
                    BufferType: SECBUFFER_TOKEN,
                    pvBuffer: t.as_ptr().cast_mut().cast(),
                })
            })
            .transpose()?;
        let input = input.as_mut().map(|b| SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: b,
        });
        let mut output = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: ptr::null_mut(),
        };
        let mut output_list = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output,
        };
        let mut created = EMPTY;
        let (mut attributes, mut expiry) = (0, 0);
        // SAFETY: the credential and any earlier context are live handles.
        // The target and all buffers outlive the call, and SSPI only reads
        // the input token.
        let status = unsafe {
            InitializeSecurityContextW(
                &self.credential,
                self.context.as_ref().map_or(ptr::null(), ptr::from_ref),
                self.target.as_ptr(),
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONNECTION,
                0,
                SECURITY_NATIVE_DREP,
                input.as_ref().map_or(ptr::null(), ptr::from_ref),
                0,
                &mut created,
                &mut output_list,
                &mut attributes,
                &mut expiry,
            )
        };
        let mut reply = None;
        if !output.pvBuffer.is_null() {
            // SAFETY: SSPI allocated this many bytes, which are freed once.
            unsafe {
                let bytes = std::slice::from_raw_parts(
                    output.pvBuffer.cast::<u8>(),
                    output.cbBuffer as usize,
                );
                reply = (!bytes.is_empty()).then(|| LoginToken::from(bytes.to_vec()));
                super::release(SspiCleanup::FreeContextBuffer, || {
                    FreeContextBuffer(output.pvBuffer)
                });
            }
        }
        if self.context.is_none() && (created.dwLower != 0 || created.dwUpper != 0) {
            self.context = Some(created);
        }
        match status {
            SEC_E_OK => self.done = true,
            SEC_I_CONTINUE_NEEDED => {}
            status => {
                let operation = SspiOperation::Step;
                return Err(SspiFailure { operation, status }.into());
            }
        }
        if self.done {
            self.proof = Proof::Complete;
        } else if reply
            .as_deref()
            .is_some_and(|token| !crate::auth::begins_ntlm(token))
        {
            self.proof = Proof::Partial;
        }
        Ok(reply)
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: both handles are live and released only here.
        unsafe {
            if let Some(context) = &self.context {
                super::release(SspiCleanup::DeleteSecurityContext, || {
                    DeleteSecurityContext(context)
                });
            }
            super::release(SspiCleanup::FreeCredentialsHandle, || {
                FreeCredentialsHandle(&self.credential)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_start_enforces_login_policy() {
        let client = Sspi::new(LoginPolicy::default());
        let proxy = Proxy::parse("https://other").unwrap();
        assert!(matches!(
            client.start(LoginScheme::Negotiate, &proxy),
            Err(Error::AuthenticationRequired)
        ));
    }

    /// Only a denied logon is one. The rest is trouble here, and says nothing about
    /// the credentials.
    #[test]
    fn a_failure_here_is_not_the_proxys() {
        use windows_sys::Win32::Foundation::{SEC_E_INVALID_TOKEN, SEC_E_NO_CREDENTIALS};
        for operation in [SspiOperation::Acquire, SspiOperation::Step] {
            for (status, denied) in [
                (SEC_E_LOGON_DENIED, true),
                (SEC_E_INVALID_TOKEN, false),
                (SEC_E_NO_CREDENTIALS, false),
            ] {
                let failure = SspiFailure { operation, status };
                let error = crate::auth::LastVerdict::none().provider(
                    crate::LoginIdentity::INDEPENDENT,
                    crate::Proof::None,
                    Error::from(failure),
                );
                let cause = match &error {
                    crate::HandshakeError::LoginDenied { cause, .. } if denied => cause,
                    crate::HandshakeError::LoginProvider(cause) if !denied => cause,
                    _ => panic!("{error:?}"),
                };
                assert_eq!(cause.downcast_ref::<SspiFailure>(), Some(&failure));
            }
        }
    }
}
