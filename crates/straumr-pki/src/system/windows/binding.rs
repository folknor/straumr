//! The CryptoAPI calls. Adapted from rustls-platform-verifier, see NOTICE.
//!
//! Every handle is opened and released within one verification. Locals are
//! dropped in reverse order: the chain, then the leaf, then the store.
#![allow(unsafe_code)]

use crate::model::PkiSystemVerdict;
use crate::system::VerifierError;
use crate::system::{
    Extras, PlatformCall, PlatformError,
    machine::{PathVerifier, PlatformPath, Server},
    windows::decision::{self as decide, Allowed, Answer, Report, code, trust},
};
use crate::{CertificateError, CertificateReason};
use alloc::string::ToString;

use core::{
    ffi::c_void,
    mem::size_of,
    ptr::{self, NonNull},
    slice,
};
use windows_sys::Win32::{Foundation as error, Security::Cryptography::*};

/// As Windows takes it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion checks it at compile time"
)]
const REVOCATION_MILLIS: u32 = {
    let fetch = crate::system::limits::REVOCATION_FETCH;
    let millis = fetch.as_millis();
    assert!(fetch.as_nanos() == millis * 1_000_000);
    // Zero is the default of Windows.
    assert!(0 < millis && millis <= u32::MAX as u128);
    millis as u32
};

const _: () = {
    assert!(code::EXPIRED == error::CERT_E_EXPIRED.cast_unsigned());
    assert!(code::VALIDITY_NESTING == error::CERT_E_VALIDITYPERIODNESTING.cast_unsigned());
    assert!(code::WRONG_PURPOSE == error::CERT_E_PURPOSE.cast_unsigned());
    assert!(code::UNTRUSTED_ROOT == error::CERT_E_UNTRUSTEDROOT.cast_unsigned());
    assert!(code::CHAINING == error::CERT_E_CHAINING.cast_unsigned());
    assert!(code::REVOKED_BY_ISSUER == error::CERT_E_REVOKED.cast_unsigned());
    assert!(code::UNTRUSTED_TEST_ROOT == error::CERT_E_UNTRUSTEDTESTROOT.cast_unsigned());
    assert!(code::NAME_MISMATCH == error::CERT_E_CN_NO_MATCH.cast_unsigned());
    assert!(code::WRONG_USAGE == error::CERT_E_WRONG_USAGE.cast_unsigned());
    assert!(code::EXPLICIT_DISTRUST == error::TRUST_E_EXPLICIT_DISTRUST.cast_unsigned());
    assert!(code::UNTRUSTED_CA == error::CERT_E_UNTRUSTEDCA.cast_unsigned());
    assert!(code::INVALID_NAME == error::CERT_E_INVALID_NAME.cast_unsigned());
    assert!(code::REVOKED == error::CRYPT_E_REVOKED.cast_unsigned());
    assert!(code::BAD_SIGNATURE == error::TRUST_E_CERT_SIGNATURE.cast_unsigned());
    assert!(code::BASIC_CONSTRAINTS == error::TRUST_E_BASIC_CONSTRAINTS.cast_unsigned());
    assert!(code::ASN1 == error::CRYPT_E_ASN1_ERROR.cast_unsigned());
    assert!(code::ASN1_INTERNAL == error::CRYPT_E_ASN1_INTERNAL.cast_unsigned());
    assert!(code::ASN1_MEMORY == error::CRYPT_E_ASN1_MEMORY.cast_unsigned());
    assert!(
        decide::IGNORE_NAME
            == windows_sys::Win32::Networking::WinHttp::SECURITY_FLAG_IGNORE_CERT_CN_INVALID
    );
    assert!(trust::UNTRUSTED_ROOT == CERT_TRUST_IS_UNTRUSTED_ROOT);
    assert!(trust::REVOCATION_UNKNOWN == CERT_TRUST_REVOCATION_STATUS_UNKNOWN);
    assert!(trust::REVOCATION_OFFLINE == CERT_TRUST_IS_OFFLINE_REVOCATION);
};

/// A call that should not fail did. Not a statement about the certificate.
fn failed(operation: PlatformCall) -> VerifierError {
    PlatformError::failed(operation, None)
}

/// The same, with the reason Windows left behind. Ask before the next call.
fn last_error(operation: PlatformCall) -> PlatformError {
    // SAFETY: reads a thread-local value.
    let code = unsafe { error::GetLastError() };
    PlatformError::Call {
        call: operation,
        code: Some(crate::PlatformCode::Windows(code)),
    }
}

pub(in crate::system) struct Verifier;

impl PathVerifier for Verifier {
    fn accepted_path<'a>(
        &self,
        server: &Server<'_>,
        extras: &'a Extras,
    ) -> Result<PlatformPath<'a>, VerifierError> {
        check(server, extras)
    }
}

/// Ask Windows about the chain a server sent, for its name and time. An
/// exemption drops the comparison with the name, which Windows is still told.
fn check<'a>(server: &Server<'_>, extras: &'a Extras) -> Result<PlatformPath<'a>, VerifierError> {
    let chain = server.chain().as_slice();
    let time = decide::filetime(server.time());
    let at = windows_sys::Win32::Foundation::FILETIME {
        dwLowDateTime: time.low(),
        dwHighDateTime: time.high(),
    };
    let mut name = decide::wide(&server.name().to_string())?;
    // This store includes peer intermediates and per-connection OCSP properties.
    // Reuse would need a separate store containing only the extra roots.
    let store = Store::new()?;
    let leaf = store.add(&chain[0])?.ok_or_else(|| {
        CertificateError::new(CertificateReason::Malformed(None)).at(crate::ChainIndex(0))
    })?;
    if let Some(response) = server.ocsp_response(crate::OcspIndex(0)) {
        leaf.staple(response)?;
    }
    for index in 1..chain.len() {
        // Servers send all sorts. What Windows cannot read cannot help.
        if let Some(cert) = server.import(
            crate::ChainIndex(index),
            crate::model::ResponseRoute::WithEntry,
            |der| store.add(der),
        )? && let Some(response) = server.ocsp_response(crate::OcspIndex(index))
        {
            cert.staple(response)?;
        }
    }
    for extra in &extras.roots {
        // Lets the path reach this root. It does not make it trusted.
        store.add_extra(&extra.der)?;
    }
    let path = Path::build(&store, &leaf, &at)?;
    let report = path.report(path.policy(&mut name, Allowed::default())?)?;
    let verdict = decide::verdict(&report, &extras.roots, server.name_exempt(), |allowed| {
        path.policy(&mut name, allowed)
    })?;
    let supplied = match verdict {
        decide::Verdict::Machine => None,
        decide::Verdict::Supplied(extra) => Some(extra),
        decide::Verdict::Refused(answer) => {
            // The answer that decided, which need not be the first one.
            server.judgement().system(PkiSystemVerdict::WindowsRefused {
                policy: answer.code.get(),
                status: report.status.0,
            });
            let refusal = decide::refusal(answer.code.get());
            return Err(match path.position(answer, &server.sent) {
                Some(position) => refusal.at(position),
                None => refusal,
            }
            .into());
        }
    };
    let chains = path.certificates(server)?;
    let Some(extra) = supplied else {
        return Ok(PlatformPath::Machine(chains));
    };
    // The verdict takes a supplied root for a single chain only.
    let path = chains.single().ok_or_else(unread)?;
    Ok(PlatformPath::Supplied {
        path,
        anchor: &extra.anchor,
    })
}

fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).expect("CryptoAPI structure size fits in a DWORD")
}

fn length(data: &[u8]) -> Result<u32, PlatformError> {
    data.len()
        .try_into()
        .map_err(|_| PlatformError::Input(crate::PlatformInput::Length))
}

/// A certificate store in memory.
struct Store(NonNull<c_void>);

/// One temporary memory store for construction. Never publish a mutable
/// certificate context to a handshake or share one between handshakes.
pub(in crate::system) fn importer() -> impl FnMut(&[u8]) -> Result<(), PlatformError> {
    let mut store = None;
    move |der| {
        let store = match &store {
            Some(store) => store,
            None => store.insert(Store::new()?),
        };
        store.add_extra(der)
    }
}

impl Store {
    fn new() -> Result<Self, PlatformError> {
        // SAFETY: constant arguments that a memory store allows. The flag lets
        // certificates outlive the handle.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_MEMORY,
                0,
                0,
                CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG,
                ptr::null(),
            )
        };
        NonNull::new(store)
            .map(Self)
            .ok_or_else(|| last_error(PlatformCall::CertOpenStore))
    }

    /// `None` if the encoding is malformed.
    fn add(&self, der: &[u8]) -> Result<Option<Cert>, VerifierError> {
        match self.insert(der, PlatformCall::CertAddEncodedCertificateToStore) {
            Ok(cert) => Ok(Some(cert)),
            Err(PlatformError::Call {
                code: Some(crate::PlatformCode::Windows(code)),
                ..
            }) if decide::malformed(code) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn add_extra(&self, der: &[u8]) -> Result<(), PlatformError> {
        self.insert(der, PlatformCall::CertAddEncodedCertificateToStoreExtraRoot)
            .map(drop)
    }

    fn insert(&self, der: &[u8], call: PlatformCall) -> Result<Cert, PlatformError> {
        let len = length(der)?;
        let mut cert = ptr::null_mut();
        // SAFETY: the store is open, `der` is valid for `len` bytes and `cert`
        // can be written to. Windows copies the certificate.
        let ok = unsafe {
            CertAddEncodedCertificateToStore(
                self.0.as_ptr(),
                X509_ASN_ENCODING,
                der.as_ptr(),
                len,
                CERT_STORE_ADD_ALWAYS,
                &mut cert,
            )
        };
        if ok == 0 {
            return Err(last_error(call));
        }
        NonNull::new(cert)
            .map(Cert)
            .ok_or(PlatformError::Call { call, code: None })
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: the handle is open and owned by `self`.
        unsafe { CertCloseStore(self.0.as_ptr(), 0) };
    }
}

/// An owned reference to a certificate.
struct Cert(NonNull<CERT_CONTEXT>);

impl Cert {
    /// Attach the OCSP response the server sent with this certificate.
    fn staple(&self, response: &[u8]) -> Result<(), VerifierError> {
        let blob = CRYPT_INTEGER_BLOB {
            cbData: length(response)?,
            pbData: response.as_ptr().cast_mut(),
        };
        // SAFETY: this property takes a pointer to a blob, which Windows only
        // reads and copies. Both live until the call returns.
        let ok = unsafe {
            CertSetCertificateContextProperty(
                self.0.as_ptr(),
                CERT_OCSP_RESPONSE_PROP_ID,
                CERT_SET_PROPERTY_IGNORE_PERSIST_ERROR_FLAG,
                ptr::from_ref(&blob).cast(),
            )
        };
        if ok == 0 {
            Err(last_error(PlatformCall::CertSetCertificateContextProperty).into())
        } else {
            Ok(())
        }
    }
}

impl Drop for Cert {
    fn drop(&mut self) {
        // SAFETY: `self` owns one reference.
        unsafe { CertFreeCertificateContext(self.0.as_ptr()) };
    }
}

/// The path Windows chose for a certificate.
struct Path(NonNull<CERT_CHAIN_CONTEXT>);

impl Path {
    fn build(
        store: &Store,
        leaf: &Cert,
        at: &windows_sys::Win32::Foundation::FILETIME,
    ) -> Result<Self, VerifierError> {
        let mut usages = [szOID_PKIX_KP_SERVER_AUTH.cast_mut()];
        let para = CERT_CHAIN_PARA {
            cbSize: size_u32::<CERT_CHAIN_PARA>(),
            RequestedUsage: CERT_USAGE_MATCH {
                dwType: USAGE_MATCH_TYPE_AND,
                Usage: CTL_USAGE {
                    cUsageIdentifier: 1,
                    rgpszUsageIdentifier: usages.as_mut_ptr(),
                },
            },
            dwUrlRetrievalTimeout: REVOCATION_MILLIS,
            ..Default::default()
        };
        let mut path = ptr::null_mut();
        // SAFETY: the certificate and the store are open. `para` and the array
        // it points to are initialised and outlive the call, as does `at`.
        // Null stands for the default engine and the reserved argument.
        let ok = unsafe {
            CertGetCertificateChain(
                ptr::null_mut(),
                leaf.0.as_ptr(),
                at,
                store.0.as_ptr(),
                &para,
                CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                    | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT,
                ptr::null(),
                &mut path,
            )
        };
        if ok == 0 {
            return Err(last_error(PlatformCall::CertGetCertificateChain).into());
        }
        NonNull::new(path)
            .map(Self)
            .ok_or_else(|| failed(PlatformCall::CertGetCertificateChain))
    }

    /// The SSL policy for a NUL-terminated name.
    fn policy(
        &self,
        name: &mut decide::WideName,
        allowed: Allowed,
    ) -> Result<Answer, VerifierError> {
        let mut server = HTTPSPolicyCallbackData {
            Anonymous: HTTPSPolicyCallbackData_0 {
                cbSize: size_u32::<HTTPSPolicyCallbackData>(),
            },
            dwAuthType: AUTHTYPE_SERVER,
            fdwChecks: allowed.checks(),
            pwszServerName: name.as_mut_ptr(),
        };
        let root = if allowed.root {
            CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG
        } else {
            0
        };
        let para = CERT_CHAIN_POLICY_PARA {
            cbSize: size_u32::<CERT_CHAIN_POLICY_PARA>(),
            dwFlags: CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS | root,
            pvExtraPolicyPara: ptr::from_mut(&mut server).cast(),
        };
        let mut status = CERT_CHAIN_POLICY_STATUS {
            cbSize: size_u32::<CERT_CHAIN_POLICY_STATUS>(),
            ..Default::default()
        };
        // SAFETY: the chain is open. `para`, `server` and the terminated name
        // are initialised and outlive the call, and `status` can be written to.
        let ok = unsafe {
            CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_SSL,
                self.0.as_ptr(),
                &para,
                &mut status,
            )
        };
        if ok == 0 {
            // Whether it leaves an error code behind is not documented.
            Err(failed(PlatformCall::CertVerifyCertificateChainPolicy))
        } else {
            Ok(Answer::new(
                status.dwError,
                status.lChainIndex,
                status.lElementIndex,
            ))
        }
    }

    /// The certificates of each simple chain, from the end entity up. Within
    /// one, each is followed by its issuer. Across two there is no such
    /// relation.
    fn certificates(
        &self,
        server: &Server<'_>,
    ) -> Result<crate::pki::bounded::Paths, VerifierError> {
        // SAFETY: Windows filled in the context, which lives as long as `self`
        // and is not written to. The counts belong to the arrays beside them.
        unsafe {
            let context = self.0.as_ref();
            let mut paths = crate::pki::bounded::Builder::default();
            paths.room(context.cChain as usize)?;
            let mut count: usize = 0;
            for chain in 0..context.cChain {
                let simple = nth(context.rgpChain, context.cChain, chain)?;
                count = count.saturating_add(simple.cElement as usize);
                paths.room(count)?;
            }
            for chain in 0..context.cChain {
                let simple = nth(context.rgpChain, context.cChain, chain)?;
                let mut next = paths.begin()?;
                for element in 0..simple.cElement {
                    let der = encoded(nth(simple.rgpElement, simple.cElement, element)?)?;
                    next.push(der, &server.sent)?;
                }
            }
            Ok(paths.finish())
        }
    }

    /// Where the server sent the certificate `answer` is about. `None` if that is
    /// the path as a whole or a certificate Windows had from elsewhere, or if it
    /// cannot be told: the refusal stands without it.
    fn position(
        &self,
        answer: decide::Refusal,
        sent: &crate::pki::Presentation<'_>,
    ) -> Option<crate::ChainIndex> {
        let (chain, element) = answer.place?;
        // SAFETY: as in `certificates`. Both indices are checked against the
        // counts beside the arrays.
        let cert = unsafe {
            let context = self.0.as_ref();
            let simple = nth(context.rgpChain, context.cChain, chain.0).ok()?;
            encoded(nth(simple.rgpElement, simple.cElement, element.0).ok()?).ok()?
        };
        sent.first_sent(cert)
    }

    fn report(&self, policy: Answer) -> Result<Report<'_>, VerifierError> {
        // SAFETY: Windows filled in the context, which lives as long as `self`
        // and is not written to. The counts belong to the arrays beside them.
        // Everything is null-checked, and the borrowed certificate cannot outlive the path.
        unsafe {
            let context = self.0.as_ref();
            let simple = last(context.rgpChain, context.cChain)?;
            let element = last(simple.rgpElement, simple.cElement)?;
            Ok(Report {
                policy,
                status: decide::TrustBits(context.TrustStatus.dwErrorStatus),
                single_chain: context.cChain == 1,
                leaf_only: simple.cElement == 1,
                last: encoded(element)?,
            })
        }
    }
}

impl Drop for Path {
    fn drop(&mut self) {
        // SAFETY: the chain is open and owned by `self`.
        unsafe { CertFreeCertificateChain(self.0.as_ptr()) };
    }
}

/// A path Windows gave that is not laid out as documented.
fn unread() -> VerifierError {
    VerifierError::from(PlatformError::Answer(crate::PlatformAnswer::Chain))
}

/// A copy of the certificate of an element.
///
/// # Safety
/// The certificate pointer is null or valid, and so is the encoding in it, for
/// the length beside it.
unsafe fn encoded(element: &CERT_CHAIN_ELEMENT) -> Result<&[u8], VerifierError> {
    // SAFETY: the caller vouches for both pointers, which are null-checked.
    unsafe {
        let cert = element.pCertContext.as_ref().ok_or_else(unread)?;
        if cert.pbCertEncoded.is_null() {
            return Err(unread());
        }
        Ok(slice::from_raw_parts(
            cert.pbCertEncoded,
            cert.cbCertEncoded as usize,
        ))
    }
}

/// The last of `count` objects an array points to.
///
/// # Safety
/// As for [`nth`].
unsafe fn last<'a, T>(array: *mut *mut T, count: u32) -> Result<&'a T, VerifierError> {
    // SAFETY: the caller's promise is the one `nth` asks for.
    unsafe { nth(array, count, count.checked_sub(1).ok_or_else(unread)?) }
}

/// One of `count` objects an array points to.
///
/// # Safety
/// `array` is null or valid for `count` pointers, each null or valid for `'a`.
unsafe fn nth<'a, T>(array: *mut *mut T, count: u32, index: u32) -> Result<&'a T, VerifierError> {
    if array.is_null() || index >= count {
        return Err(unread());
    }
    // SAFETY: `index` is below `count`.
    unsafe { (*array.add(index as usize)).as_ref() }.ok_or_else(unread)
}
