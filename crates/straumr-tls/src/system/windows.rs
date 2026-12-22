//! The CryptoAPI calls. Adapted from rustls-platform-verifier, see NOTICE.
//!
//! Every handle is opened and released within one verification. Locals are
//! dropped in reverse order: the chain, then the leaf, then the store.
#![allow(unsafe_code)]

use super::{
    Extra,
    decide::{self, Allowed, Report, code, trust},
    staples,
};
use crate::tls::{AlertDescription, CertificateVerifier, PeerCertificates};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::{
    ffi::c_void,
    mem::size_of,
    ptr::{self, NonNull},
    slice,
};
use windows_sys::Win32::{Foundation as error, Security::Cryptography::*};

/// A call that should not fail did. Not a statement about the certificate.
const FAILED: AlertDescription = AlertDescription::InternalError;
/// For revocation data, all certificates together.
const REVOCATION_MILLIS: u32 = 5_000;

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

pub(super) struct Verifier(Vec<Extra>);

impl Verifier {
    pub fn new(extras: Vec<Extra>) -> Self {
        Self(extras)
    }
}

impl CertificateVerifier for Verifier {
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), AlertDescription> {
        check(peer, &self.0)
    }
    fn blocks(&self) -> bool {
        true
    }
}

/// Ask Windows about the chain a server sent, for its name and time. An
/// exemption drops the comparison with the name, which Windows is still told.
pub(super) fn check(peer: &PeerCertificates<'_>, extras: &[Extra]) -> Result<(), AlertDescription> {
    let Some(name) = peer.server_name.filter(|_| peer.peer_is_server) else {
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsPlatformNameMissing);
        return Err(FAILED);
    };
    let chain = peer.chain.as_slice();
    decide::check_size(chain)?;
    let (time, low, high) = decide::filetime(peer.verification_time)?;
    let at = windows_sys::Win32::Foundation::FILETIME {
        dwLowDateTime: low,
        dwHighDateTime: high,
    };
    let mut name = decide::wide(&name.to_string())?;
    let store = Store::new()?;
    let leaf = store
        .add(&chain[0])?
        .ok_or(AlertDescription::BadCertificate)?;
    if let Some(response) = peer.ocsp_response(0) {
        leaf.staple(response)?;
    }
    for (index, der) in chain.iter().enumerate().skip(1) {
        // Servers send all sorts. What Windows cannot read cannot help.
        if let Some(cert) = store.add(der)?
            && let Some(response) = peer.ocsp_response(index)
        {
            cert.staple(response)?;
        }
    }
    for extra in extras {
        // Lets the path reach this root. It does not make it trusted.
        store.add(&extra.der)?.ok_or(FAILED)?;
    }
    let path = Path::build(&store, &leaf, &at)?;
    let report = path.report(path.policy(&mut name, Allowed::default())?)?;
    let verdict = decide::verdict(&report, extras, peer.name_exempt, |allowed| {
        path.policy(&mut name, allowed)
    });
    if verdict.is_err() {
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsWindowsTrustRejected {
            policy: report.policy,
            status: report.status,
        });
        return verdict;
    }
    for simple in path.certificates()? {
        if staples::revoked(peer, &simple, time) {
            return Err(AlertDescription::CertificateRevoked);
        }
    }
    verdict
}

fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).expect("CryptoAPI structure size fits in a DWORD")
}

fn length(data: &[u8]) -> Result<u32, AlertDescription> {
    data.len().try_into().map_err(|_| FAILED)
}

/// A certificate store in memory.
struct Store(NonNull<c_void>);

impl Store {
    fn new() -> Result<Self, AlertDescription> {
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
        NonNull::new(store).map(Self).ok_or(FAILED)
    }

    /// `None` if the encoding is malformed.
    fn add(&self, der: &[u8]) -> Result<Option<Cert>, AlertDescription> {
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
            // SAFETY: reads a thread-local value.
            let code = unsafe { error::GetLastError() };
            return if decide::malformed(code) {
                Ok(None)
            } else {
                Err(FAILED)
            };
        }
        NonNull::new(cert).map(Cert).ok_or(FAILED).map(Some)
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
    fn staple(&self, response: &[u8]) -> Result<(), AlertDescription> {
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
        if ok == 0 { Err(FAILED) } else { Ok(()) }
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
    ) -> Result<Self, AlertDescription> {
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
            return Err(FAILED);
        }
        NonNull::new(path).map(Self).ok_or(FAILED)
    }

    /// `dwError` of the SSL policy for a NUL-terminated name. Zero accepts.
    fn policy(&self, name: &mut [u16], allowed: Allowed) -> Result<u32, AlertDescription> {
        if name.last() != Some(&0) {
            return Err(FAILED);
        }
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
            Err(FAILED)
        } else {
            Ok(status.dwError)
        }
    }

    /// The certificates of each simple chain, from the end entity up. Within
    /// one, each is followed by its issuer. Across two there is no such
    /// relation.
    fn certificates(&self) -> Result<Vec<Vec<Vec<u8>>>, AlertDescription> {
        // SAFETY: Windows filled in the context, which lives as long as `self`
        // and is not written to. The counts belong to the arrays beside them.
        unsafe {
            let context = self.0.as_ref();
            (0..context.cChain)
                .map(|chain| {
                    let simple = nth(context.rgpChain, context.cChain, chain)?;
                    (0..simple.cElement)
                        .map(|element| encoded(nth(simple.rgpElement, simple.cElement, element)?))
                        .collect()
                })
                .collect()
        }
    }

    fn report(&self, policy: u32) -> Result<Report, AlertDescription> {
        // SAFETY: Windows filled in the context, which lives as long as `self`
        // and is not written to. The counts belong to the arrays beside them.
        // Everything is null-checked, and the certificate is copied out.
        unsafe {
            let context = self.0.as_ref();
            let simple = last(context.rgpChain, context.cChain)?;
            let element = last(simple.rgpElement, simple.cElement)?;
            Ok(Report {
                policy,
                status: context.TrustStatus.dwErrorStatus,
                chains: context.cChain as usize,
                length: simple.cElement as usize,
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

/// A copy of the certificate of an element.
///
/// # Safety
/// The certificate pointer is null or valid, and so is the encoding in it, for
/// the length beside it.
unsafe fn encoded(element: &CERT_CHAIN_ELEMENT) -> Result<Vec<u8>, AlertDescription> {
    // SAFETY: the caller vouches for both pointers, which are null-checked.
    unsafe {
        let cert = element.pCertContext.as_ref().ok_or(FAILED)?;
        if cert.pbCertEncoded.is_null() {
            return Err(FAILED);
        }
        Ok(slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize).to_vec())
    }
}

/// The last of `count` objects an array points to.
///
/// # Safety
/// As for [`nth`].
unsafe fn last<'a, T>(array: *mut *mut T, count: u32) -> Result<&'a T, AlertDescription> {
    // SAFETY: the caller's promise is the one `nth` asks for.
    unsafe { nth(array, count, count.checked_sub(1).ok_or(FAILED)?) }
}

/// One of `count` objects an array points to.
///
/// # Safety
/// `array` is null or valid for `count` pointers, each null or valid for `'a`.
unsafe fn nth<'a, T>(
    array: *mut *mut T,
    count: u32,
    index: u32,
) -> Result<&'a T, AlertDescription> {
    if array.is_null() || index >= count {
        return Err(FAILED);
    }
    // SAFETY: `index` is below `count`.
    unsafe { (*array.add(index as usize)).as_ref() }.ok_or(FAILED)
}
