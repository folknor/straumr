//! Evaluate each server chain with the current keychain trust settings.
#![allow(unsafe_code)]
use super::{
    Extra, PlatformError, PlatformOperation,
    macos_decide::{self, Evaluation},
};
use crate::tls::{
    CertificateError, CertificateReason, Error, PeerCertificates, VerifierError,
    trust::{AcceptedPath, PathVerifier},
};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::{
    ffi::c_void,
    ptr::{self, NonNull},
};

type Ref = *const c_void;
const NULL: Ref = ptr::null();
const UTF8_ENCODING: u32 = 0x0800_0100;
// CFAbsoluteTime counts from 2001-01-01 UTC.
const CF_EPOCH_UNIX_SECONDS: f64 = 978_307_200.0;
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: ArrayCallbacks;
    fn CFArrayCreate(
        allocator: Ref,
        values: *const Ref,
        count: isize,
        callbacks: *const ArrayCallbacks,
    ) -> Ref;
    fn CFDataCreate(allocator: Ref, bytes: *const u8, count: isize) -> Ref;
    fn CFStringCreateWithBytes(
        allocator: Ref,
        bytes: *const u8,
        count: isize,
        encoding: u32,
        external: u8,
    ) -> Ref;
    fn CFDateCreate(allocator: Ref, seconds: f64) -> Ref;
    fn CFRelease(value: Ref);
    fn CFErrorGetCode(error: Ref) -> isize;
    fn CFGetTypeID(value: Ref) -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDictionaryGetCount(dictionary: Ref) -> isize;
    fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
    fn CFDataGetTypeID() -> usize;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(value: Ref) -> u8;
    fn CFNumberGetTypeID() -> usize;
    fn CFPropertyListCreateWithData(
        allocator: Ref,
        data: Ref,
        options: usize,
        format: *mut isize,
        error: *mut Ref,
    ) -> Ref;
}

#[repr(C)]
struct ArrayCallbacks {
    version: isize,
    retain: Option<unsafe extern "C" fn(Ref, Ref) -> Ref>,
    release: Option<unsafe extern "C" fn(Ref, Ref)>,
    description: Option<unsafe extern "C" fn(Ref) -> Ref>,
    equal: Option<unsafe extern "C" fn(Ref, Ref) -> u8>,
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecCertificateCreateWithData(allocator: Ref, data: Ref) -> Ref;
    fn SecCertificateCopyData(cert: Ref) -> Ref;
    fn SecPolicyCreateSSL(server: u8, hostname: Ref) -> Ref;
    fn SecTrustCreateWithCertificates(certs: Ref, policy: Ref, trust: *mut Ref) -> i32;
    fn SecTrustSetVerifyDate(trust: Ref, date: Ref) -> i32;
    fn SecTrustSettingsCopyTrustSettings(cert: Ref, domain: u32, settings: *mut Ref) -> i32;
    fn SecTrustSetAnchorCertificates(trust: Ref, anchors: Ref) -> i32;
    fn SecTrustSetAnchorCertificatesOnly(trust: Ref, only: u8) -> i32;
    fn SecTrustSetOCSPResponse(trust: Ref, response: Ref) -> i32;
    fn SecTrustGetCertificateCount(trust: Ref) -> isize;
    fn SecTrustGetCertificateAtIndex(trust: Ref, index: isize) -> Ref;
    fn SecTrustEvaluateWithError(trust: Ref, error: *mut Ref) -> bool;
    fn SecTrustCopyExceptions(trust: Ref) -> Ref;
    fn SecTrustSetExceptions(trust: Ref, exceptions: Ref) -> bool;
}

/// A Core Foundation reference that is released on drop. It is never null:
/// `CFRelease` aborts the process for one that is.
struct Owned(NonNull<c_void>);

/// A call that should not fail did. Not a statement about the certificate.
fn failed(operation: PlatformOperation) -> VerifierError {
    PlatformError::failed(operation, None)
}

/// The same for a call that returns an `OSStatus`.
fn succeeded(operation: PlatformOperation, status: i32) -> Result<(), VerifierError> {
    if status == 0 {
        Ok(())
    } else {
        Err(PlatformError::failed(operation, Some(status.into())))
    }
}

impl Owned {
    // Only pass an owned reference from a Create call. `None` for a null one.
    fn created(value: Ref) -> Option<Self> {
        NonNull::new(value.cast_mut()).map(Self)
    }

    fn get(&self) -> Ref {
        self.0.as_ptr()
    }

    fn data(bytes: &[u8]) -> Result<Self, VerifierError> {
        // SAFETY: CF copies the bytes from the live slice.
        Self::created(unsafe { CFDataCreate(NULL, bytes.as_ptr(), bytes.len().cast_signed()) })
            .ok_or_else(|| failed(PlatformOperation::CFDataCreate))
    }

    fn string(text: &str) -> Result<Self, VerifierError> {
        // SAFETY: CF copies the UTF-8 bytes from the live slice.
        Self::created(unsafe {
            CFStringCreateWithBytes(
                NULL,
                text.as_ptr(),
                text.len().cast_signed(),
                UTF8_ENCODING,
                0,
            )
        })
        .ok_or_else(|| failed(PlatformOperation::CFStringCreateWithBytes))
    }

    fn array(items: &[Self]) -> Result<Self, VerifierError> {
        let refs: Vec<_> = items.iter().map(Self::get).collect();
        // SAFETY: the array copies the reference list and retains the live
        // objects through the CoreFoundation callbacks.
        Self::created(unsafe {
            CFArrayCreate(
                NULL,
                refs.as_ptr(),
                refs.len().cast_signed(),
                &raw const kCFTypeArrayCallBacks,
            )
        })
        .ok_or_else(|| failed(PlatformOperation::CFArrayCreate))
    }
}

/// `None` if Security.framework cannot read it.
fn certificate(der: &[u8]) -> Result<Option<Owned>, VerifierError> {
    let data = Owned::data(der)?;
    // SAFETY: data is a live CFData.
    Ok(Owned::created(unsafe {
        SecCertificateCreateWithData(NULL, data.get())
    }))
}

/// A certificate the caller supplied, which was read when it was handed over.
fn extra_certificate(der: &[u8]) -> Result<Owned, VerifierError> {
    certificate(der)?
        .ok_or_else(|| failed(PlatformOperation::SecCertificateCreateWithDataExtraRoot))
}

fn settings_status(cert: &Owned, domain: u32) -> i32 {
    let mut settings = NULL;
    // SAFETY: cert is a live SecCertificate and settings is writable.
    let status =
        unsafe { SecTrustSettingsCopyTrustSettings(cert.get(), domain, &raw mut settings) };
    drop(Owned::created(settings));
    status
}

/// The names under which [`SecTrustCopyExceptions`] records what is read here.
struct Names {
    digest: Owned,
    hostname: Owned,
    reset_count: Owned,
    anchor: Owned,
}

impl Names {
    fn new() -> Result<Self, VerifierError> {
        Ok(Self {
            digest: Owned::string("SHA1Digest")?,
            hostname: Owned::string("SSLHostname")?,
            reset_count: Owned::string("ExceptionResetCount")?,
            anchor: Owned::string("AnchorTrusted")?,
        })
    }
}

/// Decode what [`SecTrustCopyExceptions`] returned. `None` if it does not have
/// the expected structure.
fn faults(exceptions: &Owned, names: &Names) -> Option<macos_decide::Faults> {
    // SAFETY: exceptions is a live CFData, and NULL stands for the default
    // allocator and the results that are not wanted. Every value is checked
    // against its type before it is used as one, and those borrowed from the
    // list are read while `list` keeps them alive. A CFData's pointer is valid
    // for its length, and is not read when that is zero.
    unsafe {
        let list = Owned::created(CFPropertyListCreateWithData(
            NULL,
            exceptions.get(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        ))?;
        if CFGetTypeID(list.get()) != CFArrayGetTypeID() {
            return None;
        }
        let certificates = usize::try_from(CFArrayGetCount(list.get())).ok()?;
        if certificates == 0 {
            return None;
        }
        let of = |index| {
            let one = CFArrayGetValueAtIndex(list.get(), index);
            (!one.is_null() && CFGetTypeID(one) == CFDictionaryGetTypeID()).then_some(one)
        };
        let entry = |one: Ref, key: &Owned, kind: usize| {
            let value = CFDictionaryGetValue(one, key.get());
            (!value.is_null() && CFGetTypeID(value) == kind).then_some(value)
        };
        let leaf = of(0)?;
        let get = |key: &Owned, kind: usize| entry(leaf, key, kind);
        Some(macos_decide::Faults {
            certificates,
            entries: usize::try_from(CFDictionaryGetCount(leaf)).ok()?,
            digest: get(&names.digest, CFDataGetTypeID()).and_then(|data| {
                let length = usize::try_from(CFDataGetLength(data)).ok()?;
                let bytes = CFDataGetBytePtr(data);
                (length != 0 && !bytes.is_null())
                    .then(|| core::slice::from_raw_parts(bytes, length).to_vec())
            }),
            hostname: get(&names.hostname, CFBooleanGetTypeID())
                .map(|value| CFBooleanGetValue(value) != 0),
            reset_count: get(&names.reset_count, CFNumberGetTypeID()).is_some(),
            anchor_untrusted: (0..CFArrayGetCount(list.get()))
                .map(of)
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .any(|one| {
                    entry(one, &names.anchor, CFBooleanGetTypeID())
                        .is_some_and(|value| CFBooleanGetValue(value) == 0)
                }),
        })
    }
}

/// Asks for the verdict on `trust`.
fn evaluate(trust: &Owned) -> Evaluation {
    let mut error = NULL;
    // SAFETY: trust is a live SecTrust and error is writable. It is owned, or null.
    let (trusted, error) = unsafe {
        let trusted = SecTrustEvaluateWithError(trust.get(), &raw mut error);
        (trusted, Owned::created(error))
    };
    if trusted {
        return Evaluation::Trusted;
    }
    // Security.framework reports the primary failure as an OSStatus.
    // SAFETY: error is a live CFError.
    Evaluation::Not(error.map(|error| unsafe { CFErrorGetCode(error.get()) }))
}

/// The exceptions that would let `trust`, just refused, pass: one for every fault
/// found.
fn exceptions(trust: &Owned) -> Option<Owned> {
    // SAFETY: trust is a live, evaluated SecTrust. The copy is an owned CFData,
    // or null.
    Owned::created(unsafe { SecTrustCopyExceptions(trust.get()) })
}

/// The verdict on `trust`, just refused, once the comparison of `leaf` with the
/// name is excepted. `None` if anything else is wrong too, or cannot be told.
///
/// The hostname stays in the policy. It selects more than the comparison:
/// keychain settings for that host, denials among them, and pinned keys. A
/// second evaluation without a hostname would lose those, and could accept a
/// path the first one never described. An exception is bound to the leaf and
/// to one check, so whatever passes here passed the full policy but for that.
///
/// The exceptions macOS recorded are used unchanged or not at all: they hold
/// every fault found, and only a list with the name alone is given back.
fn without_the_name(trust: &Owned, leaf: &[u8]) -> Result<Option<Evaluation>, VerifierError> {
    let names = Names::new()?;
    let Some(exceptions) = exceptions(trust) else {
        return Ok(None);
    };
    if !faults(&exceptions, &names).is_some_and(|f| macos_decide::only_the_name(&f, leaf)) {
        return Ok(None);
    }
    // SAFETY: a live SecTrust, and the CFData it gave.
    let excepted = unsafe { SecTrustSetExceptions(trust.get(), exceptions.get()) };
    Ok(excepted.then(|| evaluate(trust)))
}

/// What macOS recorded about the path of `trust`. Asked only to make a refusal
/// more precise, so whatever fails here is no more than not knowing.
fn recorded(trust: &Owned) -> Option<macos_decide::Faults> {
    faults(&exceptions(trust)?, &Names::new().ok()?)
}

/// The certificates of the path of an evaluated `trust`, from the leaf up. The
/// server was accepted, so what fails here is ours.
fn evaluated(trust: &Owned) -> Result<Vec<Vec<u8>>, VerifierError> {
    // SAFETY: trust is a live, evaluated SecTrust. A certificate got from it is
    // borrowed and used while `trust` lives. Its data is an owned CFData, whose
    // pointer is valid for its length. A certificate is never empty.
    unsafe {
        let count = SecTrustGetCertificateCount(trust.get());
        if count < 1 {
            return Err(failed(PlatformOperation::SecTrustGetCertificateCount));
        }
        (0..count)
            .map(|index| {
                let cert = SecTrustGetCertificateAtIndex(trust.get(), index);
                if cert.is_null() {
                    return Err(failed(PlatformOperation::SecTrustGetCertificateAtIndex));
                }
                let unread = || failed(PlatformOperation::SecCertificateCopyData);
                let data = Owned::created(SecCertificateCopyData(cert)).ok_or_else(unread)?;
                let length = usize::try_from(CFDataGetLength(data.get())).map_err(|_| unread())?;
                let bytes = CFDataGetBytePtr(data.get());
                if length == 0 || bytes.is_null() {
                    return Err(unread());
                }
                Ok(core::slice::from_raw_parts(bytes, length).to_vec())
            })
            .collect()
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the constructor requires an owned CF reference, never null.
        unsafe { CFRelease(self.get()) };
    }
}

pub(super) struct Verifier(pub(super) Vec<Extra>);

impl PathVerifier for Verifier {
    fn accepted_path(
        &self,
        peer: &PeerCertificates<'_>,
    ) -> Result<AcceptedPath<'_>, VerifierError> {
        crate::tls::pki::check_chain_size(peer.chain.as_slice()).map_err(CertificateError::from)?;
        if !peer.peer_is_server {
            return Err(Error::InappropriateState.into());
        }
        let name = peer
            .server_name
            .ok_or(Error::MissingServerName)?
            .to_string();
        let time = peer.verification_time.ok_or(Error::NoVerificationTime)?;
        let seconds = time
            .to_unix_checked()
            // All seconds through year 9999 are exactly representable.
            .filter(|secs| *secs <= crate::x509::Time::LAST_UTC_SECOND)
            .map(|secs| secs as f64)
            .ok_or_else(|| failed(PlatformOperation::DateRange))?;
        let leaf = peer.chain.leaf();
        let mut certs = Vec::with_capacity(peer.chain.as_slice().len());
        certs.push(
            certificate(leaf)?
                .ok_or_else(|| CertificateError::new(CertificateReason::Malformed(None)).at(0))?,
        );
        // Servers send all sorts. What macOS cannot read cannot help.
        let intermediates = peer.chain.as_slice().iter().skip(1);
        for der in intermediates {
            certs.extend(certificate(der)?);
        }
        let certs = Owned::array(&certs)?;
        let (given, anchors): (Vec<_>, Vec<_>) =
            macos_decide::anchors(&self.0, leaf, time, extra_certificate, settings_status)?
                .into_iter()
                .unzip();
        let hostname = Owned::string(&name)?;
        // SAFETY: every call receives live objects of the indicated types.
        unsafe {
            let policy = Owned::created(SecPolicyCreateSSL(1, hostname.get()))
                .ok_or_else(|| failed(PlatformOperation::SecPolicyCreateSSL))?;
            let mut trust = NULL;
            let status = SecTrustCreateWithCertificates(certs.get(), policy.get(), &raw mut trust);
            succeeded(PlatformOperation::SecTrustCreateWithCertificates, status)?;
            let trust = Owned::created(trust)
                .ok_or_else(|| failed(PlatformOperation::SecTrustCreateWithCertificates))?;
            let date = Owned::created(CFDateCreate(NULL, seconds - CF_EPOCH_UNIX_SECONDS))
                .ok_or_else(|| failed(PlatformOperation::CFDateCreate))?;
            succeeded(
                PlatformOperation::SecTrustSetVerifyDate,
                SecTrustSetVerifyDate(trust.get(), date.get()),
            )?;
            // One response or an array of them. Which certificate each is about
            // it says itself.
            let staples = (0..peer.chain.as_slice().len())
                .filter_map(|index| peer.ocsp_response(index))
                .map(Owned::data)
                .collect::<Result<Vec<_>, _>>()?;
            if !staples.is_empty() {
                let staples = Owned::array(&staples)?;
                succeeded(
                    PlatformOperation::SecTrustSetOCSPResponse,
                    SecTrustSetOCSPResponse(trust.get(), staples.get()),
                )?;
            }
            if !anchors.is_empty() {
                let anchors = Owned::array(&anchors)?;
                succeeded(
                    PlatformOperation::SecTrustSetAnchorCertificates,
                    SecTrustSetAnchorCertificates(trust.get(), anchors.get()),
                )?;
                succeeded(
                    PlatformOperation::SecTrustSetAnchorCertificatesOnly,
                    SecTrustSetAnchorCertificatesOnly(trust.get(), 0),
                )?;
            }
            macos_decide::verdict(
                peer.judgement,
                evaluate(&trust),
                peer.name_exempt,
                || without_the_name(&trust, leaf),
                || recorded(&trust),
            )?;
            Ok(macos_decide::accepted(evaluated(&trust)?, &given))
        }
    }

    fn supplied(&self, cert: &[u8]) -> bool {
        self.0.iter().any(|extra| extra.der == cert)
    }
}
