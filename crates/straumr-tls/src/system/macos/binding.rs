//! Evaluate each server chain with the current keychain trust settings.
#![allow(unsafe_code)]
use crate::system::{
    Extra, PlatformCall, PlatformError,
    machine::{PathVerifier, PlatformPath, Server},
    macos::decision::{self as macos_decide, Evaluation},
};
use crate::tls::{CertificateError, CertificateReason, VerifierError};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::ptr;
use straumr_base::cf::*;
const NULL: Ref = ptr::null();

// CFAbsoluteTime counts from 2001-01-01 UTC.
const CF_EPOCH_UNIX_SECONDS: f64 = 978_307_200.0;
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFErrorDomainOSStatus: Ref;
    static kCFTypeArrayCallBacks: ArrayCallbacks;
    fn CFArrayCreate(
        allocator: Ref,
        values: *const Ref,
        count: isize,
        callbacks: *const ArrayCallbacks,
    ) -> Ref;
    fn CFDateCreate(allocator: Ref, seconds: f64) -> Ref;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(value: Ref) -> u8;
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
struct Owned<T>(Retained<T>);
enum Data {}
enum Text {}
enum Array {}
enum Trust {}
enum Cert {}
enum Policy {}
enum Date {}
enum Settings {}
enum Failure {}
enum Plist {}

/// A call that should not fail did. Not a statement about the certificate.
fn failed(operation: PlatformCall) -> VerifierError {
    PlatformError::failed(operation, None)
}

/// The same for a call that returns an `OSStatus`.
fn succeeded(operation: PlatformCall, status: i32) -> Result<(), VerifierError> {
    if status == 0 {
        Ok(())
    } else {
        Err(PlatformError::failed(
            operation,
            Some(crate::PlatformCode::MacStatus(status)),
        ))
    }
}

impl<T> Owned<T> {
    // Only pass an owned reference from a Create call. `None` for a null one.
    fn created(value: Ref) -> Option<Self> {
        // SAFETY: the binding passes only owned Create/Copy results.
        unsafe { Retained::adopt(value).map(Self) }
    }

    fn get(&self) -> Ref {
        self.0.get()
    }
}
impl Owned<Data> {
    fn data(bytes: &[u8]) -> Result<Self, VerifierError> {
        // SAFETY: CF copies the bytes from the live slice.
        Self::created(unsafe { CFDataCreate(NULL, bytes.as_ptr(), bytes.len().cast_signed()) })
            .ok_or_else(|| failed(PlatformCall::CFDataCreate))
    }
}
impl Owned<Text> {
    fn string(text: &str) -> Result<Self, VerifierError> {
        // SAFETY: CF copies the UTF-8 bytes from the live slice.
        Self::created(unsafe {
            CFStringCreateWithBytes(NULL, text.as_ptr(), text.len().cast_signed(), UTF8, 0)
        })
        .ok_or_else(|| failed(PlatformCall::CFStringCreateWithBytes))
    }
}
impl Owned<Array> {
    fn array<T>(items: &[Owned<T>]) -> Result<Self, VerifierError> {
        let refs: Vec<_> = items.iter().map(Owned::get).collect();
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
        .ok_or_else(|| failed(PlatformCall::CFArrayCreate))
    }
}

/// `None` if Security.framework cannot read it.
fn certificate(der: &[u8]) -> Result<Option<Owned<Cert>>, VerifierError> {
    let data = Owned::data(der)?;
    // SAFETY: data is a live CFData.
    Ok(Owned::created(unsafe {
        SecCertificateCreateWithData(NULL, data.get())
    }))
}

/// A certificate the caller supplied, which was read when it was handed over.
fn extra_certificate(der: &[u8]) -> Result<Owned<Cert>, VerifierError> {
    certificate(der)?.ok_or_else(|| failed(PlatformCall::SecCertificateCreateWithDataExtraRoot))
}

fn settings_status(cert: &Owned<Cert>, domain: u32) -> i32 {
    let mut settings = NULL;
    // SAFETY: cert is a live SecCertificate and settings is writable.
    let status =
        unsafe { SecTrustSettingsCopyTrustSettings(cert.get(), domain, &raw mut settings) };
    drop(Owned::<Settings>::created(settings));
    status
}

/// The names under which [`SecTrustCopyExceptions`] records what is read here.
struct Names {
    digest: Owned<Text>,
    hostname: Owned<Text>,
    reset_count: Owned<Text>,
    anchor: Owned<Text>,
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
fn faults(exceptions: &Owned<Data>, names: &Names) -> Option<macos_decide::Faults> {
    // SAFETY: exceptions is a live CFData, and NULL stands for the default
    // allocator and the results that are not wanted. Every value is checked
    // against its type before it is used as one, and those borrowed from the
    // list are read while `list` keeps them alive. A CFData's pointer is valid
    // for its length, and is not read when that is zero.
    unsafe {
        let list = Owned::<Plist>::created(CFPropertyListCreateWithData(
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
        let entry = |one: Ref, key: &Owned<Text>, kind: usize| {
            let value = CFDictionaryGetValue(one, key.get());
            (!value.is_null() && CFGetTypeID(value) == kind).then_some(value)
        };
        let leaf = of(0)?;
        let get = |key: &Owned<Text>, kind: usize| entry(leaf, key, kind);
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
fn evaluate(trust: &Owned<Trust>) -> Evaluation {
    let mut error = NULL;
    // SAFETY: trust is a live SecTrust and error is writable. It is owned, or null.
    let (trusted, error) = unsafe {
        let trusted = SecTrustEvaluateWithError(trust.get(), &raw mut error);
        (trusted, Owned::<Failure>::created(error))
    };
    if trusted {
        return Evaluation::Trusted;
    }
    // Security.framework reports the primary failure as an OSStatus.
    // SAFETY: error is a live CFError.
    match error {
        None => Evaluation::Not(None),
        // SAFETY: the domain is borrowed while its error is alive.
        Some(error) => unsafe {
            let domain = CFErrorGetDomain(error.get());
            let code = CFErrorGetCode(error.get());
            if !domain.is_null() && CFEqual(domain, kCFErrorDomainOSStatus) != 0 {
                Evaluation::Not(Some(code))
            } else {
                Evaluation::OtherDomain(code)
            }
        },
    }
}

/// The exceptions that would let `trust`, just refused, pass: one for every fault
/// found.
fn exceptions(trust: &Owned<Trust>) -> Option<Owned<Data>> {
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
fn without_the_name(
    trust: &Owned<Trust>,
    server: &Server<'_>,
) -> Result<Option<Evaluation>, VerifierError> {
    use straumr_diagnostics::TlsSystemDetail;
    let names = Names::new()?;
    let skipped = |detail| {
        server.judgement().detail(detail);
        Ok(None)
    };
    let Some(exceptions) = exceptions(trust) else {
        return skipped(TlsSystemDetail::ExceptionsMissing);
    };
    let proof = match macos_decide::name_only(&exceptions, server.chain().leaf(), |blob| {
        faults(blob, &names)
    }) {
        Ok(proof) => proof,
        Err(detail) => return skipped(detail),
    };
    // SAFETY: a live SecTrust and the original data checked for its leaf.
    if !unsafe { SecTrustSetExceptions(trust.get(), proof.blob().get()) } {
        return skipped(TlsSystemDetail::ExceptionRejected);
    }
    Ok(Some(evaluate(trust)))
}

/// What macOS recorded about the path of `trust`. Asked only to make a refusal
/// more precise, so whatever fails here is no more than not knowing.
fn recorded(trust: &Owned<Trust>, server: &Server<'_>) -> Option<macos_decide::Faults> {
    let evidence = exceptions(trust).and_then(|blob| faults(&blob, &Names::new().ok()?));
    if evidence.is_none() {
        server
            .judgement()
            .detail(straumr_diagnostics::TlsSystemDetail::RefinementUnavailable);
    }
    evidence
}

/// The certificates of the path of an evaluated `trust`, from the leaf up. The
/// server was accepted, so what fails here is ours.
fn evaluated(trust: &Owned<Trust>, server: &Server<'_>) -> Result<Vec<Vec<u8>>, VerifierError> {
    // SAFETY: trust is a live, evaluated SecTrust. A certificate got from it is
    // borrowed and used while `trust` lives. Its data is an owned CFData, whose
    // pointer is valid for its length. A certificate is never empty.
    unsafe {
        let count = SecTrustGetCertificateCount(trust.get());
        let certificates = usize::try_from(count).unwrap_or(0);
        if certificates == 0 {
            return Err(failed(PlatformCall::SecTrustGetCertificateCount));
        }
        let mut meter = crate::tls::pki::Collection::default();
        meter.room(certificates).map_err(CertificateError::from)?;
        (0..count)
            .map(|index| {
                let cert = Borrowed::<Cert>::from_owner(
                    &trust.0,
                    SecTrustGetCertificateAtIndex(trust.get(), index),
                )
                .ok_or_else(|| failed(PlatformCall::SecTrustGetCertificateAtIndex))?;
                let unread = || failed(PlatformCall::SecCertificateCopyData);
                let data = Owned::<Data>::created(SecCertificateCopyData(cert.get()))
                    .ok_or_else(unread)?;
                let length = usize::try_from(CFDataGetLength(data.get())).map_err(|_| unread())?;
                let bytes = CFDataGetBytePtr(data.get());
                if length == 0 || bytes.is_null() {
                    return Err(unread());
                }
                let der = core::slice::from_raw_parts(bytes, length);
                meter
                    .charge(length, || server.sent.first_sent(der))
                    .map_err(CertificateError::from)?;
                Ok(der.to_vec())
            })
            .collect()
    }
}

pub(in crate::system) struct Verifier;

impl PathVerifier for Verifier {
    fn accepted_path<'a>(
        &self,
        server: &Server<'_>,
        extras: &'a [Extra],
    ) -> Result<PlatformPath<'a>, VerifierError> {
        let sent = server.chain().as_slice();
        let leaf = server.chain().leaf();
        let time = server.time();
        let mut certs = Vec::with_capacity(sent.len());
        certs.push(certificate(leaf)?.ok_or_else(|| {
            CertificateError::new(CertificateReason::Malformed(None)).at(crate::tls::ChainIndex(0))
        })?);
        // Servers send all sorts. What macOS cannot read cannot help.
        for index in 1..sent.len() {
            certs.extend(server.import(
                crate::tls::ChainIndex(index),
                straumr_diagnostics::ResponseRoute::Separately,
                certificate,
            )?);
        }
        let certs = Owned::array(&certs)?;
        let (given, anchors): (Vec<_>, Vec<_>) = macos_decide::anchors(
            extras,
            leaf,
            time.instant(),
            extra_certificate,
            settings_status,
            server.judgement(),
        )?
        .into_iter()
        .unzip();
        let hostname = Owned::string(&server.name().to_string())?;
        // SAFETY: every call receives live objects of the indicated types.
        unsafe {
            let policy = Owned::<Policy>::created(SecPolicyCreateSSL(1, hostname.get()))
                .ok_or_else(|| failed(PlatformCall::SecPolicyCreateSSL))?;
            let mut trust = NULL;
            let status = SecTrustCreateWithCertificates(certs.get(), policy.get(), &raw mut trust);
            succeeded(PlatformCall::SecTrustCreateWithCertificates, status)?;
            let trust = Owned::<Trust>::created(trust)
                .ok_or_else(|| failed(PlatformCall::SecTrustCreateWithCertificates))?;
            let date = Owned::<Date>::created(CFDateCreate(
                NULL,
                time.unix() as f64 - CF_EPOCH_UNIX_SECONDS,
            ))
            .ok_or_else(|| failed(PlatformCall::CFDateCreate))?;
            succeeded(
                PlatformCall::SecTrustSetVerifyDate,
                SecTrustSetVerifyDate(trust.get(), date.get()),
            )?;
            // One response or an array of them. Which certificate each is about
            // it says itself.
            let staples = (0..sent.len())
                .filter_map(|index| server.ocsp_response(crate::tls::OcspIndex(index)))
                .map(Owned::data)
                .collect::<Result<Vec<_>, _>>()?;
            if !staples.is_empty() {
                let staples = Owned::array(&staples)?;
                succeeded(
                    PlatformCall::SecTrustSetOCSPResponse,
                    SecTrustSetOCSPResponse(trust.get(), staples.get()),
                )?;
            }
            if !anchors.is_empty() {
                let anchors = Owned::array(&anchors)?;
                succeeded(
                    PlatformCall::SecTrustSetAnchorCertificates,
                    SecTrustSetAnchorCertificates(trust.get(), anchors.get()),
                )?;
                succeeded(
                    PlatformCall::SecTrustSetAnchorCertificatesOnly,
                    SecTrustSetAnchorCertificatesOnly(trust.get(), 0),
                )?;
            }
            macos_decide::verdict(
                server.judgement(),
                evaluate(&trust),
                server.name_exempt(),
                || without_the_name(&trust, server),
                || recorded(&trust, server),
            )?;
            Ok(macos_decide::accepted(evaluated(&trust, server)?, &given))
        }
    }
}
