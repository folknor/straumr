//! Evaluate each server chain with the current keychain trust settings.
#![allow(unsafe_code)]
use crate::system::VerifierError;
use crate::system::{
    Extras, PlatformCall, PlatformError,
    machine::{PathVerifier, PlatformPath, Server},
    macos::decision::{self as macos_decide, Evaluation},
};
use crate::{CertificateError, CertificateReason};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::ptr;
use straumr_base::cf::*;
const ALLOCATOR: *const CFAllocator = ptr::null();

// CFAbsoluteTime counts from 2001-01-01 UTC.
const CF_EPOCH_UNIX_SECONDS: f64 = 978_307_200.0;
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFErrorDomainOSStatus: *const CFString;
    static kCFTypeArrayCallBacks: ArrayCallbacks;
    fn CFArrayCreate(
        allocator: *const CFAllocator,
        values: *const Ref,
        count: isize,
        callbacks: *const ArrayCallbacks,
    ) -> *const CFArray<CFType>;
    fn CFDateCreate(allocator: *const CFAllocator, seconds: f64) -> *const Date;
    fn CFDataGetLength(data: *const CFData) -> isize;
    fn CFDataGetBytePtr(data: *const CFData) -> *const u8;
    fn CFBooleanGetValue(value: *const CFBoolean) -> u8;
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
    fn SecCertificateCreateWithData(
        allocator: *const CFAllocator,
        data: *const CFData,
    ) -> *const Cert;
    fn SecCertificateCopyData(cert: *const Cert) -> *const CFData;
    fn SecPolicyCreateSSL(server: u8, hostname: *const CFString) -> *const Policy;
    fn SecTrustCreateWithCertificates(
        certs: *const CFArray<Cert>,
        policy: *const Policy,
        trust: *mut *const Trust,
    ) -> i32;
    fn SecTrustSetVerifyDate(trust: *const Trust, date: *const Date) -> i32;
    fn SecTrustSettingsCopyTrustSettings(
        cert: *const Cert,
        domain: u32,
        settings: *mut *const CFArray<CFType>,
    ) -> i32;
    fn SecTrustSetAnchorCertificates(trust: *const Trust, anchors: *const CFArray<Cert>) -> i32;
    fn SecTrustSetAnchorCertificatesOnly(trust: *const Trust, only: u8) -> i32;
    fn SecTrustSetOCSPResponse(trust: *const Trust, responses: *const CFArray<CFData>) -> i32;
    fn SecTrustGetCertificateCount(trust: *const Trust) -> isize;
    fn SecTrustGetCertificateAtIndex(trust: *const Trust, index: isize) -> *const Cert;
    fn SecTrustEvaluateWithError(trust: *const Trust, error: *mut *const CFError) -> bool;
    fn SecTrustCopyExceptions(trust: *const Trust) -> *const CFData;
    fn SecTrustSetExceptions(trust: *const Trust, exceptions: *const CFData) -> bool;
}

straumr_base::cf_objects! {
    Trust;
    Cert;
    Policy;
    Date;
}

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

fn data(bytes: &[u8]) -> Result<Retained<CFData>, PlatformError> {
    // SAFETY: CF copies the bytes from the live slice, and the result is owned.
    unsafe {
        let len = bytes.len().cast_signed();
        Retained::adopt(CFDataCreate(ALLOCATOR, bytes.as_ptr(), len))
    }
    .ok_or(PlatformError::Call {
        call: PlatformCall::CFDataCreate,
        code: None,
    })
}

fn string(text: &str) -> Result<Retained<CFString>, VerifierError> {
    // SAFETY: CF copies the UTF-8 bytes from the live slice, and the result is owned.
    unsafe {
        let len = text.len().cast_signed();
        let text = CFStringCreateWithBytes(ALLOCATOR, text.as_ptr(), len, UTF8, 0);
        Retained::adopt(text)
    }
    .ok_or_else(|| failed(PlatformCall::CFStringCreateWithBytes))
}

fn array<T>(items: &[Retained<T>]) -> Result<Retained<CFArray<T>>, VerifierError> {
    let refs: Vec<_> = items.iter().map(Retained::untyped).collect();
    // SAFETY: the array copies the reference list and retains the live
    // objects through the CoreFoundation callbacks. It is owned, and has nothing
    // but these, which are of one type.
    unsafe {
        let array = CFArrayCreate(
            ALLOCATOR,
            refs.as_ptr(),
            refs.len().cast_signed(),
            &raw const kCFTypeArrayCallBacks,
        );
        Retained::adopt(array.cast())
    }
    .ok_or_else(|| failed(PlatformCall::CFArrayCreate))
}

/// `None` if Security.framework cannot read it.
fn certificate(der: &[u8]) -> Result<Option<Retained<Cert>>, PlatformError> {
    let data = data(der)?;
    // SAFETY: data is a live CFData, and the result is owned.
    Ok(unsafe { Retained::adopt(SecCertificateCreateWithData(ALLOCATOR, data.get())) })
}

/// A certificate the caller supplied, which was read when it was handed over.
fn extra_certificate(der: &[u8]) -> Result<Retained<Cert>, PlatformError> {
    certificate(der)?.ok_or(PlatformError::Call {
        call: PlatformCall::SecCertificateCreateWithDataExtraRoot,
        code: None,
    })
}

/// The creation call returns null without an OSStatus. Drop the retained
/// object on this thread and leave trust settings to each evaluation.
pub(in crate::system) fn import(der: &[u8]) -> Result<(), PlatformError> {
    extra_certificate(der).map(drop)
}

fn settings_status(cert: &Retained<Cert>, domain: u32) -> i32 {
    let mut settings = ptr::null();
    // SAFETY: cert is a live SecCertificate and settings is writable. What is put there is owned,
    // or it is still null.
    unsafe {
        let status = SecTrustSettingsCopyTrustSettings(cert.get(), domain, &raw mut settings);
        drop(Retained::adopt(settings));
        status
    }
}

/// The names under which [`SecTrustCopyExceptions`] records what is read here.
struct Names {
    digest: Retained<CFString>,
    hostname: Retained<CFString>,
    reset_count: Retained<CFString>,
    anchor: Retained<CFString>,
}

impl Names {
    fn new() -> Result<Self, VerifierError> {
        Ok(Self {
            digest: string("SHA1Digest")?,
            hostname: string("SSLHostname")?,
            reset_count: string("ExceptionResetCount")?,
            anchor: string("AnchorTrusted")?,
        })
    }
}

/// Decode what [`SecTrustCopyExceptions`] returned. `None` if it does not have
/// the expected structure.
fn faults(exceptions: &Retained<CFData>, names: &Names) -> Option<macos_decide::Faults> {
    // SAFETY: exceptions is a live CFData, and null stands for the default
    // allocator and the results that are not wanted. Every value is checked
    // against its type before it is used as one, and those borrowed from the
    // list are read while `list` keeps them alive. A CFData's pointer is valid
    // for its length, and is not read when that is zero.
    unsafe {
        /// Borrowed from `of`, which is live.
        unsafe fn entry<T: Kind>(
            of: *const CFDictionary,
            key: &Retained<CFString>,
        ) -> Option<*const T> {
            // SAFETY: as the caller says, and what comes of it is null or as live.
            unsafe { typed(CFDictionaryGetValue(of, key.untyped())) }
        }
        let list = Retained::adopt(CFPropertyListCreateWithData(
            ALLOCATOR,
            exceptions.get(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        ))?;
        let list = list.typed::<CFArray<CFType>>()?;
        let certificates = usize::try_from(count(list.get())).ok()?;
        if certificates == 0 {
            return None;
        }
        let of = |index| typed::<CFDictionary>(item(list.get(), index));
        let leaf = of(0)?;
        Some(macos_decide::Faults {
            certificates,
            entries: usize::try_from(CFDictionaryGetCount(leaf)).ok()?,
            digest: entry::<CFData>(leaf, &names.digest).and_then(|data| {
                let length = usize::try_from(CFDataGetLength(data)).ok()?;
                let bytes = CFDataGetBytePtr(data);
                (length != 0 && !bytes.is_null())
                    .then(|| core::slice::from_raw_parts(bytes, length).to_vec())
            }),
            hostname: entry::<CFBoolean>(leaf, &names.hostname)
                .map(|value| CFBooleanGetValue(value) != 0),
            reset_count: entry::<CFNumber>(leaf, &names.reset_count).is_some(),
            anchor_untrusted: (0..count(list.get()))
                .map(of)
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .any(|one| {
                    entry::<CFBoolean>(one, &names.anchor)
                        .is_some_and(|value| CFBooleanGetValue(value) == 0)
                }),
        })
    }
}

/// Asks for the verdict on `trust`.
fn evaluate(trust: &Retained<Trust>) -> Evaluation {
    let mut error = ptr::null();
    // SAFETY: trust is a live SecTrust and error is writable. It is owned, or null.
    let (trusted, error) = unsafe {
        let trusted = SecTrustEvaluateWithError(trust.get(), &raw mut error);
        (trusted, Retained::adopt(error))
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
            if !domain.is_null() && CFEqual(domain.cast(), kCFErrorDomainOSStatus.cast()) != 0 {
                Evaluation::Not(Some(code))
            } else {
                Evaluation::OtherDomain(code)
            }
        },
    }
}

/// The exceptions that would let `trust`, just refused, pass: one for every fault
/// found.
fn exceptions(trust: &Retained<Trust>) -> Option<Retained<CFData>> {
    // SAFETY: trust is a live, evaluated SecTrust. The copy is an owned CFData,
    // or null.
    unsafe { Retained::adopt(SecTrustCopyExceptions(trust.get())) }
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
    trust: &Retained<Trust>,
    server: &Server<'_>,
) -> Result<Option<Evaluation>, VerifierError> {
    use crate::model::PkiSystemDetail;
    let names = Names::new()?;
    let skipped = |detail| {
        server.judgement().detail(detail);
        Ok(None)
    };
    let Some(exceptions) = exceptions(trust) else {
        return skipped(PkiSystemDetail::ExceptionsMissing);
    };
    let proof = match macos_decide::name_only(&exceptions, server.chain().leaf(), |blob| {
        faults(blob, &names)
    }) {
        Ok(proof) => proof,
        Err(detail) => return skipped(detail),
    };
    // SAFETY: a live SecTrust and the original data checked for its leaf.
    if !unsafe { SecTrustSetExceptions(trust.get(), proof.blob().get()) } {
        return skipped(PkiSystemDetail::ExceptionRejected);
    }
    Ok(Some(evaluate(trust)))
}

/// What macOS recorded about the path of `trust`. Asked only to make a refusal
/// more precise, so whatever fails here is no more than not knowing.
fn recorded(trust: &Retained<Trust>, server: &Server<'_>) -> Option<macos_decide::Faults> {
    let evidence = exceptions(trust).and_then(|blob| faults(&blob, &Names::new().ok()?));
    if evidence.is_none() {
        server
            .judgement()
            .detail(crate::model::PkiSystemDetail::RefinementUnavailable);
    }
    evidence
}

/// The certificates of the path of an evaluated `trust`, from the leaf up. The
/// server was accepted, so what fails here is ours.
fn evaluated(
    trust: &Retained<Trust>,
    server: &Server<'_>,
) -> Result<crate::pki::bounded::Chain, VerifierError> {
    // SAFETY: trust is a live, evaluated SecTrust. A certificate got from it is
    // borrowed and used while `trust` lives. Its data is an owned CFData, whose
    // pointer is valid for its length. A certificate is never empty.
    unsafe {
        let count = SecTrustGetCertificateCount(trust.get());
        let certificates = usize::try_from(count).unwrap_or(0);
        if certificates == 0 {
            return Err(failed(PlatformCall::SecTrustGetCertificateCount));
        }
        let mut paths = crate::pki::bounded::Builder::default();
        paths.room(certificates)?;
        let mut next = paths.begin()?;
        for index in 0..count {
            let cert =
                Borrowed::from_owner(trust, SecTrustGetCertificateAtIndex(trust.get(), index))
                    .ok_or_else(|| failed(PlatformCall::SecTrustGetCertificateAtIndex))?;
            let unread = || failed(PlatformCall::SecCertificateCopyData);
            let data = Retained::adopt(SecCertificateCopyData(cert.get())).ok_or_else(unread)?;
            let length = usize::try_from(CFDataGetLength(data.get())).map_err(|_| unread())?;
            let bytes = CFDataGetBytePtr(data.get());
            if length == 0 || bytes.is_null() {
                return Err(unread());
            }
            let der = core::slice::from_raw_parts(bytes, length);
            next.push(der, &server.sent)?;
        }
        Ok(paths.finish().single().expect("one chain"))
    }
}

pub(in crate::system) struct Verifier;

impl PathVerifier for Verifier {
    fn accepted_path<'a>(
        &self,
        server: &Server<'_>,
        extras: &'a Extras,
    ) -> Result<PlatformPath<'a>, VerifierError> {
        let sent = server.chain().as_slice();
        let leaf = server.chain().leaf();
        let time = server.time();
        let mut certs = Vec::with_capacity(sent.len());
        certs.push(certificate(leaf)?.ok_or_else(|| {
            CertificateError::new(CertificateReason::Malformed(None)).at(crate::ChainIndex(0))
        })?);
        // Servers send all sorts. What macOS cannot read cannot help.
        for index in 1..sent.len() {
            certs.extend(server.import(
                crate::ChainIndex(index),
                crate::model::ResponseRoute::Separately,
                |der| certificate(der).map_err(Into::into),
            )?);
        }
        let certs = array(&certs)?;
        // Trust settings belong to this evaluation. Retained certificate handles
        // are thread-local here, whereas the verifier is shared across threads.
        let (given, anchors): (Vec<_>, Vec<_>) = macos_decide::anchors(
            &extras.roots,
            leaf,
            time.instant(),
            |der| extra_certificate(der).map_err(Into::into),
            settings_status,
            server.judgement(),
        )?
        .into_iter()
        .unzip();
        let hostname = string(&server.name().to_string())?;
        // SAFETY: every call receives live objects of the indicated types.
        unsafe {
            let policy = Retained::adopt(SecPolicyCreateSSL(1, hostname.get()))
                .ok_or_else(|| failed(PlatformCall::SecPolicyCreateSSL))?;
            let mut trust = ptr::null();
            let status = SecTrustCreateWithCertificates(certs.get(), policy.get(), &raw mut trust);
            succeeded(PlatformCall::SecTrustCreateWithCertificates, status)?;
            let trust = Retained::adopt(trust)
                .ok_or_else(|| failed(PlatformCall::SecTrustCreateWithCertificates))?;
            let date = Retained::adopt(CFDateCreate(
                ALLOCATOR,
                time.unix_second().get() as f64 - CF_EPOCH_UNIX_SECONDS,
            ))
            .ok_or_else(|| failed(PlatformCall::CFDateCreate))?;
            succeeded(
                PlatformCall::SecTrustSetVerifyDate,
                SecTrustSetVerifyDate(trust.get(), date.get()),
            )?;
            // One response or an array of them. Which certificate each is about
            // it says itself.
            let staples = (0..sent.len())
                .filter_map(|index| server.ocsp_response(crate::OcspIndex(index)))
                .map(data)
                .collect::<Result<Vec<_>, _>>()?;
            if !staples.is_empty() {
                let staples = array(&staples)?;
                succeeded(
                    PlatformCall::SecTrustSetOCSPResponse,
                    SecTrustSetOCSPResponse(trust.get(), staples.get()),
                )?;
            }
            if !anchors.is_empty() {
                let anchors = array(&anchors)?;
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
