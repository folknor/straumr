//! Evaluate each server chain with the current keychain trust settings.
#![allow(unsafe_code)]
use super::{Extra, macos_decide, staples};
use crate::tls::{AlertDescription, CertificateVerifier, PeerCertificates};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::{ffi::c_void, ptr};

type Ref = *const c_void;
const NULL: Ref = ptr::null();
const FAILED: AlertDescription = AlertDescription::BadCertificate;
/// macOS accepted the server and would not say which path it did that on.
const UNKNOWN_PATH: AlertDescription = AlertDescription::InternalError;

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

struct Owned(Ref);

impl Owned {
    // Only pass an owned reference from a Create call.
    fn created(value: Ref) -> Result<Self, AlertDescription> {
        if value.is_null() {
            Err(FAILED)
        } else {
            Ok(Self(value))
        }
    }

    fn data(bytes: &[u8]) -> Result<Self, AlertDescription> {
        // SAFETY: CF copies the bytes from the live slice.
        Self::created(unsafe { CFDataCreate(NULL, bytes.as_ptr(), bytes.len().cast_signed()) })
    }

    fn string(text: &str) -> Result<Self, AlertDescription> {
        // SAFETY: CF copies the UTF-8 bytes from the live slice.
        Self::created(unsafe {
            CFStringCreateWithBytes(
                NULL,
                text.as_ptr(),
                text.len().cast_signed(),
                0x0800_0100,
                0,
            )
        })
    }

    fn array(items: &[Self]) -> Result<Self, AlertDescription> {
        let refs: Vec<_> = items.iter().map(|item| item.0).collect();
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
    }
}

fn certificate(der: &[u8]) -> Result<Owned, AlertDescription> {
    let data = Owned::data(der)?;
    // SAFETY: data is a live CFData.
    Owned::created(unsafe { SecCertificateCreateWithData(NULL, data.0) })
}

fn settings_status(cert: &Owned, domain: u32) -> i32 {
    let mut settings = NULL;
    // SAFETY: cert is a live SecCertificate and settings is writable.
    let status = unsafe { SecTrustSettingsCopyTrustSettings(cert.0, domain, &raw mut settings) };
    drop(Owned::created(settings));
    status
}

/// Decode what [`SecTrustCopyExceptions`] returned. `None` if it does not have
/// the expected structure.
fn faults(exceptions: &Owned) -> Option<macos_decide::Faults> {
    let (digest, hostname, reset_count) = (
        Owned::string("SHA1Digest").ok()?,
        Owned::string("SSLHostname").ok()?,
        Owned::string("ExceptionResetCount").ok()?,
    );
    // SAFETY: exceptions is a live CFData, and NULL stands for the default
    // allocator and the results that are not wanted. Every value is checked
    // against its type before it is used as one, and those borrowed from the
    // list are read while `list` keeps them alive. A CFData's pointer is valid
    // for its length, and is not read when that is zero.
    unsafe {
        let list = Owned::created(CFPropertyListCreateWithData(
            NULL,
            exceptions.0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        ))
        .ok()?;
        if CFGetTypeID(list.0) != CFArrayGetTypeID() {
            return None;
        }
        let certificates = usize::try_from(CFArrayGetCount(list.0)).ok()?;
        if certificates == 0 {
            return None;
        }
        let leaf = CFArrayGetValueAtIndex(list.0, 0);
        if leaf.is_null() || CFGetTypeID(leaf) != CFDictionaryGetTypeID() {
            return None;
        }
        let get = |key: &Owned, kind: usize| {
            let value = CFDictionaryGetValue(leaf, key.0);
            (!value.is_null() && CFGetTypeID(value) == kind).then_some(value)
        };
        Some(macos_decide::Faults {
            certificates,
            entries: usize::try_from(CFDictionaryGetCount(leaf)).ok()?,
            digest: get(&digest, CFDataGetTypeID()).and_then(|data| {
                let length = usize::try_from(CFDataGetLength(data)).ok()?;
                let bytes = CFDataGetBytePtr(data);
                (length != 0 && !bytes.is_null())
                    .then(|| core::slice::from_raw_parts(bytes, length).to_vec())
            }),
            hostname: get(&hostname, CFBooleanGetTypeID())
                .map(|value| CFBooleanGetValue(value) != 0),
            reset_count: get(&reset_count, CFNumberGetTypeID()).is_some(),
        })
    }
}

/// Whether `trust`, just refused, is accepted once the comparison of `leaf`
/// with the name is excepted.
///
/// The hostname stays in the policy. It selects more than the comparison:
/// keychain settings for that host, denials among them, and pinned keys. A
/// second evaluation without a hostname would lose those, and could accept a
/// path the first one never described. An exception is bound to the leaf and
/// to one check, so whatever passes here passed the full policy but for that.
///
/// The exceptions macOS recorded are used unchanged or not at all: they hold
/// every fault found, and only a list with the name alone is given back.
fn passes_but_for_the_name(trust: &Owned, leaf: &[u8]) -> bool {
    // SAFETY: trust is a live, evaluated SecTrust. The copied exceptions are
    // an owned CFData, or null.
    unsafe {
        let Ok(exceptions) = Owned::created(SecTrustCopyExceptions(trust.0)) else {
            return false;
        };
        faults(&exceptions).is_some_and(|faults| macos_decide::only_the_name(&faults, leaf))
            && SecTrustSetExceptions(trust.0, exceptions.0)
            && SecTrustEvaluateWithError(trust.0, ptr::null_mut())
    }
}

/// The certificates of the path of an evaluated `trust`, from the leaf up.
fn evaluated(trust: &Owned) -> Result<Vec<Vec<u8>>, AlertDescription> {
    // SAFETY: trust is a live, evaluated SecTrust. A certificate got from it is
    // borrowed and used while `trust` lives. Its data is an owned CFData, whose
    // pointer is valid for its length. A certificate is never empty.
    unsafe {
        let count = SecTrustGetCertificateCount(trust.0);
        if count < 1 {
            return Err(UNKNOWN_PATH);
        }
        (0..count)
            .map(|index| {
                let cert = SecTrustGetCertificateAtIndex(trust.0, index);
                if cert.is_null() {
                    return Err(UNKNOWN_PATH);
                }
                let data =
                    Owned::created(SecCertificateCopyData(cert)).map_err(|_| UNKNOWN_PATH)?;
                let length = usize::try_from(CFDataGetLength(data.0)).map_err(|_| UNKNOWN_PATH)?;
                let bytes = CFDataGetBytePtr(data.0);
                if length == 0 || bytes.is_null() {
                    return Err(UNKNOWN_PATH);
                }
                Ok(core::slice::from_raw_parts(bytes, length).to_vec())
            })
            .collect()
    }
}

/// The last word on a path macOS accepts, whichever way it did.
fn unrevoked(
    trust: &Owned,
    peer: &PeerCertificates<'_>,
    time: &crate::x509::Time,
) -> Result<(), AlertDescription> {
    if staples::revoked(peer, &evaluated(trust)?, time) {
        Err(AlertDescription::CertificateRevoked)
    } else {
        Ok(())
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the constructor requires a non-null owned CF reference.
        unsafe { CFRelease(self.0) };
    }
}

pub(super) struct Verifier(pub(super) Vec<Extra>);

impl CertificateVerifier for Verifier {
    fn blocks(&self) -> bool {
        true
    }

    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), AlertDescription> {
        crate::tls::pki::check_chain_size(peer.chain.as_slice()).map_err(|_| FAILED)?;
        let name = peer
            .server_name
            .filter(|_| peer.peer_is_server)
            .ok_or(FAILED)?
            .to_string();
        let time = peer.verification_time.ok_or(FAILED)?;
        let seconds = time
            .to_unix_checked()
            // All seconds through year 9999 are exactly representable.
            .filter(|secs| *secs <= 253_402_300_799)
            .map(|secs| secs as f64)
            .ok_or(FAILED)?;
        let (leaf, intermediates) = peer.chain.as_slice().split_first().ok_or(FAILED)?;
        let mut certs = Vec::with_capacity(peer.chain.as_slice().len());
        certs.push(certificate(leaf)?);
        certs.extend(intermediates.iter().filter_map(|der| certificate(der).ok()));
        let certs = Owned::array(&certs)?;
        let anchors = macos_decide::anchors(&self.0, leaf, time, certificate, settings_status)?;
        let hostname = Owned::string(&name)?;
        // SAFETY: every call receives live objects of the indicated types.
        unsafe {
            let policy = Owned::created(SecPolicyCreateSSL(1, hostname.0))?;
            let mut trust = NULL;
            let status = SecTrustCreateWithCertificates(certs.0, policy.0, &raw mut trust);
            if status != 0 {
                return Err(FAILED);
            }
            let trust = Owned::created(trust)?;
            let date = Owned::created(CFDateCreate(NULL, seconds - 978_307_200.0))?;
            if SecTrustSetVerifyDate(trust.0, date.0) != 0 {
                return Err(FAILED);
            }
            // One response or an array of them. Which certificate each is about
            // it says itself.
            let staples = (0..peer.chain.as_slice().len())
                .filter_map(|index| peer.ocsp_response(index))
                .map(Owned::data)
                .collect::<Result<Vec<_>, _>>()?;
            if !staples.is_empty() {
                let staples = Owned::array(&staples)?;
                if SecTrustSetOCSPResponse(trust.0, staples.0) != 0 {
                    return Err(FAILED);
                }
            }
            if !anchors.is_empty() {
                let anchors = Owned::array(&anchors)?;
                if SecTrustSetAnchorCertificates(trust.0, anchors.0) != 0
                    || SecTrustSetAnchorCertificatesOnly(trust.0, 0) != 0
                {
                    return Err(FAILED);
                }
            }
            let mut error = NULL;
            let trusted = SecTrustEvaluateWithError(trust.0, &raw mut error);
            let error = Owned::created(error);
            if trusted {
                return unrevoked(&trust, peer, time);
            }
            // Security.framework reports the primary failure as an OSStatus.
            let code = error.ok().map(|error| CFErrorGetCode(error.0));
            if peer.name_exempt
                && macos_decide::names_another_host(code)
                && passes_but_for_the_name(&trust, leaf)
            {
                return unrevoked(&trust, peer, time);
            }
            Err(macos_decide::alert(code))
        }
    }
}
