//! WinHTTP reads the Internet Options of the user, finds and fetches PAC
//! scripts and runs them, so no engine is needed here.
#![allow(unsafe_code)]
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct CallbackId(usize);

use super::{
    SystemSettings, wide,
    wininet::{self, InternetOptions},
};
use crate::locks::WinHttpLock;
use crate::{
    LookupError as Error, LookupResult as Result, Route, Scheme, Target,
    pac::{Pac, WinSource as Source},
    secret::SecretText,
};
use std::{collections::HashMap, ffi::c_void, ptr};
use straumr_base::RankedGuard;
use straumr_base::wipe::Zeroize;
use windows_sys::Win32::{
    Foundation::{GetLastError, GlobalFree},
    Networking::WinHttp::*,
};

/// How many units a string has before its NUL.
///
/// # Safety
/// `p` points at a NUL-terminated string.
unsafe fn units(p: *const u16) -> usize {
    let mut n = 0;
    // SAFETY: the string is readable up to its NUL.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}
/// Copy a string that stays with its owner. It can have a login in it.
///
/// # Safety
/// `p` is null or points at a NUL-terminated string.
unsafe fn copy(p: *const u16) -> Result<Option<SecretText>> {
    if p.is_null() {
        return Ok(None);
    }
    // SAFETY: the string is readable up to its NUL.
    let units = unsafe { std::slice::from_raw_parts(p, units(p)) };
    wininet::decoded(units).map(Some)
}
/// Copy, wipe and free a string that WinHTTP allocated.
///
/// # Safety
/// As for `copy`, and a non-null `p` is a `GlobalAlloc` block the caller owns.
unsafe fn take(p: *mut u16) -> Result<Option<SecretText>> {
    // SAFETY: as the caller promises.
    let text = unsafe { copy(p) };
    if !p.is_null() {
        // SAFETY: the caller owns the block and gives it up here. Its string is
        // writable up to its NUL, and nothing else refers to it.
        unsafe {
            std::slice::from_raw_parts_mut(p, units(p)).zeroize();
            GlobalFree(p.cast());
        }
    }
    text
}

pub(super) fn read() -> Result<Option<SystemSettings>> {
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    let mut config = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG {
        fAutoDetect: 0,
        lpszAutoConfigUrl: ptr::null_mut(),
        lpszProxy: ptr::null_mut(),
        lpszProxyBypass: ptr::null_mut(),
    };
    // SAFETY: `config` is valid for writes during the call.
    if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut config) } == 0 {
        // SAFETY: reads the error the call above left on this thread.
        return match unsafe { GetLastError() } {
            // The current account may lack settings. Service accounts that
            // do have them go through the same query as any other account.
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(Error::WinHttpSettings(crate::NativeSettingsFailure::Store(
                code.into(),
            ))),
        };
    }
    // SAFETY: success hands over three strings, each possibly null.
    let (pac_url, proxy, bypass) = unsafe {
        (
            take(config.lpszAutoConfigUrl),
            take(config.lpszProxy),
            take(config.lpszProxyBypass),
        )
    };
    Ok(Some(wininet::settings(&InternetOptions {
        auto_detect: config.fAutoDetect != 0,
        pac_url: pac_url?,
        proxy: proxy?,
        bypass: bypass?,
    })))
}

/// Closed when dropped.
struct Handle(*mut c_void);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed only here.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// Lookups that wait for their callback. WinHTTP gets a number and not a
/// pointer, so a callback that comes late finds nothing and touches nothing.
#[derive(Default)]
struct Waiting {
    last: usize,
    // A delivered callback leaves its number reserved until the wait ends.
    senders: Option<HashMap<CallbackId, Option<async_channel::Sender<u32>>>>,
}
impl Waiting {
    fn insert(&mut self, sender: async_channel::Sender<u32>) -> CallbackId {
        let senders = self.senders.get_or_insert_default();
        loop {
            self.last = self.last.wrapping_add(1).max(1);
            if let std::collections::hash_map::Entry::Vacant(entry) =
                senders.entry(CallbackId(self.last))
            {
                entry.insert(Some(sender));
                return CallbackId(self.last);
            }
        }
    }
}
static WAITING: WinHttpLock<Waiting> = WinHttpLock::new(Waiting {
    last: 0,
    senders: None,
});
fn waiting() -> RankedGuard<'static, Waiting> {
    WAITING.lock()
}
/// A wait can also end by a panic in the caller's clock. Closing the
/// resolver does not guarantee a callback to remove the sender.
struct Registration(CallbackId);
impl Drop for Registration {
    fn drop(&mut self) {
        // Dropping a sender can wake, so release the lock first.
        let late = waiting().senders.as_mut().and_then(|s| s.remove(&self.0));
        drop(late);
    }
}

/// WinHTTP calls this on a thread of its own with 0 or an error code.
///
/// # Safety
/// For a failed request `info` points at a `WINHTTP_ASYNC_RESULT`.
unsafe extern "system" fn completed(
    _: *mut c_void,
    id: usize,
    status: u32,
    info: *mut c_void,
    _: u32,
) {
    let code = match status {
        WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE => 0,
        WINHTTP_CALLBACK_STATUS_REQUEST_ERROR if !info.is_null() => {
            // SAFETY: this is what the status says it is, for this call.
            unsafe { (*info.cast::<WINHTTP_ASYNC_RESULT>()).dwError }
        }
        _ => return,
    };
    let sender = waiting()
        .senders
        .as_mut()
        .and_then(|s| s.get_mut(&CallbackId(id)))
        .and_then(Option::take);
    if let Some(sender) = sender {
        let _delivered = sender.try_send(code);
    }
}

/// An asynchronous session. WinHTTP keeps its PAC cache there, and another session is the way
/// to be rid of that. The service that it can share with the whole machine looks again by itself
/// when the address of the machine changes. `WinHttpResetAutoProxy` would reset that for everybody,
/// and does nothing when it is called twice in half a minute, so it is not used.
pub(crate) struct Session {
    handle: Handle,
}
// SAFETY: WinHTTP allows a session handle to be used from any thread, and by
// several at once.
unsafe impl Send for Session {}
// SAFETY: as above.
unsafe impl Sync for Session {}
fn failed(source: &Source, code: u32) -> Result<Pac> {
    if source.passed_over(code) {
        Ok(Pac::Unreachable(
            crate::PacUnreachable::WinHttp(code),
            Default::default(),
        ))
    } else {
        Err(source.native_failure(crate::NativePacFailure::WinHttp(code)))
    }
}

fn start_error(source: &Source) -> Error {
    // SAFETY: called immediately after a failed WinHTTP call on this thread.
    let code = unsafe { GetLastError() };
    source.native_failure(crate::NativePacFailure::WinHttpStart(code))
}

impl Session {
    pub fn new(timeout: straumr_base::time::Timeout, source: &Source) -> Result<Self> {
        let agent = wide("straumr-proxy");
        // SAFETY: `agent` outlives the call and the null pointers are what
        // this access type asks for.
        let handle = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                ptr::null(),
                ptr::null(),
                WINHTTP_FLAG_ASYNC,
            )
        };
        if handle.is_null() {
            return Err(start_error(source));
        }
        let handle = Handle(handle);
        // Zero is no limit to WinHTTP, so it stands for one that is off and
        // never for one that is short.
        let ms = match timeout {
            straumr_base::time::Timeout::Off => 0,
            straumr_base::time::Timeout::After(timeout) => {
                let ms = timeout.as_nanos().div_ceil(1_000_000).max(1);
                i32::try_from(ms).unwrap_or(i32::MAX)
            }
        };
        // SAFETY: the handle is open.
        if unsafe { WinHttpSetTimeouts(handle.0, ms, ms, ms, ms) } == 0 {
            return Err(start_error(source));
        }
        Ok(Self { handle })
    }
    /// With `auto_logon` the script may be fetched with the identity of the
    /// user, and WinHTTP stops caching it.
    pub fn evaluate(
        &self,
        source: &Source,
        target: &Target,
        auto_logon: bool,
        budget: &straumr_base::time::Cutoff,
    ) -> Result<Pac> {
        let url = match source {
            Source::Location(url) => Some(straumr_base::wipe::Zeroizing::new(wide(url))),
            Source::Detect => None,
        };
        let mut options = WINHTTP_AUTOPROXY_OPTIONS {
            dwFlags: WINHTTP_AUTOPROXY_AUTO_DETECT,
            dwAutoDetectFlags: WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A,
            lpszAutoConfigUrl: ptr::null(),
            lpvReserved: ptr::null_mut(),
            dwReserved: 0,
            fAutoLogonIfChallenged: auto_logon.into(),
        };
        if let Some(url) = &url {
            options.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
            options.dwAutoDetectFlags = 0;
            options.lpszAutoConfigUrl = url.as_ptr();
        }
        let mut resolver = ptr::null_mut();
        // SAFETY: the session is open and `resolver` is valid for writes.
        let code = unsafe { WinHttpCreateProxyResolver(self.handle.0, &mut resolver) };
        // It has been told neither the script nor the target yet.
        if code != 0 || resolver.is_null() {
            return Err(source.native_failure(crate::NativePacFailure::WinHttpStart(code)));
        }
        let resolver = Handle(resolver);
        let flags =
            WINHTTP_CALLBACK_FLAG_GETPROXYFORURL_COMPLETE | WINHTTP_CALLBACK_FLAG_REQUEST_ERROR;
        // SAFETY: the resolver is open and the callback is a static function.
        let old = unsafe { WinHttpSetStatusCallback(resolver.0, Some(completed), flags, 0) };
        // WINHTTP_INVALID_STATUS_CALLBACK is -1. Without the callback the
        // lookup would look like a server that cannot be reached.
        if old.is_some_and(|f| f as usize == usize::MAX) {
            return Err(start_error(source));
        }

        let (tx, rx) = async_channel::bounded(1);
        let registration = Registration(waiting().insert(tx));
        let id = registration.0.0;
        let asked = wide(&target.native_pac_url());
        // SAFETY: the resolver is open. WinHTTP copies the URL and options,
        // and both outlive this function's wait in any case.
        let code = unsafe { WinHttpGetProxyForUrlEx(resolver.0, asked.as_ptr(), &options, id) };
        const ERROR_IO_PENDING: u32 = 997;
        let answer = match code {
            0 | ERROR_IO_PENDING => crate::answer::answer(budget, &rx),
            code => Ok(code),
        };
        drop(registration);
        match answer {
            Err(crate::answer::NoAnswer::Expired) => {
                return Err(source.native_failure(crate::NativePacFailure::WinHttpWait));
            }
            Err(crate::answer::NoAnswer::Gone) => {
                return Err(source.native_failure(crate::NativePacFailure::WinHttpCallbackLost));
            }
            Ok(0) => {}
            Ok(code) => return failed(source, code),
        }

        let mut result = WINHTTP_PROXY_RESULT {
            cEntries: 0,
            pEntries: ptr::null_mut(),
        };
        // SAFETY: the lookup on this resolver is complete.
        let code = unsafe { WinHttpGetProxyResult(resolver.0, &mut result) };
        if code != 0 {
            return Err(source.native_failure(crate::NativePacFailure::WinHttp(code)));
        }
        let entries = (0..result.cEntries as usize)
            // SAFETY: the array holds that many entries until it is freed.
            .map(|i| unsafe { route(&*result.pEntries.add(i)) });
        let routes = crate::pac::collect(entries).map(crate::PacAnswer::into_routes);
        // SAFETY: the result came from WinHttpGetProxyResult and is freed once.
        unsafe { WinHttpFreeProxyResult(&mut result) };
        routes.map(Pac::Routes)
    }
}
/// # Safety
/// The entry belongs to a result that has not been freed.
unsafe fn route(entry: &WINHTTP_PROXY_RESULT_ENTRY) -> crate::pac::Entry {
    use crate::PacRejection;
    if entry.fProxy == 0 {
        return Ok(Route::Direct);
    }
    let scheme = Scheme::from_winhttp(entry.ProxyScheme).ok_or(PacRejection::Unsupported)?;
    // SAFETY: the string belongs to the result.
    let host = unsafe { copy(entry.pwszProxy) }
        .ok()
        .flatten()
        .ok_or(PacRejection::Endpoint)?;
    let port = entry.ProxyPort;
    crate::pac::endpoint(scheme, &host, (port != 0).then_some(port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NativePacFailure, PacFailureCause};

    #[test]
    fn an_empty_search_and_connection_failures_permit_fallback() {
        let named = || Source::Location("http://w.test/p".into());
        for (source, code) in [
            (named(), ERROR_WINHTTP_AUTODETECTION_FAILED),
            (named(), ERROR_WINHTTP_NAME_NOT_RESOLVED),
            (Source::Detect, ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT),
            (Source::Detect, ERROR_WINHTTP_NAME_NOT_RESOLVED),
            (Source::Detect, ERROR_WINHTTP_TIMEOUT),
        ] {
            assert!(
                matches!(failed(&source, code), Err(Error::PacLookup { cause, .. }) if matches!(*cause, PacFailureCause::Native(NativePacFailure::WinHttp(c)) if c == code))
            );
        }
        for (source, code) in [
            (Source::Detect, ERROR_WINHTTP_AUTODETECTION_FAILED),
            (Source::Detect, ERROR_WINHTTP_CANNOT_CONNECT),
            (named(), ERROR_WINHTTP_CONNECTION_ERROR),
        ] {
            assert!(
                matches!(failed(&source, code), Ok(Pac::Unreachable(crate::PacUnreachable::WinHttp(c), _)) if c == code)
            );
        }
    }

    #[test]
    fn an_abandoned_wait_releases_its_sender() {
        let (tx, rx) = async_channel::bounded(1);
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _registration = Registration(waiting().insert(tx));
            panic!("clock stopped");
        }));
        assert!(stopped.is_err());
        assert!(rx.is_closed());
    }

    #[test]
    fn callback_numbers_skip_live_waits_on_wrap() {
        let mut pending = Waiting::default();
        let (first, rx) = async_channel::bounded(1);
        let id = pending.insert(first);
        pending.last = usize::MAX;
        let (next, _rx) = async_channel::bounded(1);
        let other = pending.insert(next);
        assert_ne!(other.0, 0);
        assert_ne!(other, id);
        assert!(!rx.is_closed());
    }

    #[test]
    fn a_script_location_is_never_cut_at_a_nul() {
        let resolver = crate::Resolver::pac_url("http://127.0.0.1:1/pac\0other");
        let target = Target::parse("https://www.example/").unwrap();
        assert!(matches!(
            resolver.lookup(&target),
            Err(Error::PacLookup { cause, .. })
                if matches!(*cause, PacFailureCause::Native(NativePacFailure::ScriptLocation))
        ));
    }
}
