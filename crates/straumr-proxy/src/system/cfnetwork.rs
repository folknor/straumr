//! CFNetwork finds and runs PAC scripts on macOS, so no engine is needed.
//!
//! Set `--cfg straumr_check_macos` to type-check this file on another host.
#![allow(unsafe_code)]
use crate::{Error, Proxy, Result, Route, Scheme, Target, pac::Pac, proxy::Vocabulary};
use std::{
    ffi::{CStr, c_char, c_void},
    ptr, thread,
};

type Ref = *const c_void;
const UTF8: u32 = 0x0800_0100;
const SINT32: isize = 3;

#[repr(C)]
struct ClientContext {
    version: isize,
    info: *mut c_void,
    retain: Ref,
    release: Ref,
    description: Ref,
}
type Callback = extern "C" fn(*mut c_void, Ref, Ref);

#[cfg_attr(target_os = "macos", link(name = "CoreFoundation", kind = "framework"))]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: Ref;
    fn CFRelease(value: Ref);
    fn CFEqual(a: Ref, b: Ref) -> u8;
    fn CFStringCreateWithBytes(
        allocator: Ref,
        bytes: *const u8,
        len: isize,
        encoding: u32,
        external: u8,
    ) -> Ref;
    fn CFStringGetCString(string: Ref, buf: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFGetTypeID(value: Ref) -> usize;
    fn CFStringGetLength(string: Ref) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetTypeID() -> usize;
    fn CFURLGetTypeID() -> usize;
    fn CFURLGetString(url: Ref) -> Ref;
    fn CFURLCreateWithString(allocator: Ref, string: Ref, base: Ref) -> Ref;
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
    fn CFNumberGetValue(number: Ref, kind: isize, out: *mut c_void) -> u8;
    fn CFRunLoopGetCurrent() -> Ref;
    fn CFRunLoopAddSource(run_loop: Ref, source: Ref, mode: Ref);
    fn CFRunLoopSourceInvalidate(source: Ref);
    fn CFRunLoopRunInMode(mode: Ref, seconds: f64, once: u8) -> i32;
}
#[cfg_attr(target_os = "macos", link(name = "CFNetwork", kind = "framework"))]
unsafe extern "C" {
    static kCFProxyTypeKey: Ref;
    static kCFProxyHostNameKey: Ref;
    static kCFProxyPortNumberKey: Ref;
    static kCFProxyAutoConfigurationURLKey: Ref;
    static kCFProxyTypeNone: Ref;
    static kCFProxyTypeHTTP: Ref;
    static kCFProxyTypeHTTPS: Ref;
    static kCFProxyTypeSOCKS: Ref;
    static kCFProxyTypeAutoConfigurationURL: Ref;
    fn CFNetworkCopySystemProxySettings() -> Ref;
    fn CFNetworkCopyProxiesForURL(url: Ref, settings: Ref) -> Ref;
    fn CFNetworkExecuteProxyAutoConfigurationURL(
        script: Ref,
        target: Ref,
        callback: Callback,
        context: *mut ClientContext,
    ) -> Ref;
}

/// One owned reference.
struct Owned(Ref);
impl Owned {
    fn new(value: Ref) -> Option<Self> {
        // Built only when owned: dropping a null one would release it.
        (!value.is_null()).then(|| Self(value))
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: this value owns one reference to a live object.
        unsafe { CFRelease(self.0) }
    }
}
fn url(text: &str) -> Option<Owned> {
    // SAFETY: the bytes outlive the call, which copies them.
    let string = Owned::new(unsafe {
        CFStringCreateWithBytes(
            ptr::null(),
            text.as_ptr(),
            isize::try_from(text.len()).ok()?,
            UTF8,
            0,
        )
    })?;
    // SAFETY: the string is live and a null base is allowed.
    Owned::new(unsafe { CFURLCreateWithString(ptr::null(), string.0, ptr::null()) })
}
/// The text of a string or a URL. None for anything else.
///
/// # Safety
/// `value` is null or a live Core Foundation object.
unsafe fn text(value: Ref) -> Option<String> {
    if value.is_null() {
        return None;
    }
    // SAFETY: the object is live. The string of a URL lives as long as it.
    let string = unsafe {
        match CFGetTypeID(value) {
            id if id == CFStringGetTypeID() => value,
            id if id == CFURLGetTypeID() => CFURLGetString(value),
            _ => return None,
        }
    };
    if string.is_null() {
        return None;
    }
    // SAFETY: the string is live. Core Foundation reports an upper bound
    // in bytes, excluding the C string terminator.
    let size = unsafe { CFStringGetMaximumSizeForEncoding(CFStringGetLength(string), UTF8) };
    let size = usize::try_from(size).ok()?.checked_add(1)?;
    let size_in_cf = isize::try_from(size).ok()?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(size).ok()?;
    buf.resize(size, 0 as c_char);
    // SAFETY: the string is live and the buffer has size_in_cf bytes.
    if unsafe { CFStringGetCString(string, buf.as_mut_ptr(), size_in_cf, UTF8) } == 0 {
        return None;
    }
    // SAFETY: success leaves a NUL-terminated string in the buffer.
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) };
    Some(s.to_str().ok()?.into())
}

enum Entry {
    Route(Route),
    /// A script to run, or nothing when its location cannot be read.
    Script(Option<String>),
    Unusable,
}
/// # Safety
/// `list` is a live CFArray of proxy dictionaries.
unsafe fn entries(list: Ref) -> Vec<Entry> {
    // SAFETY: values are borrowed from `list` and used while it lives. The
    // keys and types are constants of CFNetwork.
    unsafe {
        (0..CFArrayGetCount(list))
            .map(|i| {
                let entry = CFArrayGetValueAtIndex(list, i);
                let kind = CFDictionaryGetValue(entry, kCFProxyTypeKey);
                let is = |other| !kind.is_null() && CFEqual(kind, other) != 0;
                if is(kCFProxyTypeNone) {
                    return Entry::Route(Route::Direct);
                }
                if is(kCFProxyTypeAutoConfigurationURL) {
                    let key = kCFProxyAutoConfigurationURLKey;
                    return Entry::Script(text(CFDictionaryGetValue(entry, key)));
                }
                let word = if is(kCFProxyTypeHTTP) {
                    "http"
                } else if is(kCFProxyTypeHTTPS) {
                    "https"
                } else if is(kCFProxyTypeSOCKS) {
                    "socks"
                } else {
                    return Entry::Unusable;
                };
                let Some(scheme) = Scheme::from_vocabulary(word, Vocabulary::CfNetwork) else {
                    return Entry::Unusable;
                };
                let mut port = 0i32;
                let number = CFDictionaryGetValue(entry, kCFProxyPortNumberKey);
                if !number.is_null() {
                    CFNumberGetValue(number, SINT32, ptr::from_mut(&mut port).cast());
                }
                let port = match u16::try_from(port) {
                    Ok(0) => scheme.default_port(),
                    Ok(port) => port,
                    Err(_) => return Entry::Unusable,
                };
                text(CFDictionaryGetValue(entry, kCFProxyHostNameKey))
                    .and_then(|host| Proxy::new(scheme, &host, port).ok())
                    .map_or(Entry::Unusable, |p| Entry::Route(Route::Proxy(p)))
            })
            .collect()
    }
}

/// None until the callback has run, then no answer when the script failed.
type Answer = Option<Option<Vec<Entry>>>;
extern "C" fn answered(info: *mut c_void, list: Ref, error: Ref) {
    // SAFETY: `info` points at the Answer of `run`, which waits on this
    // thread's run loop and does not touch it while the loop runs.
    let answer = unsafe { &mut *info.cast::<Answer>() };
    *answer = Some((error.is_null() && !list.is_null()).then(|| {
        // SAFETY: the list lives for the duration of the callback.
        unsafe { entries(list) }
    }));
}
/// Run a script on this thread, which must have no other run loop sources.
fn run(script: &str, target: &str, budget: &crate::tuning::Budget) -> Option<Vec<Entry>> {
    let (script, target) = (url(script)?, url(target)?);
    let mut answer: Answer = None;
    let info = ptr::from_mut(&mut answer);
    let mut context = ClientContext {
        version: 0,
        info: info.cast(),
        retain: ptr::null(),
        release: ptr::null(),
        description: ptr::null(),
    };
    // SAFETY: both URLs are live, and the context is copied by the call.
    let source = Owned::new(unsafe {
        CFNetworkExecuteProxyAutoConfigurationURL(script.0, target.0, answered, &mut context)
    })?;
    // SAFETY: the run loop is that of this thread. `info` stays valid until
    // the source is invalidated, after which the callback cannot run.
    unsafe {
        CFRunLoopAddSource(CFRunLoopGetCurrent(), source.0, kCFRunLoopDefaultMode);
        while (*info).is_none() {
            let remaining = budget.remaining();
            if remaining.is_zero() {
                break;
            }
            CFRunLoopRunInMode(
                kCFRunLoopDefaultMode,
                remaining
                    .min(crate::tuning::CF_RUN_LOOP_SLICE)
                    .as_secs_f64(),
                1,
            );
        }
        CFRunLoopSourceInvalidate(source.0);
    }
    answer.flatten()
}

/// Let the system choose, WPAD included. CFNetwork does not say why a script
/// gave no answer, so every such case counts as unreachable.
pub(crate) fn evaluate(
    script: Option<&str>,
    target: &Target,
    budget: &crate::tuning::Budget,
) -> Result<Pac> {
    let asked = target.pac_url();
    let found = match script {
        Some(script) => vec![Entry::Script(Some(script.into()))],
        None => {
            let target = url(&asked).ok_or(Error::Invalid(crate::InvalidInput::TargetUrl))?;
            // SAFETY: both copies are owned and released when they drop.
            unsafe {
                let settings = Owned::new(CFNetworkCopySystemProxySettings());
                let settings = settings
                    .as_ref()
                    .ok_or(Error::NativePac(crate::NativePacFailure::NoSystemSettings))?;
                let list = Owned::new(CFNetworkCopyProxiesForURL(target.0, settings.0))
                    .ok_or(Error::NativePac(crate::NativePacFailure::NoCfNetworkAnswer))?;
                entries(list.0)
            }
        }
    };
    let mut routes = Vec::new();
    for entry in found {
        match entry {
            Entry::Route(route) => routes.push(Some(route)),
            Entry::Unusable => routes.push(None),
            Entry::Script(None) => {
                return Err(Error::NativePac(crate::NativePacFailure::ScriptLocation));
            }
            Entry::Script(Some(script)) => {
                let asked = asked.clone();
                let budget = budget.clone();
                let answer = thread::spawn(move || run(&script, &asked, &budget))
                    .join()
                    .map_err(|_| Error::NativePac(crate::NativePacFailure::CfNetworkPanicked))?;
                let Some(answer) = answer else {
                    return Ok(Pac::Unreachable);
                };
                routes.extend(answer.into_iter().map(|e| match e {
                    Entry::Route(route) => Some(route),
                    _ => None,
                }));
            }
        }
    }
    crate::pac::collect(routes).map(Pac::Routes)
}
