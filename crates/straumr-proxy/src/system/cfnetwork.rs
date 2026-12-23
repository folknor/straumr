//! CFNetwork fetches and runs PAC scripts on macOS, so no engine is needed.
#![allow(unsafe_code)]
use super::native_pac::{self, Outcome};
use crate::{Error, Proxy, Result, Route, Scheme, Target, pac::Pac, proxy::Vocabulary};
use std::{ffi::c_void, ptr, thread};

type Ref = *const c_void;
const UTF8: u32 = 0x0800_0100;
const SINT32: isize = 3;
/// The run loop has nothing left to wait for.
const RUN_FINISHED: i32 = 1;

#[repr(C)]
struct ClientContext {
    version: isize,
    info: *mut c_void,
    retain: Ref,
    release: Ref,
    description: Ref,
}
#[repr(C)]
struct Range {
    location: isize,
    length: isize,
}
type Callback = extern "C" fn(*mut c_void, Ref, Ref);

#[link(name = "CoreFoundation", kind = "framework")]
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
    fn CFStringGetBytes(
        string: Ref,
        range: Range,
        encoding: u32,
        loss: u8,
        external: u8,
        buf: *mut u8,
        size: isize,
        used: *mut isize,
    ) -> isize;
    fn CFGetTypeID(value: Ref) -> usize;
    fn CFStringGetLength(string: Ref) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFErrorGetDomain(error: Ref) -> Ref;
    fn CFErrorGetCode(error: Ref) -> isize;
    fn CFDictionaryCreate(
        allocator: Ref,
        keys: *const Ref,
        values: *const Ref,
        count: isize,
        key_callbacks: Ref,
        value_callbacks: Ref,
    ) -> Ref;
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
#[link(name = "CFNetwork", kind = "framework")]
unsafe extern "C" {
    static kCFProxyTypeKey: Ref;
    static kCFProxyHostNameKey: Ref;
    static kCFProxyPortNumberKey: Ref;
    static kCFProxyTypeNone: Ref;
    static kCFProxyTypeHTTP: Ref;
    static kCFProxyTypeHTTPS: Ref;
    static kCFProxyTypeSOCKS: Ref;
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
fn string(text: &str) -> Option<Owned> {
    let len = isize::try_from(text.len()).ok()?;
    // SAFETY: the bytes outlive the call, which copies them.
    Owned::new(unsafe { CFStringCreateWithBytes(ptr::null(), text.as_ptr(), len, UTF8, 0) })
}
fn url(text: &str) -> Option<Owned> {
    let string = string(text)?;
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
    // in bytes.
    let (length, size) = unsafe {
        let length = CFStringGetLength(string);
        (length, CFStringGetMaximumSizeForEncoding(length, UTF8))
    };
    let mut buf = Vec::new();
    let capacity = usize::try_from(size).ok()?;
    buf.try_reserve_exact(capacity).ok()?;
    buf.resize(capacity, 0u8);
    let all = Range {
        location: 0,
        length,
    };
    let mut used = 0isize;
    // SAFETY: the range is that of the live string, and the buffer has `size`
    // bytes.
    let converted =
        unsafe { CFStringGetBytes(string, all, UTF8, 0, 0, buf.as_mut_ptr(), size, &mut used) };
    buf.truncate(usize::try_from(used).ok()?);
    // A location or an error domain is all of its text or none: a part of it
    // could be another one.
    (converted == length && !buf.contains(&0))
        .then(|| String::from_utf8(buf).ok())
        .flatten()
}

/// The routes of an answer. None is an entry that cannot be used.
///
/// # Safety
/// `list` is a live CFArray of proxy dictionaries.
unsafe fn routes(list: Ref) -> Vec<Option<Route>> {
    // SAFETY: values are borrowed from `list` and used while it lives. The
    // keys and types are constants of CFNetwork.
    unsafe {
        (0..CFArrayGetCount(list))
            .map(|i| {
                let entry = CFArrayGetValueAtIndex(list, i);
                let kind = CFDictionaryGetValue(entry, kCFProxyTypeKey);
                let is = |other| !kind.is_null() && CFEqual(kind, other) != 0;
                if is(kCFProxyTypeNone) {
                    return Some(Route::Direct);
                }
                let word = if is(kCFProxyTypeHTTP) {
                    "http"
                } else if is(kCFProxyTypeHTTPS) {
                    "https"
                } else if is(kCFProxyTypeSOCKS) {
                    "socks"
                } else {
                    return None;
                };
                let scheme = Scheme::from_vocabulary(word, Vocabulary::CfNetwork)?;
                let mut port = 0i32;
                let number = CFDictionaryGetValue(entry, kCFProxyPortNumberKey);
                if !number.is_null()
                    && CFNumberGetValue(number, SINT32, ptr::from_mut(&mut port).cast()) == 0
                {
                    return None;
                }
                let port = match u16::try_from(port).ok()? {
                    0 => scheme.default_port(),
                    port => port,
                };
                let host = text(CFDictionaryGetValue(entry, kCFProxyHostNameKey))?;
                Proxy::new(scheme, &host, port).ok().map(Route::Proxy)
            })
            .collect()
    }
}

/// A source on the run loop of this thread. The loop keeps a reference of its
/// own, so letting go of this one would leave the callback in place.
struct Scheduled(Owned);
impl Scheduled {
    fn new(source: Owned) -> Self {
        // SAFETY: the source is live and the run loop is that of this thread.
        unsafe { CFRunLoopAddSource(CFRunLoopGetCurrent(), source.0, kCFRunLoopDefaultMode) };
        Self(source)
    }
}
impl Drop for Scheduled {
    fn drop(&mut self) {
        // SAFETY: the source is live. The callback cannot run after this.
        unsafe { CFRunLoopSourceInvalidate(self.0.0) }
    }
}

/// None until the callback has run.
type Answer = Option<Outcome>;
extern "C" fn answered(info: *mut c_void, list: Ref, error: Ref) {
    // SAFETY: `info` points at the Answer of `run`, which waits on this
    // thread's run loop and does not touch it while the loop runs.
    let answer = unsafe { &mut *info.cast::<Answer>() };
    // SAFETY: the error and the list live for the duration of the callback,
    // and the domain as long as its error.
    *answer = Some(unsafe {
        if !error.is_null() {
            Outcome::Failed {
                domain: text(CFErrorGetDomain(error)).unwrap_or_default(),
                code: CFErrorGetCode(error),
            }
        } else if list.is_null() {
            Outcome::Silent
        } else {
            Outcome::Answered(routes(list))
        }
    });
}
/// Run a script on this thread, which must have no other run loop sources.
fn run(script: &Owned, target: &Owned, budget: &straumr_http::Cutoff) -> Outcome {
    if budget.expired() {
        return Outcome::Expired;
    }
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
    });
    let Some(source) = source else {
        return Outcome::Silent;
    };
    // Dropped before `answer`, which the callback writes to, also when the
    // clock of the application panics.
    let source = Scheduled::new(source);
    // SAFETY: `info` points at `answer`, which nothing else touches as long as
    // the source is scheduled.
    while unsafe { (*info).is_none() } {
        let remaining = budget.left();
        if remaining.is_zero() {
            break;
        }
        let slice = remaining.min(crate::tuning::CF_RUN_LOOP_SLICE);
        // SAFETY: this runs the loop of this thread, in a constant mode.
        let ended = unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, slice.as_secs_f64(), 1) };
        // The source went away. Without this an answer that never comes would
        // be waited for in a busy loop.
        // SAFETY: as above.
        if ended == RUN_FINISHED && unsafe { (*info).is_none() } {
            return Outcome::Silent;
        }
    }
    drop(source);
    answer.unwrap_or(Outcome::Expired)
}

/// The script that discovery finds here, from the settings as they are now.
fn discovered() -> Result<String> {
    // SAFETY: the copy is owned and released when it drops.
    let settings = Owned::new(unsafe { CFNetworkCopySystemProxySettings() })
        .ok_or(Error::NativePac(crate::NativePacFailure::NoSystemSettings))?;
    let value = |key: &str| {
        let key = string(key)?;
        // SAFETY: the dictionary and the key are live. The value lives as
        // long as the dictionary, which outlives every use below.
        let value = unsafe { CFDictionaryGetValue(settings.0, key.0) };
        (!value.is_null()).then_some(value)
    };
    let on = |key: &str| {
        value(key).is_some_and(|number| {
            let mut n = 0i32;
            // SAFETY: the value is live, and read as a number only if it is.
            unsafe {
                CFGetTypeID(number) == CFNumberGetTypeID()
                    && CFNumberGetValue(number, SINT32, ptr::from_mut(&mut n).cast()) != 0
            }
            .then_some(n)
            .is_some_and(|n| n != 0)
        })
    };
    // SAFETY: the value is live.
    let location = value("ProxyAutoConfigURLString").map(|value| unsafe { text(value) });
    native_pac::discovered(
        on("ProxyAutoDiscoveryEnable"),
        on("ProxyAutoConfigEnable"),
        location,
    )
}

/// CFNetwork sets up what a script needs on the first call of this one. See
/// Chromium's proxy_resolver_apple.cc, which names rdar://5530166. No settings
/// go in, and what comes out is not used.
fn prepare(target: &Owned) {
    // SAFETY: an empty dictionary needs no keys, values or callbacks. The
    // target is live, and both objects are released when they drop.
    unsafe {
        let none = ptr::null();
        let empty = CFDictionaryCreate(none, ptr::null(), ptr::null(), 0, none, none);
        if let Some(empty) = Owned::new(empty) {
            drop(Owned::new(CFNetworkCopyProxiesForURL(target.0, empty.0)));
        }
    }
}

/// Ask the script at a location, or the one that discovery finds.
pub(crate) fn evaluate(
    script: Option<&str>,
    target: &Target,
    budget: &straumr_http::Cutoff,
) -> Result<Pac> {
    let script = match script {
        Some(script) => script.into(),
        None => discovered()?,
    };
    native_pac::judge(execute(script, target, budget)?)
}

fn execute(script: String, target: &Target, budget: &straumr_http::Cutoff) -> Result<Outcome> {
    let asked = target.native_pac_url();
    let budget = budget.clone();
    // A thread of its own has no other run loop sources.
    let asker = thread::Builder::new().spawn(move || {
        let script =
            url(&script).ok_or(Error::NativePac(crate::NativePacFailure::ScriptLocation))?;
        let target = url(&asked).ok_or(Error::Invalid(crate::InvalidInput::TargetUrl))?;
        prepare(&target);
        Ok(run(&script, &target, &budget))
    });
    let asker = asker.map_err(|_| Error::NativePac(crate::NativePacFailure::CfNetworkThread))?;
    asker
        .join()
        .map_err(|_| Error::NativePac(crate::NativePacFailure::CfNetworkPanicked))?
}

/// These need the frameworks. What they expect of a failure is what
/// `native_pac` assumes of CFNetwork, and the messages hold what it said.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NativePacFailure, testing::Server};
    use std::{
        io::{BufRead, BufReader, Write},
        time::Duration,
    };
    use straumr_http::{Cutoff, SystemClock};

    /// What CFNetwork said, and what is made of it.
    fn ask(script: &str, target: &str, time: Duration) -> (String, Result<Pac>) {
        let budget = Cutoff::after(std::sync::Arc::new(SystemClock), time);
        let outcome = execute(script.into(), &Target::parse(target).unwrap(), &budget).unwrap();
        (format!("{outcome:?}"), native_pac::judge(outcome))
    }
    const LONG: Duration = Duration::from_secs(20);

    fn serving(status: &'static str, body: &'static str) -> Server {
        Server::new(move |peer| {
            let mut peer = BufReader::new(peer);
            let head = (&mut peer).lines().map_while(std::result::Result::ok);
            if head.take_while(|line| !line.is_empty()).count() == 0 {
                return;
            }
            drop(write!(
                peer.get_mut(),
                "HTTP/1.1 {status}\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ));
        })
    }
    fn location(server: &Server) -> String {
        format!("http://{}/proxy.pac", server.address())
    }

    #[test]
    fn a_script_is_asked() {
        let body = "function FindProxyForURL(url, host) {
            return url.substring(0, 5) == 'http:' ? 'PROXY pac.example:3128' : 'DIRECT'; }";
        let server = serving("200 OK", body);
        for target in ["http://a.example/", "ws://a.example/"] {
            match ask(&location(&server), target, LONG) {
                (_, Ok(Pac::Routes(routes))) => assert_eq!(
                    routes,
                    [Route::Proxy(
                        Proxy::parse("http://pac.example:3128").unwrap()
                    )],
                    "{target}"
                ),
                other => panic!("{target}: {other:?}"),
            }
        }
    }

    /// Expects the one proxy that the scripts here name.
    #[track_caller]
    fn names_the_proxy((said, answer): (String, Result<Pac>)) {
        let proxy = Route::Proxy(Proxy::parse("http://pac.example:3128").unwrap());
        assert!(
            matches!(&answer, Ok(Pac::Routes(routes)) if *routes == [proxy]),
            "{said}"
        );
    }

    /// A target need not be a web page. The script sees one all the same.
    #[test]
    fn a_script_is_asked_about_other_schemes() {
        let server = serving(
            "200 OK",
            "function FindProxyForURL(url, host) {
                return url == 'https://a.example:143/' && host == 'a.example'
                    ? 'PROXY pac.example:3128' : 'PROXY other.example:1'; }",
        );
        names_the_proxy(ask(&location(&server), "imap://a.example:143/", LONG));
    }

    /// CFNetwork goes on after a script has thrown, and the function is there:
    /// a declaration counts before the first statement runs. Nothing says
    /// here that the script threw.
    #[test]
    fn a_function_declared_by_a_script_that_throws_is_asked() {
        let server = serving(
            "200 OK",
            "throw 1; function FindProxyForURL(url, host) {
                return host == 'a.example' ? 'PROXY pac.example:3128' : 'DIRECT'; }",
        );
        names_the_proxy(ask(&location(&server), "http://a.example/", LONG));
    }

    #[test]
    fn no_way_to_a_script_is_unreachable() {
        let closed = straumr_test_support::ClosedPort::new();
        for script in [
            format!("http://{}/proxy.pac", closed.address()),
            "http://name.invalid/proxy.pac".into(),
        ] {
            let (said, answer) = ask(&script, "http://a.example/", LONG);
            assert!(matches!(answer, Ok(Pac::Unreachable)), "{script}: {said}");
        }
    }

    /// Told by CFNetwork, and not by a wait that ended or never began. One
    /// test for each document, so that each one's result is seen.
    #[track_caller]
    fn is_an_error(status: &'static str, body: &'static str) {
        let server = serving(status, body);
        let (said, answer) = ask(&location(&server), "http://a.example/", LONG);
        let told = matches!(
            answer,
            Err(Error::NativePac(NativePacFailure::CfNetwork { .. }) | Error::Script(_))
        );
        assert!(told, "{said}");
    }

    #[test]
    fn a_function_that_throws_is_an_error() {
        is_an_error("200 OK", "function FindProxyForURL(url, host) { throw 1; }");
    }

    #[test]
    fn a_script_that_never_gets_to_its_function_is_an_error() {
        is_an_error(
            "200 OK",
            "throw 1; var FindProxyForURL = function (url, host) { return 'DIRECT'; };",
        );
    }

    #[test]
    fn a_page_is_an_error() {
        is_an_error("200 OK", "<html>no script</html>");
    }

    /// Whatever comes with it: the script would work.
    #[test]
    fn a_status_that_refuses_is_an_error() {
        is_an_error(
            "404 Not Found",
            "function FindProxyForURL(url, host) { return 'PROXY pac.example:3128'; }",
        );
    }

    #[test]
    fn a_server_that_says_nothing_runs_out_of_time() {
        let mut held = Vec::new();
        let server = Server::new(move |peer| held.push(peer));
        let time = Duration::from_millis(500);
        let (said, answer) = ask(&location(&server), "http://a.example/", time);
        assert!(
            matches!(
                answer,
                Err(Error::NativePac(NativePacFailure::CfNetworkWait))
            ),
            "{said}"
        );
    }

    /// A machine can have no settings at all.
    #[test]
    fn discovery_names_a_script() {
        match discovered() {
            Ok(script) => assert!(url(&script).is_some(), "{script}"),
            Err(Error::NativePac(NativePacFailure::NoSystemSettings)) => {}
            Err(error) => panic!("{error:?}"),
        }
    }
}
