//! The frameworks of macOS that know about proxies. System Configuration has
//! the settings. CFNetwork fetches and runs PAC scripts, so no engine is needed.
#![allow(unsafe_code)]
use super::{
    macos::{Settings, Value},
    native_pac::{self, Outcome},
};
use crate::{
    LookupError as Error, LookupResult as Result, NativePacFailure, NativeSettingsFailure, Route,
    Target,
    pac::{Pac, Source},
    secret::SecretText,
    work::aside::{Unanswered, aside},
};
use std::{ffi::c_void, ptr};
use straumr_base::wipe::Zeroizing;

use straumr_base::cf::*;
const SINT32: isize = 3;
const SINT64: isize = 4;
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
/// Starts a script: its location or its text, and the target.
type Execute = unsafe extern "C" fn(Ref, Ref, Callback, *mut ClientContext) -> Ref;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: Ref;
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
    fn CFStringGetLength(string: Ref) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetTypeID() -> usize;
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
    fn CFDictionaryGetKeysAndValues(dictionary: Ref, keys: *mut Ref, values: *mut Ref);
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
    fn CFNetworkCopyProxiesForURL(url: Ref, settings: Ref) -> Ref;
    fn CFNetworkExecuteProxyAutoConfigurationURL(
        script: Ref,
        target: Ref,
        callback: Callback,
        context: *mut ClientContext,
    ) -> Ref;
    fn CFNetworkExecuteProxyAutoConfigurationScript(
        script: Ref,
        target: Ref,
        callback: Callback,
        context: *mut ClientContext,
    ) -> Ref;
}
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(allocator: Ref, name: Ref, callback: Ref, context: *mut c_void) -> Ref;
    fn SCDynamicStoreCopyProxies(store: Ref) -> Ref;
    fn SCError() -> i32;
}

/// One owned reference.
struct Owned(Retained<()>);
impl Owned {
    fn new(value: Ref) -> Option<Self> {
        // SAFETY: the adapter passes only Create and Copy results.
        unsafe { Retained::adopt(value).map(Self) }
    }
    fn get(&self) -> Ref {
        self.0.get()
    }
}
/// A text was not copied to Core Foundation or from it, which is no fault of the text. Most
/// likely this host is out of memory.
#[derive(Debug)]
struct NoCopy;
/// What it is to the settings. For a script it is an [`Outcome`].
fn unread(NoCopy: NoCopy) -> Error {
    Error::MacOsSettings(NativeSettingsFailure::CoreFoundationCopy)
}
fn string(text: &str) -> std::result::Result<Owned, NoCopy> {
    let len = isize::try_from(text.len()).expect("no slice is longer");
    // SAFETY: the bytes outlive the call, which copies them.
    Owned::new(unsafe { CFStringCreateWithBytes(ptr::null(), text.as_ptr(), len, UTF8, 0) })
        .ok_or(NoCopy)
}
/// None if Core Foundation made no URL of it. It does not say why.
fn url(text: &str) -> std::result::Result<Option<Owned>, NoCopy> {
    let string = string(text)?;
    // SAFETY: the string is live and a null base is allowed.
    Ok(Owned::new(unsafe {
        CFURLCreateWithString(ptr::null(), string.get(), ptr::null())
    }))
}
/// The text of a string or a URL. None for anything else. It can be a setting with a
/// login, so what is read is wiped, also where it cannot be used.
///
/// # Safety
/// `value` is null or a live Core Foundation object.
unsafe fn text(value: Ref) -> std::result::Result<Option<SecretText>, NoCopy> {
    if value.is_null() {
        return Ok(None);
    }
    // SAFETY: the object is live. The string of a URL lives as long as it.
    let string = unsafe {
        match CFGetTypeID(value) {
            id if id == CFStringGetTypeID() => value,
            id if id == CFURLGetTypeID() => CFURLGetString(value),
            _ => return Ok(None),
        }
    };
    if string.is_null() {
        return Ok(None);
    }
    // SAFETY: the string is live. Core Foundation reports an upper bound
    // in bytes.
    let (length, size) = unsafe {
        let length = CFStringGetLength(string);
        (length, CFStringGetMaximumSizeForEncoding(length, UTF8))
    };
    let mut buf = Zeroizing::new(Vec::new());
    let Ok(capacity) = usize::try_from(size) else {
        return Ok(None);
    };
    buf.try_reserve_exact(capacity).map_err(|_| NoCopy)?;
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
    let Ok(used) = usize::try_from(used) else {
        return Ok(None);
    };
    buf.truncate(used);
    // A location or an error domain is all of its text or none: a part of it
    // could be another one.
    if converted != length || buf.contains(&0) || std::str::from_utf8(&buf).is_err() {
        return Ok(None);
    }
    let text = String::from_utf8(std::mem::take(&mut *buf)).expect("checked right before");
    Ok(Some(text.into()))
}

/// Decode the usable prefix while the array is live. A host that could not be copied ends that:
/// without its proxy the next one would be used.
///
/// # Safety
/// `list` is a live CFArray of proxy dictionaries.
unsafe fn routes(list: Ref) -> std::result::Result<Result<Vec<Route>>, NoCopy> {
    use crate::pac::PacRejection;
    let copied = std::cell::Cell::new(true);
    // SAFETY: values are borrowed from `list` and used while it lives. The
    // keys and types are constants of CFNetwork.
    unsafe {
        let read = |i| {
            let entry = CFArrayGetValueAtIndex(list, i);
            let kind = CFDictionaryGetValue(entry, kCFProxyTypeKey);
            let is = |other| !kind.is_null() && CFEqual(kind, other) != 0;
            if is(kCFProxyTypeNone) {
                return Ok(Route::Direct);
            }
            let slot = if is(kCFProxyTypeHTTP) {
                crate::RouteSlot::Http
            } else if is(kCFProxyTypeHTTPS) {
                crate::RouteSlot::Https
            } else if is(kCFProxyTypeSOCKS) {
                crate::RouteSlot::Fallback
            } else {
                return Err(PacRejection::Unsupported);
            };
            let scheme = crate::Origin::MacOs.default_scheme(slot);
            let mut port = 0i32;
            let number = CFDictionaryGetValue(entry, kCFProxyPortNumberKey);
            if !number.is_null()
                && CFNumberGetValue(number, SINT32, ptr::from_mut(&mut port).cast()) == 0
            {
                return Err(PacRejection::Port);
            }
            let port = u16::try_from(port).map_err(|_| PacRejection::Port)?;
            let host =
                text(CFDictionaryGetValue(entry, kCFProxyHostNameKey)).unwrap_or_else(|NoCopy| {
                    copied.set(false);
                    None
                });
            let host = host.ok_or(PacRejection::Endpoint)?;
            crate::pac::endpoint(scheme, &host, (port != 0).then_some(port))
        };
        let answer = crate::pac::collect((0..CFArrayGetCount(list)).map_while(|i| match read(i) {
            Err(_) if !copied.get() => None,
            entry => Some(entry),
        }));
        let answer = answer.map(crate::PacAnswer::into_routes);
        // One more than there is room for is looked at, and changes nothing.
        let full = matches!(&answer, Ok(routes) if routes.len() == crate::tuning::PAC_ROUTES);
        if copied.get() || full {
            Ok(answer)
        } else {
            Err(NoCopy)
        }
    }
}

/// A source on the run loop of this thread. The loop keeps a reference of its
/// own, so letting go of this one would leave the callback in place.
struct Scheduled(Owned);
impl Scheduled {
    fn new(source: Owned) -> Self {
        // SAFETY: the source is live and the run loop is that of this thread.
        unsafe { CFRunLoopAddSource(CFRunLoopGetCurrent(), source.get(), kCFRunLoopDefaultMode) };
        Self(source)
    }
}
impl Drop for Scheduled {
    fn drop(&mut self) {
        // SAFETY: the source is live. The callback cannot run after this.
        unsafe { CFRunLoopSourceInvalidate(self.0.get()) }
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
            match text(CFErrorGetDomain(error)) {
                Ok(domain) => Outcome::Failed {
                    domain: domain.map_or_else(String::new, |text| text.to_string()),
                    code: CFErrorGetCode(error),
                },
                Err(NoCopy) => Outcome::NoCopy,
            }
        } else if list.is_null() {
            Outcome::Silent
        } else {
            routes(list).map_or(Outcome::NoCopy, Outcome::Answered)
        }
    });
}
/// Run a script on this thread, which must have no other run loop sources.
///
/// # Safety
/// `script` is what `execute` takes: a URL or a string.
unsafe fn run(
    execute: Execute,
    script: &Owned,
    target: &Owned,
    budget: &straumr_base::time::Cutoff,
) -> Outcome {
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
    // SAFETY: the script is what this function takes, as the caller says. It and
    // the target are live, and the context is copied by the call.
    let source = Owned::new(unsafe {
        execute(
            script.get(),
            target.get(),
            answered,
            ptr::from_mut(&mut context),
        )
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
        let slice = remaining.capped(straumr_host::SAMPLE);
        // SAFETY: this runs the loop of this thread, in a constant mode.
        // real-time: no other clock ends this wait, so there is a look at it in between.
        let ended = unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, slice.as_secs_f64(), 1) };
        // The source went away. Without this an answer that never comes would
        // be waited for in a busy loop.
        // SAFETY: as above.
        if ended == RUN_FINISHED && unsafe { (*info).is_none() } {
            return Outcome::Lost;
        }
    }
    drop(source);
    answer.unwrap_or(Outcome::Expired)
}

/// A value of the settings.
///
/// # Safety
/// `value` is a live Core Foundation object.
unsafe fn value(value: Ref) -> std::result::Result<Value, NoCopy> {
    // SAFETY: the object is live, and used as what its type says it is. The
    // items of an array live as long as it.
    unsafe {
        let kind = CFGetTypeID(value);
        if kind == CFNumberGetTypeID() {
            let mut n = 0i64;
            if CFNumberGetValue(value, SINT64, ptr::from_mut(&mut n).cast()) != 0 {
                return Ok(Value::Number(n));
            }
        } else if kind == CFStringGetTypeID() {
            if let Some(text) = text(value)? {
                return Ok(Value::Text(text));
            }
        } else if kind == CFArrayGetTypeID() {
            let items = (0..CFArrayGetCount(value)).map(|i| CFArrayGetValueAtIndex(value, i));
            let items: std::result::Result<_, _> = items.map(|item| text(item)).collect();
            return items.map(Value::List);
        }
    }
    Ok(Value::Other)
}

/// The top level of a dictionary with settings. An error if a key cannot be
/// read, since nobody knows what it would have said.
///
/// # Safety
/// `dictionary` is a live CFDictionary of Core Foundation objects.
unsafe fn decode(dictionary: &Owned) -> Result<Settings> {
    let unreadable = || Error::MacOsSettings(NativeSettingsFailure::Unreadable);
    // SAFETY: the dictionary is live.
    let count = unsafe { CFDictionaryGetCount(dictionary.get()) };
    let count = usize::try_from(count).map_err(|_| unreadable())?;
    let (mut keys, mut values) = (vec![ptr::null(); count], vec![ptr::null(); count]);
    // SAFETY: both have room for every entry. What is put there lives as long as
    // the dictionary, which nobody else has and which outlives this function.
    unsafe {
        CFDictionaryGetKeysAndValues(dictionary.get(), keys.as_mut_ptr(), values.as_mut_ptr());
        keys.into_iter()
            .zip(values)
            .map(|(key, entry)| {
                let key = text(key).map_err(unread)?.ok_or_else(unreadable)?;
                Ok((key.to_string(), value(entry).map_err(unread)?))
            })
            .collect()
    }
}

/// The settings as they are now, empty if there are none. This asks another
/// process and can take as long as that does.
pub(super) fn settings() -> Result<Settings> {
    let name = string("straumr-proxy").map_err(unread)?;
    // A session of its own. The one that a null store stands for is made once
    // in a process, and if that failed, every read after it finds no settings and
    // no error.
    // SAFETY: the name is live, and neither a callback nor its context is needed.
    let store = Owned::new(unsafe {
        SCDynamicStoreCreate(ptr::null(), name.get(), ptr::null(), ptr::null_mut())
    });
    // SAFETY: this reads a number that is kept for this thread.
    let status = || unsafe { SCError() };
    let store =
        store.ok_or_else(|| Error::MacOsSettings(NativeSettingsFailure::Store(status().into())))?;
    // SAFETY: the store is live.
    let proxies = unsafe { SCDynamicStoreCopyProxies(store.get()) };
    // Before any other call, which could leave a status of its own.
    let status = status();
    let settings = match Owned::new(proxies) {
        // SAFETY: this is the dictionary that was just copied.
        Some(proxies) => unsafe { decode(&proxies) }?,
        None => Settings::default(),
    };
    settings.unless_failed(status)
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
            drop(Owned::new(CFNetworkCopyProxiesForURL(
                target.get(),
                empty.get(),
            )));
        }
    }
}

/// Ask a script: the one at a location, the one that discovery finds, or a text.
pub(crate) fn evaluate(
    source: &Source,
    target: &Target,
    budget: &straumr_base::time::Cutoff,
) -> Result<Pac> {
    native_pac::judge(execute(source, target, budget)?, source)
}

/// Held by an evaluation until it is over, also when nobody waits for it any
/// more.
static EVALUATIONS: straumr_base::Capacity =
    straumr_base::Capacity::new(crate::tuning::CF_EVALUATIONS);

/// Nothing says that CFNetwork comes back to the run loop while a script runs, so
/// this happens on a thread that may be left behind. As a thread of its own it has
/// no other run loop sources either.
fn execute(
    source: &Source,
    target: &Target,
    budget: &straumr_base::time::Cutoff,
) -> Result<Outcome> {
    let (script_source, until) = (source.clone(), budget.clone());
    let (asked, origin) = (target.native_pac_url(), target.native_pac_origin());
    let asked = aside(budget, &EVALUATIONS, move |_slot| {
        let location = |location: &str| {
            url(location).map(|url| {
                url.map(|url| (CFNetworkExecuteProxyAutoConfigurationURL as Execute, url))
            })
        };
        let script = match &script_source {
            Source::Detect => location(&native_pac::discovered(&settings()?)?),
            Source::Apple(script) | Source::Location(script) => location(script),
            Source::Text(script) => string(script).map(|script| {
                let execute = CFNetworkExecuteProxyAutoConfigurationScript as Execute;
                Some((execute, script))
            }),
        };
        let Ok(script) = script else {
            return Ok(Outcome::NoCopy);
        };
        let (execute, script) =
            script.ok_or_else(|| script_source.native_failure(NativePacFailure::ScriptLocation))?;
        // The origin stands in only for what is no URL. After a copy that failed, the script would
        // be asked about another target than it should be.
        let target = url(&asked).and_then(|asked| match asked {
            Some(asked) => Ok(Some(asked)),
            None => url(&origin),
        });
        let Ok(target) = target else {
            return Ok(Outcome::NoCopy);
        };
        let target = target.ok_or(Error::Invalid(crate::InvalidInput::TargetUrl))?;
        // Reading the settings can have taken all the time.
        if until.expired() {
            return Ok(Outcome::Expired);
        }
        prepare(&target);
        // SAFETY: each function is paired above with a script of its kind.
        Ok(unsafe { run(execute, &script, &target, &until) })
    });
    match asked {
        Ok(outcome) => outcome,
        Err(Unanswered::Expired) => Ok(Outcome::Expired),
        Err(Unanswered::Worker(why)) => Err(source.native_failure(NativePacFailure::Worker(why))),
    }
}

/// These need the frameworks. What they expect of a failure is what
/// `native_pac` assumes of CFNetwork, and the messages hold what it said.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Proxy;
    use crate::{PacFailureCause, testing::serve};
    use std::{
        io::{BufRead, BufReader, Write},
        time::Duration,
    };
    use straumr_base::time::Cutoff;
    use straumr_host::SystemClock;
    use straumr_test_support::Server;

    /// What CFNetwork said, and what is made of it.
    fn ask(script: &str, target: &str, time: Duration) -> (String, Result<Pac>) {
        ask_source(&Source::Location(script.into()), target, time)
    }
    fn ask_source(source: &Source, target: &str, time: Duration) -> (String, Result<Pac>) {
        let budget = Cutoff::after(std::sync::Arc::new(SystemClock), time);
        let outcome = execute(source, &Target::parse(target).unwrap(), &budget).unwrap();
        (format!("{outcome:?}"), native_pac::judge(outcome, source))
    }
    const BUDGET: Duration = Duration::from_secs(20);

    fn serving(status: &'static str, body: &'static str) -> Server {
        serve(move |peer| {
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
            match ask(&location(&server), target, BUDGET) {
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
        names_the_proxy(ask(&location(&server), "imap://a.example:143/", BUDGET));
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
        names_the_proxy(ask(&location(&server), "http://a.example/", BUDGET));
    }

    #[test]
    fn no_way_to_a_script_is_unreachable() {
        let closed = straumr_test_support::ClosedPort::new();
        for script in [
            format!("http://{}/proxy.pac", closed.address()),
            "http://name.invalid/proxy.pac".into(),
        ] {
            let (said, answer) = ask(&script, "http://a.example/", BUDGET);
            assert!(
                matches!(answer, Ok(Pac::Unreachable(..))),
                "{script}: {said}"
            );
        }
    }

    /// Told by CFNetwork, and not by a wait that ended or never began. One
    /// test for each document, so that each one's result is seen.
    #[track_caller]
    fn is_an_error(status: &'static str, body: &'static str) {
        let server = serving(status, body);
        let (said, answer) = ask(&location(&server), "http://a.example/", BUDGET);
        let told = matches!(
            answer,
            Err(Error::PacLookup { ref cause, .. })
                if matches!(**cause, PacFailureCause::Native(NativePacFailure::CfNetwork { .. }))
        ) || matches!(answer, Err(Error::Script(_)));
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

    fn text_script(script: &str) -> Source {
        Source::Text(script.into())
    }

    /// CFNetwork takes the path from every URL, also from one without TLS, for which it is given
    /// here. A script given as text sees what one at a location does. The proxy that the script
    /// names is what it has seen, in hexadecimal. Every case is asked before any is judged, so a
    /// failure says all that this macOS shows.
    #[test]
    fn a_script_sees_the_origin_alone() {
        const SHOWS: &str = "function hex(text) {
                var out = 'x';
                for (var i = 0; i < text.length; i++) out += text.charCodeAt(i).toString(16);
                return out;
            }
            function FindProxyForURL(url, host) {
                return 'PROXY ' + hex(url) + '.' + hex(host) + '.example:1'; }";
        let server = serving("200 OK", SHOWS);
        let sources = [
            ("text", text_script(SHOWS)),
            (
                "location",
                Source::Location(location(&server).as_str().into()),
            ),
        ];
        let hex = |text: &str| -> String { text.bytes().map(|b| format!("{b:x}")).collect() };
        let budget = || Cutoff::after(std::sync::Arc::new(SystemClock), BUDGET);
        let mut wrong = Vec::new();
        for (target, url) in [
            ("http://a.example/p", "http://a.example/"),
            // No URL to Core Foundation.
            ("http://a.example/p|q", "http://a.example/"),
            ("ws://a.example/p", "http://a.example/"),
            ("http://a.example:8080/p", "http://a.example:8080/"),
            ("https://a.example/p", "https://a.example/"),
            ("wss://a.example:8443/p", "https://a.example:8443/"),
            ("imap://a.example:143/", "https://a.example:143/"),
        ] {
            let proxy = format!("http://x{}.x{}.example:1", hex(url), hex("a.example"));
            let proxy = Route::Proxy(Proxy::parse(&proxy).unwrap());
            for (kind, source) in &sources {
                let answer = evaluate(source, &Target::parse(target).unwrap(), &budget());
                let told = match &answer {
                    Ok(Pac::Routes(routes)) => format!("{routes:?}"),
                    Ok(_) => "no way to the script".into(),
                    Err(error) => format!("{error:?}"),
                };
                if !matches!(&answer, Ok(Pac::Routes(routes)) if *routes == [proxy.clone()]) {
                    wrong.push(format!(
                        "{kind}, {target}: {told}, and not {proxy:?} for {url}"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_text_script_that_fails_is_an_error() {
        for script in [
            "function FindProxyForURL(url, host) { throw 1; }",
            "<html>no script</html>",
            "var other = 1;",
        ] {
            let (said, answer) = ask_source(&text_script(script), "http://a.example/", BUDGET);
            assert!(answer.is_err(), "{script}: {said}");
        }
    }

    /// Wherever CFNetwork runs it, nobody waits for it longer than allowed.
    #[test]
    fn a_text_script_without_an_end_runs_out_of_time() {
        let script = text_script("function FindProxyForURL(url, host) { while (true) {} }");
        let time = Duration::from_millis(500);
        let (said, answer) = ask_source(&script, "http://a.example/", time);
        assert!(
            matches!(
                answer,
                Err(Error::PacLookup { cause, .. })
                    if matches!(*cause, PacFailureCause::Native(NativePacFailure::CfNetworkWait))
            ),
            "{said}"
        );
    }

    /// From the dictionary to the route, as when a VPN brings the script.
    #[test]
    fn a_script_in_the_settings_is_asked() {
        let script = crate::system::macos::tests::SCRIPT;
        assert!(!script.contains(['<', '&']), "it goes into XML as it is");
        let dictionary = property_list(&format!(
            "<key>HTTPEnable</key><integer>1</integer>\
             <key>HTTPProxy</key><string>manual.example</string>\
             <key>ProxyAutoConfigEnable</key><integer>1</integer>\
             <key>ProxyAutoConfigJavaScript</key><string>{script}</string>\
             <key>ExceptionsList</key><array><string>*.local</string></array>\
             <key>__SCOPED__</key><dict><key>en0</key><dict/></dict>"
        ))
        .unwrap();
        // SAFETY: a property list has nothing but Core Foundation objects.
        let settings = unsafe { decode(&dictionary) }.unwrap();
        crate::system::macos::tests::only_the_script_answers(&settings);
    }

    #[test]
    fn a_server_that_says_nothing_runs_out_of_time() {
        let mut held = Vec::new();
        let server = serve(move |peer| held.push(peer));
        let time = Duration::from_millis(500);
        let (said, answer) = ask(&location(&server), "http://a.example/", time);
        assert!(
            matches!(
                answer,
                Err(Error::PacLookup { cause, .. })
                    if matches!(*cause, PacFailureCause::Native(NativePacFailure::CfNetworkWait))
            ),
            "{said}"
        );
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFCopyDescription(value: Ref) -> Ref;
    }

    /// A dictionary with these entries, or why there is none.
    fn property_list(entries: &str) -> std::result::Result<Owned, String> {
        let list = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <plist version=\"1.0\"><dict>{entries}</dict></plist>"
        );
        let len = isize::try_from(list.len()).map_err(|e| e.to_string())?;
        // SAFETY: the bytes outlive the call, which copies them.
        let data = Owned::new(unsafe { CFDataCreate(ptr::null(), list.as_ptr(), len) })
            .ok_or("no data for the settings")?;
        let mut error = ptr::null();
        // SAFETY: the data is live, the format may be null, and the error is
        // written to a local.
        let list = Owned::new(unsafe {
            CFPropertyListCreateWithData(ptr::null(), data.get(), 0, ptr::null_mut(), &mut error)
        });
        // An error is ours to release.
        let error = Owned::new(error);
        list.ok_or_else(|| {
            let why = error.map(|error| description(&error));
            format!("the settings were not read: {why:?}")
        })
    }

    /// The port of the proxy for `http`. The one for `https` is the next.
    const PORT: u16 = 3128;

    /// Where CFNetwork sends a target under settings with one exception, and
    /// all that it said. The settings are only handed to the call: those of
    /// the machine are neither read nor changed.
    fn with_exception(exception: &str, target: &str, proxy: &Route) -> (&'static str, String) {
        let settings = property_list(&format!(
            "<key>HTTPEnable</key><integer>1</integer>\
             <key>HTTPProxy</key><string>proxy.test</string>\
             <key>HTTPPort</key><integer>{PORT}</integer>\
             <key>HTTPSEnable</key><integer>1</integer>\
             <key>HTTPSProxy</key><string>proxy.test</string>\
             <key>HTTPSPort</key><integer>{}</integer>\
             <key>ExceptionsList</key><array><string>{exception}</string></array>",
            PORT + 1
        ));
        let settings = match settings {
            Ok(settings) => settings,
            Err(why) => return ("unclear", why),
        };
        let Ok(Some(target)) = url(target) else {
            return ("unclear", "no URL for the target".into());
        };
        // SAFETY: the URL is live, and so is the dictionary.
        let list = Owned::new(unsafe { CFNetworkCopyProxiesForURL(target.get(), settings.get()) });
        let Some(list) = list else {
            return ("unclear", "no list of proxies".into());
        };
        // SAFETY: the list is a live array of proxy dictionaries.
        let routes = unsafe { routes(list.get()) }.unwrap();
        let way = match routes.as_deref() {
            Ok([Route::Direct]) => "direct",
            // What follows is for when the proxy cannot be reached.
            Ok([first, ..]) if first == proxy => "proxy",
            _ => "unclear",
        };
        (way, format!("{routes:?} from {}", description(&list)))
    }
    /// What Core Foundation prints for a value, on one line.
    fn description(value: &Owned) -> String {
        // SAFETY: the value is live, and the description is owned.
        let said = Owned::new(unsafe { CFCopyDescription(value.get()) });
        // SAFETY: the description is live.
        let said = said.and_then(|said| unsafe { text(said.get()) }.unwrap());
        said.map_or_else(
            || "<no description>".into(),
            |said| said.split_whitespace().collect::<Vec<_>>().join(" "),
        )
    }

    /// Which hosts a name in the `ExceptionsList` covers, `example.com` under
    /// `*.example.com` above all. Every case is asked before any is judged, so
    /// the output holds the whole answer of this macOS.
    #[test]
    fn exceptions_cover_what_cfnetwork_says() {
        let mut controls = Vec::new();
        let mut differences = Vec::new();
        for (scheme, port) in [("http", PORT), ("https", PORT + 1)] {
            let proxy = Route::Proxy(Proxy::new(crate::Scheme::Http, "proxy.test", port).unwrap());
            for exception in [
                "*.example.com",
                ".example.com",
                "example.com",
                "unrelated.test",
            ] {
                let ours = crate::Bypass::from_entries([exception], crate::Dialect::MacOs);
                for host in [
                    "example.com",
                    "a.example.com",
                    "a.b.example.com",
                    "notexample.com",
                ] {
                    let target = format!("{scheme}://{host}/");
                    let (macos, said) = with_exception(exception, &target, &proxy);
                    let straumr = if ours.matches(&Target::parse(&target).unwrap()) {
                        "direct"
                    } else {
                        "proxy"
                    };
                    let case = format!("{exception} {target}: macOS {macos}, straumr {straumr}");
                    // At once, in case the next call ends the process.
                    println!("{case}; {said}");
                    // The first two say that the settings and the exceptions
                    // take effect here, the third that a wildcard is one.
                    let known = match (exception, host) {
                        ("unrelated.test", "example.com") => Some("proxy"),
                        ("example.com", "example.com") => Some("direct"),
                        ("*.example.com", "a.example.com") => Some("direct"),
                        _ => None,
                    };
                    if known.is_some_and(|known| known != macos) {
                        controls.push(case.clone());
                    }
                    if macos != straumr {
                        differences.push(case);
                    }
                }
            }
        }
        assert!(
            controls.is_empty() && differences.is_empty(),
            "macOS has to answer otherwise for the rest to count: {controls:#?}\n\
             straumr differs from macOS: {differences:#?}\n\
             The output has every case and what CFNetwork said."
        );
    }

    /// The settings of this machine, if it has any.
    #[test]
    fn discovery_names_a_script() {
        let script = native_pac::discovered(&settings().unwrap()).unwrap();
        assert!(url(&script).unwrap().is_some());
    }
}
