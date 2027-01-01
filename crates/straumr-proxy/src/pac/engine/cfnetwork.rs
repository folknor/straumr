//! CFNetwork fetches and runs PAC scripts, so no engine is needed.
#![allow(unsafe_code)]
use super::{
    Setup,
    native::on_a_thread,
    verdict::{Outcome, judge},
};
use crate::error::{LookupError as Error, LookupResult as Result, NativePacFailure};
use crate::pac::{Pac, PacRejection, answer};
use crate::pac_source::Source;
use crate::proxy::Route;
use crate::system::{
    core_foundation::{CFNumberGetValue, CFURL, NoCopy, SINT32, string, text, url},
    discovered_script,
};
use crate::target::Target;
use crate::work::{
    Allowance, Runner,
    aside::{Unanswered, aside},
};
use std::{ffi::c_void, ptr};
use straumr_base::cf::*;

/// The run loop has nothing left to wait for.
const RUN_FINISHED: i32 = 1;

#[repr(C)]
struct ClientContext {
    version: isize,
    info: *mut c_void,
    /// These three are functions, and not used here.
    retain: *const c_void,
    release: *const c_void,
    description: *const c_void,
}

type Callback = extern "C" fn(*mut c_void, *const CFArray<CFDictionary>, *const CFError);

straumr_base::cf_objects! {
    CFRunLoop;
    CFRunLoopSource;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const CFString;
    fn CFDictionaryCreate(
        allocator: *const CFAllocator,
        keys: *const Ref,
        values: *const Ref,
        count: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *const CFDictionary;
    fn CFRunLoopGetCurrent() -> *const CFRunLoop;
    fn CFRunLoopAddSource(
        run_loop: *const CFRunLoop,
        source: *const CFRunLoopSource,
        mode: *const CFString,
    );
    fn CFRunLoopSourceInvalidate(source: *const CFRunLoopSource);
    fn CFRunLoopRunInMode(mode: *const CFString, seconds: f64, once: u8) -> i32;
}
#[link(name = "CFNetwork", kind = "framework")]
unsafe extern "C" {
    static kCFProxyTypeKey: *const CFString;
    static kCFProxyHostNameKey: *const CFString;
    static kCFProxyPortNumberKey: *const CFString;
    static kCFProxyTypeNone: *const CFString;
    static kCFProxyTypeHTTP: *const CFString;
    static kCFProxyTypeHTTPS: *const CFString;
    static kCFProxyTypeSOCKS: *const CFString;
    fn CFNetworkCopyProxiesForURL(
        url: *const CFURL,
        settings: *const CFDictionary,
    ) -> *const CFArray<CFDictionary>;
    fn CFNetworkExecuteProxyAutoConfigurationURL(
        script: *const CFURL,
        target: *const CFURL,
        callback: Callback,
        context: *mut ClientContext,
    ) -> *const CFRunLoopSource;
    fn CFNetworkExecuteProxyAutoConfigurationScript(
        script: *const CFString,
        target: *const CFURL,
        callback: Callback,
        context: *mut ClientContext,
    ) -> *const CFRunLoopSource;
}

/// CFNetwork keeps what it does on its own account.
pub(super) struct Engine;
impl Engine {
    pub(super) fn new(_: &Setup<'_>) -> Self {
        Self
    }
    pub(super) fn retire(&self) {}

    pub(super) async fn evaluate(
        &self,
        asked: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        let source = asked.clone();
        let ask = move |target: &Target, budget: &_| evaluate(&source, target, budget);
        on_a_thread(asked.discovery(), target, runner, time, ask).await
    }
}

/// Decode the usable prefix while the array is live. A host that could not be copied ends that:
/// without its proxy the next one would be used.
///
/// # Safety
/// `list` is live, and from CFNetwork: its items are dictionaries of proxies.
unsafe fn routes(
    list: *const CFArray<CFDictionary>,
) -> std::result::Result<Result<Vec<Route>>, NoCopy> {
    let copied = std::cell::Cell::new(true);
    // SAFETY: values are borrowed from `list` and used while it lives. The
    // keys and types are constants of CFNetwork.
    unsafe {
        let read = |i| {
            let entry = item(list, i);
            let kind = CFDictionaryGetValue(entry, kCFProxyTypeKey.cast());
            let is = |other: *const CFString| !kind.is_null() && CFEqual(kind, other.cast()) != 0;
            if is(kCFProxyTypeNone) {
                return Ok(Route::Direct);
            }
            let slot = if is(kCFProxyTypeHTTP) {
                crate::routing::RouteSlot::Http
            } else if is(kCFProxyTypeHTTPS) {
                crate::routing::RouteSlot::Https
            } else if is(kCFProxyTypeSOCKS) {
                crate::routing::RouteSlot::Fallback
            } else {
                return Err(PacRejection::Unsupported);
            };
            let scheme = crate::routing::Origin::MacOs.default_scheme(slot);
            let mut port = 0i32;
            let given = CFDictionaryGetValue(entry, kCFProxyPortNumberKey.cast());
            if !given.is_null() {
                let number = typed(given).ok_or(PacRejection::Port)?;
                if CFNumberGetValue(number, SINT32, ptr::from_mut(&mut port).cast()) == 0 {
                    return Err(PacRejection::Port);
                }
            }
            let port = u16::try_from(port).map_err(|_| PacRejection::Port)?;
            let host = text(CFDictionaryGetValue(entry, kCFProxyHostNameKey.cast()))
                .unwrap_or_else(|NoCopy| {
                    copied.set(false);
                    None
                });
            let host = host.ok_or(PacRejection::Endpoint)?;
            answer::endpoint(scheme, &host, (port != 0).then_some(port))
        };
        let answer = answer::collect((0..count(list)).map_while(|i| match read(i) {
            Err(_) if !copied.get() => None,
            entry => Some(entry),
        }));
        let answer = answer.map(crate::pac::PacAnswer::into_routes);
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
struct Scheduled(Retained<CFRunLoopSource>);
impl Scheduled {
    fn new(source: Retained<CFRunLoopSource>) -> Self {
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
extern "C" fn answered(
    info: *mut c_void,
    list: *const CFArray<CFDictionary>,
    error: *const CFError,
) {
    // SAFETY: `info` points at the Answer of `run`, which waits on this
    // thread's run loop and does not touch it while the loop runs.
    let answer = unsafe { &mut *info.cast::<Answer>() };
    // SAFETY: the error and the list live for the duration of the callback,
    // and the domain as long as its error.
    *answer = Some(unsafe {
        if !error.is_null() {
            match text(CFErrorGetDomain(error).cast()) {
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
/// A script as CFNetwork takes it, which has a function for each.
enum Script {
    Location(Retained<CFURL>),
    Text(Retained<CFString>),
}
impl Script {
    /// None if CFNetwork did not begin with it.
    ///
    /// # Safety
    /// The `info` of `context` is an [`Answer`] that lives until the source is invalidated, and that
    /// nobody touches while the run loop of this thread runs.
    unsafe fn start(
        &self,
        target: &Retained<CFURL>,
        context: &mut ClientContext,
    ) -> Option<Retained<CFRunLoopSource>> {
        let (target, context) = (target.get(), ptr::from_mut(context));
        // SAFETY: the script and the target are live, and the context is copied by the call, whose
        // result is owned. The callback gets the answer, as the caller says.
        unsafe {
            Retained::adopt(match self {
                Self::Location(script) => CFNetworkExecuteProxyAutoConfigurationURL(
                    script.get(),
                    target,
                    answered,
                    context,
                ),
                Self::Text(script) => CFNetworkExecuteProxyAutoConfigurationScript(
                    script.get(),
                    target,
                    answered,
                    context,
                ),
            })
        }
    }
}

/// Run a script on this thread, which must have no other run loop sources.
fn run(script: &Script, target: &Retained<CFURL>, budget: &straumr_base::time::Cutoff) -> Outcome {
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
    // SAFETY: `info` points at `answer`, which outlives the source below and is read
    // only between two runs of the loop.
    let Some(source) = (unsafe { script.start(target, &mut context) }) else {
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

/// CFNetwork sets up what a script needs on the first call of this one. See
/// Chromium's proxy_resolver_apple.cc, which names rdar://5530166. No settings
/// go in, and what comes out is not used.
fn prepare(target: &Retained<CFURL>) {
    // SAFETY: an empty dictionary needs no keys, values or callbacks. The
    // target is live, and both objects are released when they drop.
    unsafe {
        let none = ptr::null();
        let empty = CFDictionaryCreate(ptr::null(), ptr::null(), ptr::null(), 0, none, none);
        if let Some(empty) = Retained::adopt(empty) {
            drop(Retained::adopt(CFNetworkCopyProxiesForURL(
                target.get(),
                empty.get(),
            )));
        }
    }
}

/// Ask a script: the one at a location, the one that discovery finds, or a text.
fn evaluate(source: &Source, target: &Target, budget: &straumr_base::time::Cutoff) -> Result<Pac> {
    judge(execute(source, target, budget)?, source)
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
        let location = |location: &str| url(location).map(|url| url.map(Script::Location));
        let script = match &script_source {
            Source::Detect => location(&discovered_script()?),
            Source::Apple(script) | Source::Location(script) => location(script),
            Source::Text(script) => string(script).map(|script| Some(Script::Text(script))),
        };
        let Ok(script) = script else {
            return Ok(Outcome::NoCopy);
        };
        let script =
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
        let target = target.ok_or(Error::Invalid(crate::error::InvalidInput::TargetUrl))?;
        // Reading the settings can have taken all the time.
        if until.expired() {
            return Ok(Outcome::Expired);
        }
        prepare(&target);
        Ok(run(&script, &target, &until))
    });
    match asked {
        Ok(outcome) => outcome,
        Err(Unanswered::Expired) => Ok(Outcome::Expired),
        Err(Unanswered::Worker(why)) => Err(source.native_failure(NativePacFailure::Worker(why))),
    }
}

/// These need the frameworks. What they expect of a failure is what
/// `verdict` assumes of CFNetwork, and the messages hold what it said.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Proxy;
    use crate::system::core_foundation::tests::{description, property_list};
    use crate::{PacFailureCause, testing::serve};
    use std::{
        io::{BufRead, BufReader, Write},
        time::Duration,
    };
    use straumr_base::time::Cutoff;
    use straumr_host::SystemClock;
    use straumr_test_host::Server;

    /// What CFNetwork said, and what is made of it.
    fn ask(script: &str, target: &str, time: Duration) -> (String, Result<Pac>) {
        ask_source(&Source::Location(script.into()), target, time)
    }
    fn ask_source(source: &Source, target: &str, time: Duration) -> (String, Result<Pac>) {
        let budget = Cutoff::after(std::sync::Arc::new(SystemClock), time);
        let outcome = execute(source, &Target::parse(target).unwrap(), &budget).unwrap();
        (format!("{outcome:?}"), judge(outcome, source))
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
        let closed = straumr_test_host::ClosedPort::new();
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
        // SAFETY: the URL is live, and so is the dictionary. The result is owned.
        let list = unsafe {
            let list = CFNetworkCopyProxiesForURL(target.get(), settings.get());
            Retained::adopt(list)
        };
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

    /// Which hosts a name in the `ExceptionsList` covers, `example.com` under
    /// `*.example.com` above all. Every case is asked before any is judged, so
    /// the output holds the whole answer of this macOS.
    #[test]
    #[expect(
        clippy::print_stdout,
        reason = "preserve the last CFNetwork result if the next call aborts"
    )]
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
}
