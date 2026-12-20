//! PAC scripts on the Boa engine. Each script has its own thread, so one that
//! does not finish is left behind and its caller goes on.
use super::{Pac, Source, parse_pac_result, wpad};
use crate::{
    Error, Resolver, Result, Target,
    bypass::{contains, glob},
};
use boa_engine::{
    Context, JsArgs, JsError, JsResult, JsString, JsValue, NativeFunction, Source as Code,
    js_string, object::builtins::JsFunction,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::{Duration, Instant},
};

/// The date and time functions, which follow Chromium.
const PRELUDE: &str = include_str!("prelude.js");
const MAX_SCRIPT: usize = 1 << 20;
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

struct Question {
    url: String,
    host: String,
    reply: Sender<Result<String>>,
}
enum Worker {
    Running(Sender<Question>),
    /// Refused until then, so that a looping script costs one thread.
    Stuck(Instant),
}

/// A loaded script. Calls run one at a time.
///
/// Loops, recursion and the time of each call are bounded. Memory is not:
/// Boa offers no limit, so a hostile script can exhaust it.
pub struct PacScript {
    text: Arc<str>,
    timeout: Duration,
    worker: Mutex<Worker>,
}
impl std::fmt::Debug for PacScript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PacScript(..)")
    }
}
impl PacScript {
    /// Load a script that defines `FindProxyForURL`. The timeout holds for
    /// loading and for each call.
    pub fn new(text: &str, timeout: Duration) -> Result<Self> {
        if text.len() > MAX_SCRIPT {
            return Err(Error::Pac("the script is too long"));
        }
        let text: Arc<str> = text.into();
        let worker = Mutex::new(Worker::Running(start(text.clone(), timeout)?));
        Ok(Self {
            text,
            timeout,
            worker,
        })
    }
    /// What the script answers, such as `PROXY a:1; DIRECT`. It sees no
    /// query or login, and only the origin of a secure URL.
    pub fn find_proxy(&self, target: &Target) -> Result<String> {
        let mut worker = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if let Worker::Stuck(until) = *worker {
            if Instant::now() < until {
                return Err(Error::Pac("the script takes too long"));
            }
            *worker = Worker::Running(start(self.text.clone(), self.timeout)?);
        }
        let Worker::Running(tx) = &*worker else {
            return Err(Error::Pac("the script stopped"));
        };
        let (reply, rx) = mpsc::channel();
        let question = Question {
            url: target.pac_url(),
            host: target.host(),
            reply,
        };
        let answer = tx
            .send(question)
            .ok()
            .map(|()| rx.recv_timeout(self.timeout));
        match answer {
            Some(Ok(answer)) => answer,
            _ => {
                *worker = Worker::Stuck(Instant::now() + Duration::from_secs(30));
                Err(Error::Pac("the script takes too long"))
            }
        }
    }
}

fn start(text: Arc<str>, timeout: Duration) -> Result<Sender<Question>> {
    let (tx, rx) = mpsc::channel();
    let (ready_tx, ready) = mpsc::channel();
    thread::Builder::new()
        .name("straumr-pac".into())
        .stack_size(16 << 20)
        .spawn(move || work(&text, &ready_tx, &rx))
        .map_err(Error::Io)?;
    ready
        .recv_timeout(timeout)
        .map_err(|_| Error::Pac("the script takes too long to load"))??;
    Ok(tx)
}
fn work(text: &str, ready: &Sender<Result<()>>, questions: &Receiver<Question>) {
    let mut context = match load(text) {
        Ok(context) => context,
        Err(_) => {
            let _ = ready.send(Err(Error::Pac("the script does not load")));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    while let Ok(q) = questions.recv() {
        // What a script throws can quote the URL, so it is not passed on.
        let answer = ask(&mut context, &q.url, &q.host)
            .map_err(|_| Error::Pac("the script failed"))
            .and_then(|a| a.ok_or(Error::Pac("the script did not answer with text")));
        let _ = q.reply.send(answer);
    }
}
fn entry(context: &mut Context) -> JsResult<JsFunction> {
    context
        .global_object()
        .get(js_string!("FindProxyForURL"), context)?
        .as_object()
        .and_then(JsFunction::from_object)
        .ok_or_else(|| JsError::from_opaque(JsValue::undefined()))
}
fn load(text: &str) -> JsResult<Context> {
    let mut context = Context::default();
    let limits = context.runtime_limits_mut();
    limits.set_loop_iteration_limit(20_000_000);
    limits.set_recursion_limit(400);
    for (name, args, function) in FUNCTIONS {
        context.register_global_builtin_callable(
            JsString::from(*name),
            *args,
            NativeFunction::from_fn_ptr(*function),
        )?;
    }
    context.eval(Code::from_bytes(PRELUDE))?;
    context.eval(Code::from_bytes(text))?;
    entry(&mut context)?;
    Ok(context)
}
/// None is a value that is not a string, which browsers count as a failure.
fn ask(context: &mut Context, url: &str, host: &str) -> JsResult<Option<String>> {
    let args = [url, host].map(|s| JsValue::from(JsString::from(s)));
    let answer = entry(context)?.call(&JsValue::undefined(), &args, context)?;
    Ok(answer.as_string().map(|s| s.to_std_string_lossy()))
}

type Function = fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>;
fn arg(args: &[JsValue], i: usize, context: &mut Context) -> JsResult<String> {
    Ok(args
        .get_or_undefined(i)
        .to_string(context)?
        .to_std_string_lossy())
}
fn string(text: &str) -> JsResult<JsValue> {
    Ok(JsString::from(text).into())
}
fn joined(list: &[IpAddr]) -> JsResult<JsValue> {
    let list: Vec<_> = list.iter().map(ToString::to_string).collect();
    string(&list.join(";"))
}
const FUNCTIONS: &[(&str, usize, Function)] = &[
    ("dnsResolve", 1, |_, a, c| {
        match resolve(&arg(a, 0, c)?).iter().find(|a| a.is_ipv4()) {
            Some(ip) => string(&ip.to_string()),
            None => Ok(JsValue::null()),
        }
    }),
    ("dnsResolveEx", 1, |_, a, c| {
        joined(&resolve(&arg(a, 0, c)?))
    }),
    ("isResolvable", 1, |_, a, c| {
        Ok(resolve(&arg(a, 0, c)?).iter().any(IpAddr::is_ipv4).into())
    }),
    ("isResolvableEx", 1, |_, a, c| {
        Ok((!resolve(&arg(a, 0, c)?).is_empty()).into())
    }),
    ("myIpAddress", 0, |_, _, _| {
        string(
            &own_address(false)
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .to_string(),
        )
    }),
    ("myIpAddressEx", 0, |_, _, _| {
        let own: Vec<_> = [true, false].into_iter().filter_map(own_address).collect();
        joined(&own)
    }),
    ("isInNet", 3, |_, a, c| {
        let (host, net, mask) = (arg(a, 0, c)?, arg(a, 1, c)?, arg(a, 2, c)?);
        let (Ok(net), Ok(mask)) = (net.parse::<Ipv4Addr>(), mask.parse::<Ipv4Addr>()) else {
            return Ok(false.into());
        };
        let within = |ip: &IpAddr| match ip {
            IpAddr::V4(ip) => (ip.to_bits() ^ net.to_bits()) & mask.to_bits() == 0,
            IpAddr::V6(_) => false,
        };
        Ok(resolve(&host)
            .iter()
            .find(|a| a.is_ipv4())
            .is_some_and(within)
            .into())
    }),
    ("isInNetEx", 2, |_, a, c| {
        let (ip, prefix) = (arg(a, 0, c)?, arg(a, 1, c)?);
        let parsed = prefix.split_once('/').and_then(|(net, bits)| {
            let (net, bits) = (net.parse::<IpAddr>().ok()?, bits.parse::<u8>().ok()?);
            let max = if net.is_ipv4() { 32 } else { 128 };
            (bits <= max).then_some((ip.parse().ok()?, net, bits))
        });
        Ok(parsed
            .is_some_and(|(ip, net, bits)| contains(net, bits, ip))
            .into())
    }),
    ("sortIpAddressList", 1, |_, a, c| {
        let list = arg(a, 0, c)?;
        let parsed: Option<Vec<IpAddr>> = list
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().ok())
            .collect();
        let Some(mut list) = parsed else {
            return Ok(false.into());
        };
        // Version 6 first, as the extension that defines this asks for.
        list.sort_by_key(|ip| (ip.is_ipv4(), *ip));
        joined(&list)
    }),
    ("getClientVersion", 0, |_, _, _| string("1.0")),
    ("shExpMatch", 2, |_, a, c| {
        Ok(glob(arg(a, 1, c)?.as_bytes(), arg(a, 0, c)?.as_bytes()).into())
    }),
    ("isPlainHostName", 1, |_, a, c| {
        Ok((!arg(a, 0, c)?.contains(['.', ':'])).into())
    }),
    ("dnsDomainIs", 2, |_, a, c| {
        let (host, domain) = (arg(a, 0, c)?, arg(a, 1, c)?);
        Ok(host
            .to_ascii_lowercase()
            .ends_with(&domain.to_ascii_lowercase())
            .into())
    }),
    ("localHostOrDomainIs", 2, |_, a, c| {
        let (host, full) = (arg(a, 0, c)?, arg(a, 1, c)?);
        Ok((host == full || !host.contains('.') && full.split('.').next() == Some(&host)).into())
    }),
    ("dnsDomainLevels", 1, |_, a, c| {
        Ok((arg(a, 0, c)?.matches('.').count() as f64).into())
    }),
    ("convert_addr", 1, |_, a, c| {
        Ok(arg(a, 0, c)?
            .parse::<Ipv4Addr>()
            .map_or(0.0, |ip| f64::from(ip.to_bits()))
            .into())
    }),
    ("alert", 1, |_, _, _| Ok(JsValue::undefined())),
];

thread_local! {
    /// Of the one script that runs on this thread.
    static NAMES: RefCell<HashMap<String, (Instant, Vec<IpAddr>)>> = RefCell::default();
}
/// The system resolver has no time limit, so it runs on a thread that may be
/// left behind.
fn resolve(host: &str) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse() {
        return vec![ip];
    }
    NAMES.with_borrow_mut(|names| {
        names.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(30));
        if let Some((_, list)) = names.get(host) {
            return list.clone();
        }
        if names.len() >= 256 {
            return Vec::new();
        }
        let (tx, rx) = mpsc::channel();
        let name = host.to_string();
        let spawned = thread::Builder::new().spawn(move || {
            let list = (name.as_str(), 0)
                .to_socket_addrs()
                .map_or_else(|_| Vec::new(), |l| l.map(|a| a.ip()).collect());
            let _ = tx.send(list);
        });
        let list = spawned
            .ok()
            .and_then(|_| rx.recv_timeout(DNS_TIMEOUT).ok())
            .unwrap_or_default();
        names.insert(host.into(), (Instant::now(), list.clone()));
        list
    })
}
/// The source address of the default route. Connecting a UDP socket only
/// asks the routing table and sends nothing.
fn own_address(v6: bool) -> Option<IpAddr> {
    let (bind, peer) = if v6 {
        ("[::]:0", "[2001:db8::1]:9")
    } else {
        ("0.0.0.0:0", "192.0.2.1:9")
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(peer).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

enum Loaded {
    Script(Arc<PacScript>),
    Unreachable,
    Failed(&'static str),
}
#[derive(Default)]
pub(super) struct Cache(Mutex<HashMap<String, (Instant, Loaded)>>);
impl Cache {
    pub fn evaluate(&self, source: &Source, target: &Target, timeout: Duration) -> Result<Pac> {
        let key = match source {
            Source::Detect => "",
            Source::Location(s) | Source::Text(s) => s,
        };
        let script = {
            let mut cache = self.0.lock().unwrap_or_else(|e| e.into_inner());
            cache.retain(|_, (at, loaded)| {
                at.elapsed().as_secs()
                    < match loaded {
                        Loaded::Script(_) => 300,
                        _ => 30,
                    }
            });
            if !cache.contains_key(key) {
                let loaded = load_source(source, timeout);
                cache.insert(key.into(), (Instant::now(), loaded));
            }
            match &cache[key].1 {
                Loaded::Script(script) => script.clone(),
                Loaded::Unreachable => return Ok(Pac::Unreachable),
                Loaded::Failed(why) => return Err(Error::Pac(why)),
            }
        };
        parse_pac_result(&script.find_proxy(target)?).map(Pac::Routes)
    }
}
fn load_source(source: &Source, timeout: Duration) -> Loaded {
    let loaded = |text: &str| match PacScript::new(text, timeout) {
        Ok(script) => Loaded::Script(Arc::new(script)),
        Err(Error::Pac(why)) => Loaded::Failed(why),
        Err(_) => Loaded::Failed("the script does not load"),
    };
    match source {
        Source::Text(text) => loaded(text),
        Source::Location(url) => match fetch(url, timeout) {
            Ok(Some(bytes)) => loaded(&decode(bytes)),
            Ok(None) => Loaded::Unreachable,
            Err(why) => Loaded::Failed(why),
        },
        // Nobody named this script, so whatever answers without one on a
        // guessed address is no failure.
        Source::Detect => wpad::candidates(timeout)
            .iter()
            .find_map(|url| match loaded(&decode(fetch(url, timeout).ok()??)) {
                script @ Loaded::Script(_) => Some(script),
                _ => None,
            })
            .unwrap_or(Loaded::Unreachable),
    }
}
/// UTF-8, or else Latin-1.
fn decode(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text.trim_start_matches('\u{feff}').into(),
        Err(e) => e.into_bytes().into_iter().map(char::from).collect(),
    }
}
/// None when there is no way to the server. Never through a proxy, and with
/// no login.
fn fetch(location: &str, timeout: Duration) -> std::result::Result<Option<Vec<u8>>, &'static str> {
    use crate::http::HttpConnector;
    use straumr_http::{BlockingClient, Config, Redirect, Request};
    let url = url::Url::parse(location).map_err(|_| "script location")?;
    if url.scheme() == "file" {
        use std::io::Read;
        let path = url.to_file_path().map_err(|()| "script location")?;
        let file = std::fs::File::open(path).map_err(|_| "the script file cannot be read")?;
        let mut bytes = Vec::new();
        file.take(MAX_SCRIPT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "the script file cannot be read")?;
        return Ok(Some(bytes));
    }
    let unreachable = Arc::new(Mutex::new(false));
    let seen = unreachable.clone();
    let connector = crate::ProxyConnector::new(Resolver::direct())
        .with_timeout(timeout)
        .on_failure(move |_, e| {
            *seen.lock().unwrap_or_else(|e| e.into_inner()) =
                matches!(e, Error::Dial(_) | Error::Timeout);
        });
    let client = BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(connector)),
        connect_timeout: timeout + Duration::from_millis(500),
        total_timeout: timeout * 2,
        redirects: Redirect::Follow(3),
        decode: false,
        body_limit: MAX_SCRIPT as u64,
        max_idle_per_host: 0,
        ..Config::default()
    });
    let request = Request::get(location).map_err(|_| "script location")?;
    let response = match client.send(request) {
        Ok(response) => response,
        Err(_) if *unreachable.lock().unwrap_or_else(|e| e.into_inner()) => return Ok(None),
        Err(_) => return Err("the script cannot be fetched"),
    };
    if response.status != straumr_http::StatusCode::OK {
        return Err("the script server refused");
    }
    response
        .bytes()
        .map(Some)
        .map_err(|_| "the script cannot be fetched")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(body: &str, url: &str) -> Result<String> {
        let text = format!("function FindProxyForURL(url, host) {{ {body} }}");
        PacScript::new(&text, Duration::from_secs(5))?.find_proxy(&Target::parse(url).unwrap())
    }
    #[test]
    fn functions() {
        for (expression, expected) in [
            ("url + ' ' + host", "https://a.b.x/ a.b.x"),
            ("dnsDomainIs(host, '.B.x')", "true"),
            ("dnsDomainIs(host, '.c.x')", "false"),
            ("shExpMatch(host, '*.b.?')", "true"),
            ("shExpMatch(url, 'http:*')", "false"),
            ("isPlainHostName('intranet')", "true"),
            ("isPlainHostName(host)", "false"),
            ("localHostOrDomainIs('www', 'www.x')", "true"),
            ("localHostOrDomainIs('www.y', 'www.x')", "false"),
            ("dnsDomainLevels(host)", "2"),
            ("isInNet('10.1.2.3', '10.1.0.0', '255.255.0.0')", "true"),
            ("isInNet('10.2.2.3', '10.1.0.0', '255.255.0.0')", "false"),
            ("isInNet('10.1.2.3', 'x', '255.0.0.0')", "false"),
            ("isInNetEx('2001:db8::5', '2001:db8::/32')", "true"),
            ("isInNetEx('10.1.2.3', '11.0.0.0/8')", "false"),
            (
                "sortIpAddressList('10.0.0.9; 10.0.0.10;::1')",
                "::1;10.0.0.9;10.0.0.10",
            ),
            ("convert_addr('1.2.3.4')", "16909060"),
            ("dnsResolve('192.0.2.7')", "192.0.2.7"),
            ("dnsResolve('name.invalid') === null", "true"),
            ("isResolvable('192.0.2.7')", "true"),
            ("myIpAddress().split('.').length", "4"),
            ("weekdayRange('SUN', 'SAT')", "true"),
            ("weekdayRange('XXX')", "false"),
            ("timeRange(0, 23)", "true"),
            ("dateRange('JAN', 'DEC', 'GMT')", "true"),
            ("dateRange(1999)", "false"),
        ] {
            let answer = run(
                &format!("return '' + ({expression});"),
                "https://a.b.x/secret?q",
            );
            assert_eq!(answer.unwrap(), expected, "{expression}");
        }
        assert_eq!(run("return '';", "http://a.x/").unwrap(), "");
        for bad in [
            "",
            "return null;",
            "return 5;",
            "throw url;",
            "return missing;",
            "return f(",
        ] {
            assert!(run(bad, "http://a.x/").is_err(), "{bad}");
        }
        assert!(PacScript::new("var x = 1;", Duration::from_secs(5)).is_err());
        assert!(PacScript::new(&" ".repeat(MAX_SCRIPT + 1), Duration::from_secs(5)).is_err());
    }
    #[test]
    fn runaway_scripts_are_left_behind() {
        let target = Target::parse("http://a.x/").unwrap();
        let text = "function FindProxyForURL(u, h) { while (true) {} }";
        let script = PacScript::new(text, Duration::from_millis(200)).unwrap();
        let start = Instant::now();
        assert!(script.find_proxy(&target).is_err());
        // The second call does not start another thread.
        assert!(script.find_proxy(&target).is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
        let deep = "function f() { return f(); } return f();";
        assert!(run(deep, "http://a.x/").is_err());
    }
    #[test]
    fn limits_are_per_call() {
        let text = "function FindProxyForURL(u, h) {
            for (var i = 0; i < 1000; i++) {} return 'DIRECT'; }";
        let script = PacScript::new(text, Duration::from_secs(5)).unwrap();
        let target = Target::parse("http://a.x/").unwrap();
        for _ in 0..200 {
            assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
        }
    }
}
