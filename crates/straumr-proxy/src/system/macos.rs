//! The proxy settings of macOS System Configuration, whose dictionary
//! `store` copies and turns into plain values.
use super::{Origin, PacSource, SystemSettings};
use crate::bypass::Bypass;
use crate::routing::RouteSlot;
use crate::secret::SecretText;
use std::collections::BTreeMap;

#[cfg(target_os = "macos")]
mod store;
#[cfg(target_os = "macos")]
pub(super) use store::settings as read;

/// The script of the network when DHCP names none, as configd has it.
const WELL_KNOWN: &str = "http://wpad/wpad.dat";

/// The script that automatic discovery stands for. While discovery is on and
/// no script is configured, configd publishes the one it found as if it were
/// configured. It turns discovery off when a script is configured, so a
/// location that comes with discovery on is always a discovered one. An
/// application can ask for discovery on a machine that has it off: then a
/// configured script is not an answer.
pub(super) fn discovered(
    settings: &Settings,
) -> crate::error::LookupResult<crate::pac_source::ScriptLocation> {
    let invalid = || {
        crate::pac_source::Source::Detect
            .native_failure(crate::error::NativePacFailure::ScriptLocation)
    };
    if let Some(settings) = self::settings(settings) {
        let rules = settings
            .rules()
            .map_err(crate::error::LookupError::InvalidSystemSettings)?;
        match &rules.discovery {
            crate::system::Discovery::Found(url) => return Ok(url.clone()),
            crate::system::Discovery::Unreadable => return Err(invalid()),
            crate::system::Discovery::Search | crate::system::Discovery::Off => {}
        }
    }
    crate::pac_source::ScriptLocation::discovered(WELL_KNOWN).ok_or_else(invalid)
}

/// What a key of the settings holds. No Debug: a value can hold a login.
#[cfg_attr(test, derive(Clone))]
pub(super) enum Value {
    Number(i64),
    Text(SecretText),
    /// The texts of an array.
    List(Vec<Option<SecretText>>),
    /// Something else, such as the settings of each interface, or a value that
    /// cannot be read.
    Other,
}

/// The settings by their keys. Only the top level: what is nested in it is for
/// one interface or service.
#[derive(Default)]
pub(super) struct Settings(BTreeMap<String, Value>);

impl FromIterator<(String, Value)> for Settings {
    fn from_iter<I: IntoIterator<Item = (String, Value)>>(values: I) -> Self {
        Self(values.into_iter().collect())
    }
}

impl Settings {
    /// As System Configuration reads its flags: what is no number is off. It
    /// turns off most of those itself before anybody sees them.
    pub(super) fn on(&self, key: &str) -> bool {
        matches!(self.0.get(key), Some(Value::Number(n)) if *n != 0)
    }
    /// None without the key, and None in it for a value that is no text.
    pub(super) fn text(&self, key: &str) -> Option<Option<&str>> {
        self.0.get(key).map(|value| match value {
            Value::Text(text) => Some(&**text),
            _ => None,
        })
    }
    /// An absent port allows the scheme default. A present port that
    /// could not be read must never select that default.
    fn written(&self, key: &str) -> Option<SecretText> {
        match self.0.get(key) {
            Some(Value::Number(n)) => Some(n.to_string().into()),
            Some(Value::Text(text)) => Some(text.clone()),
            None => Some(SecretText::default()),
            _ => None,
        }
    }

    /// These settings, unless they are empty because of a failure.
    ///
    /// `SCDynamicStoreCopyProxies` gives an empty dictionary where there are no
    /// settings, and the same one when it could not ask for them. Only the
    /// `status` that it leaves behind tells the two apart. Taken for no settings,
    /// a failure would send every target past the proxy.
    pub(super) fn unless_failed(self, status: i32) -> crate::error::LookupResult<Self> {
        /// `kSCStatusOK`: empty settings are stored.
        const OK: i32 = 0;
        /// `kSCStatusNoKey`: none are.
        const NO_KEY: i32 = 1004;
        if self.0.is_empty() && !matches!(status, OK | NO_KEY) {
            return Err(crate::error::LookupError::MacOsSettings(
                crate::error::NativeSettingsFailure::Store(status.into()),
            ));
        }
        Ok(self)
    }
}

fn detected(url: &str) -> crate::system::Discovery {
    crate::pac_source::ScriptLocation::discovered(url).map_or(
        crate::system::Discovery::Unreadable,
        crate::system::Discovery::Found,
    )
}

pub(super) fn settings(values: &Settings) -> Option<SystemSettings> {
    if values.0.is_empty() {
        return None;
    }
    let flags = [
        "HTTPEnable",
        "HTTPSEnable",
        "FTPEnable",
        "SOCKSEnable",
        "ProxyAutoDiscoveryEnable",
        "ProxyAutoConfigEnable",
        "ExcludeSimpleHostnames",
    ];
    // `__SCOPED__` says nothing here. configd puts it beside the settings of every machine with
    // a network service, also where none of them has a proxy, and what is in it holds only for
    // sockets that are bound to one interface.
    if flags
        .iter()
        .any(|key| !matches!(values.0.get(*key), None | Some(Value::Number(_))))
    {
        return Some(SystemSettings::unreadable(Origin::MacOs));
    }
    let mut s = crate::system::SystemRules::new(Origin::MacOs);
    for (name, key) in [
        ("HTTP", RouteSlot::Http),
        ("HTTPS", RouteSlot::Https),
        ("FTP", RouteSlot::Ftp),
        ("SOCKS", RouteSlot::Fallback),
    ] {
        if !values.on(&format!("{name}Enable")) {
            continue;
        }
        let written = |field: &str| values.written(&format!("{name}{field}"));
        match (written("Proxy"), written("Port")) {
            (Some(host), Some(port)) => {
                s.set_at(key, Some((&host, &port)));
            }
            _ => s.proxies.set(
                key,
                crate::routing::ProxySlot::Invalid(crate::routing::SlotFailure::Malformed),
            ),
        }
    }
    s.discovery = if values.on("ProxyAutoDiscoveryEnable") {
        crate::system::Discovery::Search
    } else {
        crate::system::Discovery::Off
    };
    if values.on("ProxyAutoConfigEnable") {
        // System Configuration drops the text of a script that has a location.
        s.pac = match values.text("ProxyAutoConfigURLString") {
            // configd publishes a detected URL under the configured key.
            // Bind it to this read, including any decode failure.
            Some(url) if s.auto_detect() => {
                s.discovery = match url {
                    Some(url) if url.trim().is_empty() => crate::system::Discovery::Search,
                    Some(url) => detected(url),
                    None => crate::system::Discovery::Unreadable,
                };
                None
            }
            Some(url) => Some(
                url.and_then(PacSource::location)
                    .unwrap_or(PacSource::Unreadable),
            ),
            None => match values.text("ProxyAutoConfigJavaScript") {
                // Discovery finds locations only, so somebody configured this
                // text, and discovery must not answer in its place.
                Some(text) => {
                    s.discovery = crate::system::Discovery::Off;
                    Some(
                        text.filter(|t| !t.trim().is_empty())
                            .map_or(PacSource::Unreadable, PacSource::inline),
                    )
                }
                None => (!s.auto_detect()).then_some(PacSource::Unreadable),
            },
        };
    }
    if s.discovery == crate::system::Discovery::Search {
        s.discovery = detected(WELL_KNOWN);
    }
    let exceptions = match values.0.get("ExceptionsList") {
        Some(Value::List(list)) => list.as_slice(),
        None => &[],
        Some(_) => &[None][..],
    };
    s.bypass = Bypass::native(
        exceptions.iter().map(Option::as_deref).chain(
            values
                .on("ExcludeSimpleHostnames")
                .then_some(Some("<local>")),
        ),
        s.origin.dialect(),
    );
    Some(s.into())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{LookupError as Error, NativePacFailure, PacFailureCause, Route, Target};

    pub(in crate::system) fn of<'a>(
        values: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Settings {
        values
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect()
    }
    pub(in crate::system) fn text(text: &str) -> Value {
        Value::Text(text.into())
    }
    use Value::Number;

    #[test]
    fn only_a_discovered_script_answers_discovery() {
        let found = || Some(text("http://dhcp.x/p.pac"));
        let ask = |discovery, enabled, location: Option<Value>| {
            let flag = |on| Value::Number(i64::from(on));
            let values = [
                ("ProxyAutoDiscoveryEnable", Some(flag(discovery))),
                ("ProxyAutoConfigEnable", Some(flag(enabled))),
                ("ProxyAutoConfigURLString", location),
            ];
            discovered(&of(values
                .into_iter()
                .filter_map(|(key, value)| Some((key, value?)))))
        };
        for (discovery, enabled, location, expected) in [
            (true, true, found(), "http://dhcp.x/p.pac"),
            // A script that is configured, and one that is off.
            (false, true, found(), WELL_KNOWN),
            (true, false, found(), WELL_KNOWN),
            (true, true, None, WELL_KNOWN),
            (true, true, Some(text(" ")), WELL_KNOWN),
            (false, true, Some(Value::Other), WELL_KNOWN),
        ] {
            assert_eq!(&*ask(discovery, enabled, location).unwrap(), expected);
        }
        assert!(matches!(
            ask(true, true, Some(Value::Other)),
            Err(Error::PacLookup { cause, .. })
                if matches!(*cause, PacFailureCause::Native(NativePacFailure::ScriptLocation))
        ));
        assert_eq!(&*discovered(&Settings::default()).unwrap(), WELL_KNOWN);
    }

    #[test]
    fn an_unreadable_port_is_not_a_missing_port() {
        let read = |port: Option<Value>| {
            let base = [("HTTPEnable", Number(1)), ("HTTPProxy", text("proxy.corp"))];
            settings(&of(base.into_iter().chain(port.map(|v| ("HTTPPort", v))))).unwrap()
        };
        assert_eq!(
            read(None)
                .rules()
                .unwrap()
                .proxies
                .http
                .expect_proxy()
                .port(),
            80
        );
        for port in [Value::Other, Value::List(Vec::new())] {
            let s = read(Some(port));
            assert!(matches!(
                s.rules().unwrap().proxies.http,
                crate::ProxySlot::Invalid(_)
            ));
            assert!(s.rules().unwrap().proxies.https.is_unset());
        }
    }

    #[test]
    fn native_positions_count_unreadable_entries_and_skip_blanks() {
        for key in ["HTTPEnable", "ProxyAutoDiscoveryEnable"] {
            let s = settings(&of([(key, Value::Other)])).unwrap();
            assert_eq!(s.rules().unwrap_err().cause, crate::SettingCause::Malformed);
        }
        let list = Value::List(vec![Some("".into()), None, Some("bad:port".into())]);
        let s = settings(&of([("ExceptionsList", list)])).unwrap();
        assert_eq!(
            s.rules()
                .unwrap()
                .bypass
                .skipped()
                .iter()
                .map(|e| e.index.get())
                .collect::<Vec<_>>(),
            [0, 1]
        );
        let s = settings(&of([("ExceptionsList", Value::Other)])).unwrap();
        assert_eq!(s.rules().unwrap().bypass.skipped().len(), 1);
    }

    /// What System Configuration has on a machine on which nobody has set a proxy: no flag at
    /// all, and the same again for each interface.
    #[test]
    fn a_machine_without_a_proxy_goes_direct() {
        let exceptions = Value::List(vec![Some("*.local".into()), Some("169.254/16".into())]);
        let s = settings(&of([
            ("ExceptionsList", exceptions),
            ("FTPPassive", Number(1)),
            ("__SCOPED__", Value::Other),
        ]))
        .unwrap();
        assert!(!s.rules().unwrap().uses_pac());
        for url in ["http://a.x/", "https://a.x/", "ftp://a.x/", "imap://a.x:1"] {
            let routes = s.manual(&Target::parse(url).unwrap());
            assert_eq!(routes.unwrap(), [Route::Direct], "{url}");
        }
    }

    #[test]
    fn discovered_url_changes_the_snapshot_without_becoming_configured() {
        let read = |url: &str| {
            settings(&of([
                ("ProxyAutoConfigEnable", Number(1)),
                ("ProxyAutoDiscoveryEnable", Number(1)),
                ("ProxyAutoConfigURLString", text(url)),
            ]))
            .unwrap()
        };
        let first = read("http://a.test/p");
        assert_ne!(first, read("http://b.test/p"));
        assert!(first.rules().unwrap().auto_detect() && first.rules().unwrap().pac.is_none());
        assert_eq!(
            first.rules().unwrap().discovery,
            detected("http://a.test/p")
        );
    }

    #[test]
    fn system_configuration() {
        let list =
            |entries: &[&str]| Value::List(entries.iter().map(|&e| Some(e.into())).collect());
        let s = settings(&of([
            ("ExceptionsList", list(&["*.local", "169.254/16"])),
            ("ExcludeSimpleHostnames", Number(1)),
            ("FTPPassive", Number(1)),
            ("HTTPEnable", Number(1)),
            ("HTTPPort", Number(3128)),
            ("HTTPProxy", text("proxy.corp")),
            ("HTTPSEnable", Number(1)),
            ("HTTPSPort", Number(3129)),
            ("HTTPSProxy", text("proxy.corp")),
            ("ProxyAutoConfigEnable", Number(1)),
            (
                "ProxyAutoConfigURLString",
                text("http://pac.corp/proxy.pac"),
            ),
            ("SOCKSEnable", Number(0)),
            ("SOCKSPort", Number(1080)),
            ("SOCKSProxy", text("socks.corp")),
            ("__SCOPED__", Value::Other),
        ]))
        .unwrap();
        assert_eq!(
            s.rules().unwrap().proxies.http.expect_proxy().to_string(),
            "http://proxy.corp:3128"
        );
        assert_eq!(
            s.rules().unwrap().proxies.https.expect_proxy().to_string(),
            "http://proxy.corp:3129"
        );
        assert!(s.rules().unwrap().proxies.fallback.is_unset());
        // `FTPPassive` is not about proxies.
        assert!(s.rules().unwrap().proxies.ftp.is_unset());
        assert_eq!(
            s.rules().unwrap().pac,
            Some(PacSource::Location("http://pac.corp/proxy.pac".into()))
        );
        for (url, direct) in [
            ("http://printer.local/", true),
            ("http://169.254.1.1/", true),
            ("http://intranet/", true),
            ("http://everything.example/", false),
        ] {
            let routes = s.manual(&Target::parse(url).unwrap()).unwrap();
            assert_eq!(routes == [Route::Direct], direct, "{url}");
        }
        assert!(settings(&Settings::default()).is_none());
        let off = settings(&of([("HTTPEnable", Number(0))])).unwrap();
        assert!(!off.rules().unwrap().covers_more_than_ftp());
        let ftp = |on, host| {
            settings(&of([
                ("FTPEnable", Number(on)),
                ("FTPPort", Number(8021)),
                ("FTPProxy", text(host)),
                ("SOCKSEnable", Number(1)),
                ("SOCKSPort", Number(1080)),
                ("SOCKSProxy", text("socks.corp")),
            ]))
            .unwrap()
        };
        let target = Target::parse("ftp://a.x/").unwrap();
        for (settings, expected) in [
            (ftp(1, "files.corp"), "http://files.corp:8021"),
            (ftp(0, "files.corp"), "socks5h://socks.corp:1080"),
        ] {
            let proxy = Route::Proxy(crate::Proxy::parse(expected).unwrap());
            assert_eq!(settings.manual(&target).unwrap(), [proxy]);
        }
        assert!(ftp(1, "ftp://files.corp").manual(&target).is_err());
        // An unreadable slot fails closed only for targets that select it.
        for host in [None, Some(Value::Other)] {
            let host = host.map(|host| ("HTTPSProxy", host));
            let lost = settings(&of([("HTTPSEnable", Number(1))].into_iter().chain(host))).unwrap();
            assert!(
                lost.manual(&Target::parse("https://a.x/").unwrap())
                    .is_err()
            );
            assert_eq!(
                lost.manual(&Target::parse("http://a.x/").unwrap()).unwrap(),
                [Route::Direct]
            );
        }
    }

    /// Which script the settings name, and whether discovery is asked before it.
    #[test]
    fn the_configured_script_is_the_one_that_is_named() {
        const URL: &str = "http://pac.corp/proxy.pac";
        const SCRIPT: &str = "\nfunction FindProxyForURL(u, h) { return 'DIRECT'; }\n";
        let named = || Some(PacSource::Location(URL.into()));
        let given = || Some(PacSource::Text(SCRIPT.into()));
        let lost = || Some(PacSource::Unreadable);
        let blank = || Some(text(" \n"));
        let other = || Some(Value::Other);
        for (case, discovery, url, script, pac, asked_first) in [
            ("location", 0, Some(text(URL)), None, named(), false),
            // Not a character of the text is changed.
            ("text", 0, None, Some(text(SCRIPT)), given(), false),
            (
                "both",
                0,
                Some(text(URL)),
                Some(text(SCRIPT)),
                named(),
                false,
            ),
            ("neither", 0, None, None, lost(), false),
            (
                "blank location",
                0,
                blank(),
                Some(text(SCRIPT)),
                lost(),
                false,
            ),
            ("no location", 0, other(), Some(text(SCRIPT)), lost(), false),
            ("blank text", 0, None, blank(), lost(), false),
            ("no text", 0, None, other(), lost(), false),
            // What discovery found is not a script that somebody named.
            ("found", 1, Some(text(URL)), None, None, true),
            ("nothing found", 1, None, None, None, true),
            // It never finds a text.
            (
                "text, discovery",
                1,
                None,
                Some(text(SCRIPT)),
                given(),
                false,
            ),
            ("blank text, discovery", 1, None, blank(), lost(), false),
        ] {
            for on in [1, 0] {
                let values = [
                    ("ProxyAutoDiscoveryEnable", Some(Number(discovery))),
                    ("ProxyAutoConfigEnable", Some(Number(on))),
                    ("ProxyAutoConfigURLString", url.clone()),
                    ("ProxyAutoConfigJavaScript", script.clone()),
                ];
                let values = values
                    .into_iter()
                    .filter_map(|(key, value)| Some((key, value?)));
                let s = settings(&of(values)).unwrap();
                if on == 1 {
                    assert_eq!(s.rules().unwrap().pac, pac, "{case}");
                    assert_eq!(s.rules().unwrap().auto_detect(), asked_first, "{case}");
                } else {
                    assert_eq!(s.rules().unwrap().pac, None, "{case}");
                    assert_eq!(s.rules().unwrap().auto_detect(), discovery == 1, "{case}");
                }
            }
        }
    }

    #[test]
    fn a_read_that_failed_is_not_a_machine_without_settings() {
        for (status, none) in [(0, true), (1004, true), (1001, false), (2002, false)] {
            let read = Settings::default().unless_failed(status);
            assert_eq!(read.is_ok(), none, "{status}");
            if let Err(error) = read {
                assert!(matches!(
                    error,
                    crate::LookupError::MacOsSettings(crate::NativeSettingsFailure::Store(code))
                        if code == i64::from(status)
                ));
            }
            // What was read is there, whatever is said besides.
            assert!(
                of([("HTTPEnable", Number(0))])
                    .unless_failed(status)
                    .is_ok()
            );
        }
    }

    /// A script whose lines look like settings, among settings that name a proxy
    /// of their own and discovery.
    #[cfg(any(feature = "pac", target_os = "macos"))]
    pub(in crate::system) const SCRIPT: &str = "function FindProxyForURL(url, host) {
  /* a line of its own:
  HTTPEnable : 0
  ProxyAutoConfigEnable : 0
  }
  */
  if (host == 'broken.example') {
    throw 1;
  }
  return 'PROXY pac.example:3128';
}
";
    /// What a text script answers decides alone, also when it fails.
    #[cfg(any(feature = "pac", target_os = "macos"))]
    #[track_caller]
    pub(in crate::system) fn only_the_script_answers(values: &Settings) {
        let resolver = crate::resolver::Resolver::builder()
            .environment([("", ""); 0])
            .settings(settings(values).unwrap())
            .build();
        let ask = |url| resolver.lookup(&Target::parse(url).unwrap());
        let proxy = Route::Proxy(crate::proxy::Proxy::parse("http://pac.example:3128").unwrap());
        assert_eq!(ask("http://a.example/").unwrap(), [proxy]);
        let broken = ask("http://broken.example/");
        assert!(
            matches!(
                broken,
                Err(crate::error::LookupError::PacLookup {
                    discovery: crate::error::PacDiscovery::Inline,
                    ..
                })
            ),
            "{broken:?}"
        );
    }
    #[cfg(any(feature = "pac", target_os = "macos"))]
    #[test]
    fn a_text_script_is_asked_before_everything_else() {
        only_the_script_answers(&of([
            ("HTTPEnable", Number(1)),
            ("HTTPProxy", text("manual.example")),
            ("ProxyAutoConfigEnable", Number(1)),
            ("ProxyAutoConfigJavaScript", text(SCRIPT)),
            ("ProxyAutoDiscoveryEnable", Number(1)),
        ]));
    }
}
