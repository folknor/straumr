//! Where WPAD looks: the URL in the DHCP lease, then `wpad` in the domains
//! this machine is in.
use crate::{
    Error, SettingsHelper, SettingsProgramFailure, WpadFailure,
    aside::{
        Unanswered, aside,
        bounded::{Unread, read_within},
    },
    host::fits_dns,
    system::process::{classify, execute},
    tuning::files,
};
use std::io;

static HOST_READS: async_lock::Semaphore = async_lock::Semaphore::new(files::READERS);

/// Parent domains, nearest first, up to the first public suffix. In ASCII, as
/// they are asked for and as the list has them. None if there cannot be a host
/// `wpad` in them, which has to fit in a DNS name with them.
///
/// Anyone could register `wpad.co.uk` and serve every machine under it a PAC
/// script, so the search never reaches a public suffix. With the `public-suffix`
/// feature that is straumr-tls's ICANN Public Suffix List; without it no
/// multi-label suffix is known, so only names of three labels or more are
/// searched.
fn domains(fqdn: &str) -> Vec<String> {
    let Some((_, domain)) = fqdn.trim_matches('.').split_once('.') else {
        return Vec::new();
    };
    let Ok(url::Host::Domain(domain)) = url::Host::parse(domain) else {
        return Vec::new();
    };
    if domain.split('.').any(str::is_empty) {
        return Vec::new();
    }
    let mut candidates = std::iter::successors(Some(domain.as_str()), |domain| {
        domain.split_once('.').map(|(_, parent)| parent)
    })
    .filter(|domain| fits_dns(domain, "wpad.".len()))
    .peekable();
    // Skip overlong candidates before parsing, so a usable parent survives.
    // Judge the name that would be asked for: the list may know a suffix only by
    // the rules below it, and `kawasaki.jp` alone does not look like one.
    let Some(&nearest) = candidates.peek() else {
        return Vec::new();
    };
    let boundary = if cfg!(feature = "public-suffix") {
        use straumr_tls::tls::{ReferenceName, registry_suffix};
        let asked = format!("wpad.{nearest}");
        let Some(ReferenceName::Dns(name)) = ReferenceName::parse(&asked) else {
            return Vec::new();
        };
        registry_suffix(&name).len()
    } else {
        nearest.rsplit('.').take(2).map(str::len).sum::<usize>() + 1
    };
    candidates
        .take_while(|domain| domain.len() > boundary)
        .map(String::from)
        .collect()
}
/// The URI scheme a text begins with.
fn scheme(text: &str) -> Option<&str> {
    let (scheme, _) = text.split_once(':')?;
    crate::target::valid_scheme(scheme).then_some(scheme)
}
/// Whether a leased location is one a script can be fetched from. A lease does
/// not get to name a file of this machine. The URL parser would make up for
/// slashes that are missing or too many, also with a tab between them, and a
/// typo is no location.
pub(super) fn fetchable(location: &str) -> bool {
    let web = scheme(location)
        .is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"));
    let place = location
        .split_once(':')
        .and_then(|(_, rest)| rest.strip_prefix("//"));
    let clean = !location.contains(|c: char| c.is_whitespace() || c.is_control());
    web && clean
        && place.is_some_and(|p| !p.starts_with(['/', '\\']))
        && url::Url::parse(location).is_ok()
}
/// DHCP option 252 in `nmcli -t -f DHCP4,DHCP6 device show`. Administrators
/// lease a blank or a word to keep Windows from asking on, so only a value
/// with a scheme names a script. That one may still be unusable.
fn leased(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let (name, value) = rest.split_once('=')?;
            let value = crate::system::nmcli::unescape(value);
            let value = value.trim().trim_matches('"').trim();
            let known = ["wpad", "wpad_url", "private_252", "option_252"];
            (key.contains(".OPTION[") && known.contains(&name.trim()) && scheme(value).is_some())
                .then(|| value.to_owned())
        })
        .collect()
}
fn leases(end: &straumr_http::Cutoff) -> Result<Vec<String>, WpadFailure> {
    let args = ["-t", "-f", "DHCP4,DHCP6", "device", "show"];
    // 8 is a NetworkManager that does not run. 1 can be any failure, but it is
    // also what a machine without a message bus gives, which has no lease to
    // read there and never will. Taken for an error it would fail every lookup.
    let program = SettingsHelper::Nmcli;
    let output = classify(program, execute(program, &args, end), |code| {
        matches!(code, 1 | 8)
    });
    match output {
        Ok(output) => Ok(output.map_or_else(Vec::new, |out| leased(&out))),
        Err(Error::SettingsProgram {
            cause: SettingsProgramFailure::Deadline,
            ..
        }) => Err(WpadFailure::LeaseDeadline),
        Err(Error::SettingsProgram {
            cause: SettingsProgramFailure::ReaderCapacity,
            ..
        }) => Err(WpadFailure::ReaderCapacity),
        Err(Error::SettingsProgram {
            cause: SettingsProgramFailure::WorkerStart(_),
            ..
        }) => Err(WpadFailure::ReaderStart),
        Err(_) => Err(WpadFailure::Lease),
    }
}

// These files are the portable backend's hostname sources. If the local
// hostname lacks a domain, the first name on the last `search` or `domain` line
// supplies it, since the last such line replaces the others (resolv.conf(5)). One
// that names nothing is passed over.
//
// `read` gives None for a file that is not there.
fn fqdn(
    read: impl Fn(&str) -> Result<Option<Vec<u8>>, WpadFailure>,
) -> Result<Option<String>, WpadFailure> {
    // Decode only the fields we use. A comment may hold arbitrary
    // bytes, but an unreadable search domain is a failed discovery.
    let text = |bytes| std::str::from_utf8(bytes).map_err(|_| WpadFailure::Domain);
    let name = match read("/proc/sys/kernel/hostname")? {
        Some(name) => Some(name),
        None => read("/etc/hostname")?,
    };
    let Some(name) = name else {
        return Ok(None);
    };
    let name = text(&name)?.trim();
    if name.contains('.') {
        return Ok(Some(name.into()));
    }
    let resolv = read("/etc/resolv.conf")?.unwrap_or_default();
    let mut domain = None;
    for line in resolv.split(|b| *b == b'\n') {
        let mut words = line
            .split(u8::is_ascii_whitespace)
            .filter(|word| !word.is_empty());
        if matches!(words.next(), Some(b"search" | b"domain")) {
            domain = words.next().or(domain);
        }
    }
    let domain = domain.map(text).transpose()?;
    Ok(domain.map(|domain| format!("{name}.{domain}")))
}
fn opened<T>(file: io::Result<T>) -> Result<Option<T>, WpadFailure> {
    match file {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(WpadFailure::Domain),
    }
}
/// The name of this host from its files, on a thread that may be left behind.
fn host_name(end: &straumr_http::Cutoff) -> Result<Option<String>, WpadFailure> {
    let until = end.clone();
    aside(end, &HOST_READS, move |_slot| {
        fqdn(|path| {
            if until.expired() {
                return Err(WpadFailure::DomainDeadline);
            }
            let Some(file) = opened(std::fs::File::open(path))? else {
                return Ok(None);
            };
            match read_within(file, files::BYTES, &until) {
                Ok(mut bytes) => Ok(Some(std::mem::take(&mut *bytes))),
                Err(Unread::Expired) => Err(WpadFailure::DomainDeadline),
                Err(Unread::TooLong | Unread::Failed(_)) => Err(WpadFailure::Domain),
            }
        })
    })
    .unwrap_or_else(|why| {
        Err(match why {
            Unanswered::Capacity => WpadFailure::ReaderCapacity,
            Unanswered::Expired => WpadFailure::DomainDeadline,
            Unanswered::Gone => WpadFailure::Domain,
            Unanswered::Start(_) => WpadFailure::ReaderStart,
        })
    })
}
fn guesses(name: Option<&str>) -> Vec<String> {
    domains(name.unwrap_or_default())
        .into_iter()
        .map(|d| format!("http://wpad.{d}/wpad.dat"))
        .collect()
}

/// An address that may have the script, by who named it.
pub(super) enum Candidate {
    /// The network did, for this very purpose.
    Lease(String),
    /// Nobody did.
    Guess(String),
}
pub(super) type Found = Result<Candidate, WpadFailure>;

/// Where to look, the nearest first. Nothing is read before the search gets to
/// it, so that a source that fails does not matter behind a script.
pub(super) fn discover(end: &straumr_http::Cutoff) -> impl Iterator<Item = Found> {
    let domain = || host_name(end).map(|name| guesses(name.as_deref()));
    in_order(|| leases(end), domain)
}
fn in_order(
    leases: impl FnOnce() -> Result<Vec<String>, WpadFailure>,
    guesses: impl FnOnce() -> Result<Vec<String>, WpadFailure>,
) -> impl Iterator<Item = Found> {
    fn each(
        read: impl FnOnce() -> Result<Vec<String>, WpadFailure>,
        kind: fn(String) -> Candidate,
    ) -> impl Iterator<Item = Found> {
        std::iter::once_with(read).flat_map(move |list| {
            let (list, failure) = match list {
                Ok(list) => (list, None),
                Err(why) => (Vec::new(), Some(Err(why))),
            };
            list.into_iter()
                .map(move |url| Ok(kind(url)))
                .chain(failure)
        })
    }
    each(leases, Candidate::Lease).chain(each(guesses, Candidate::Guess))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sources_are_read_in_order_and_only_when_needed() {
        let read = std::cell::Cell::new(false);
        let lease = "http://lease.example/wpad.dat";
        let mut found = in_order(
            || Ok(vec![lease.into()]),
            || {
                read.set(true);
                Ok(guesses(Some("machine.office.corp.example.com")))
            },
        );
        assert!(matches!(found.next(), Some(Ok(Candidate::Lease(url))) if url == lease));
        assert!(!read.get());
        assert!(matches!(
            found.next(),
            Some(Ok(Candidate::Guess(url))) if url == "http://wpad.office.corp.example.com/wpad.dat"
        ));
        let failing: Vec<_> = in_order(|| Err(WpadFailure::Lease), || Err(WpadFailure::Domain))
            .map(Result::err)
            .collect();
        assert_eq!(
            failing,
            [Some(WpadFailure::Lease), Some(WpadFailure::Domain)]
        );
    }

    #[test]
    fn discovery_unreadable_domain_is_not_an_absent_domain() {
        for name in [b"pc.\xff.example.org".as_slice(), b"pc"] {
            let result = fqdn(|path| match path {
                "/proc/sys/kernel/hostname" => Ok(Some(name.into())),
                "/etc/resolv.conf" => Ok(Some(b"search \xff.example.org".to_vec())),
                _ => unreachable!(),
            });
            assert!(result.is_err());
        }
    }

    /// Only a file that is not there says nothing. One that cannot be read may
    /// hold the domain.
    #[test]
    fn a_domain_that_cannot_be_read_is_an_error() {
        const PROC: &str = "/proc/sys/kernel/hostname";
        const ETC: &str = "/etc/hostname";
        const RESOLV: &str = "/etc/resolv.conf";
        type File = (&'static str, Result<&'static [u8], io::ErrorKind>);
        let denied = Err(io::ErrorKind::PermissionDenied);
        for (files, expected) in [
            (&[][..], Ok(None)),
            (
                &[(PROC, Ok(&b"pc.a.x\n"[..])), (RESOLV, denied)],
                Ok(Some("pc.a.x")),
            ),
            (&[(ETC, Ok(b"pc.a.x"))], Ok(Some("pc.a.x"))),
            (&[(PROC, Ok(b"pc"))], Ok(None)),
            (
                &[
                    (PROC, Ok(b"pc")),
                    (RESOLV, Ok(b"# \xe9\nnameserver ::1\nsearch a.x b.x\n")),
                ],
                Ok(Some("pc.a.x")),
            ),
            (
                &[
                    (PROC, Ok(b"pc")),
                    (RESOLV, Ok(b"search old.x\ndomain new.x\nsearch")),
                ],
                Ok(Some("pc.new.x")),
            ),
            (&[(PROC, denied), (ETC, Ok(b"pc.a.x"))], Err(())),
            (&[(ETC, denied)], Err(())),
            (&[(PROC, Ok(b"pc")), (RESOLV, denied)], Err(())),
        ] as [(&[File], Result<Option<&str>, ()>); 9]
        {
            let name = fqdn(|path| {
                let file = files.iter().find(|(name, _)| *name == path);
                let content = file.map_or(Err(io::ErrorKind::NotFound), |(_, content)| *content);
                opened(content.map(<[u8]>::to_vec).map_err(io::Error::from))
            });
            assert_eq!(
                name.map_err(|_| ()),
                expected.map(|n| n.map(String::from)),
                "{files:?}"
            );
        }
    }

    #[test]
    fn a_host_name_is_not_read_out_of_time() {
        let clock = std::sync::Arc::new(straumr_http::SystemClock);
        let none = straumr_http::Cutoff::after(clock, std::time::Duration::ZERO);
        assert_eq!(host_name(&none), Err(WpadFailure::DomainDeadline));
    }

    /// `wpad` in the nearest domain would be too long a name, in its parent not.
    #[test]
    fn a_domain_that_is_too_long_does_not_hide_its_parent() {
        let label = "a".repeat(63);
        let parent = format!("{label}.{label}.{label}.corp.example.com");
        for (nearest, fits) in [(1, true), (39, true), (40, false)] {
            let long = format!("{}.{parent}", "b".repeat(nearest));
            let found = domains(&format!("pc.{long}"));
            assert_eq!(found[0], if fits { long } else { parent.clone() });
        }
        let found = domains(&format!("pc.{label}a.corp.example.com"));
        assert_eq!(found[0], "corp.example.com");
        let endless = domains(&format!("pc.{}example.com", "a.".repeat(400_000)));
        assert!(endless.iter().all(|domain| domain.len() <= 248));
        assert!(endless.len() > 100);
    }

    #[cfg(feature = "public-suffix")]
    #[test]
    fn the_search_stays_inside_the_organisation() {
        assert_eq!(
            domains("pc.eng.corp.example.com."),
            ["eng.corp.example.com", "corp.example.com", "example.com"]
        );
        assert_eq!(domains("pc.example.CO.uk"), ["example.co.uk"]);
        // `ca.us` and `k12.ca.us` are suffixes a second-level label list
        // misses; `*.kawasaki.jp` is a wildcard rule, `city.kawasaki.jp`
        // its exception.
        assert_eq!(domains("pc.foo.k12.ca.us"), ["foo.k12.ca.us"]);
        assert_eq!(domains("pc.city.kawasaki.jp"), ["city.kawasaki.jp"]);
        assert_eq!(
            domains("pc.eng.city.kawasaki.jp"),
            ["eng.city.kawasaki.jp", "city.kawasaki.jp"]
        );
        // The list has the suffix in ASCII.
        assert_eq!(
            domains("pc.Example.\u{516c}\u{53f8}.cn"),
            ["example.xn--55qx5d.cn"]
        );
        for none in [
            "pc.com",
            "pc",
            "",
            "pc.co.uk",
            "pc.k12.ca.us",
            "pc.ca.us",
            "pc.foo.kawasaki.jp",
            "pc.kawasaki.jp",
            "city.kawasaki.jp",
            "pc..example.com",
            "pc.\u{fffd}.example.com",
            "pc.example.com/extra",
            "pc.192.0.2.1",
        ] {
            assert!(domains(none).is_empty(), "{none}");
        }
    }
    #[cfg(not(feature = "public-suffix"))]
    #[test]
    fn without_the_list_only_three_labels_or_more() {
        assert_eq!(
            domains("pc.eng.corp.example.com"),
            ["eng.corp.example.com", "corp.example.com"]
        );
        for none in ["pc.example.com", "pc.co.uk", "pc.ca.us", "pc"] {
            assert!(domains(none).is_empty(), "{none}");
        }
    }
    #[test]
    fn a_leased_value_with_a_scheme_is_a_location() {
        assert_eq!(
            super::leased(r"DHCP4.OPTION[1]:wpad = http\://p/a\\b"),
            [r"http://p/a\b"]
        );
        let output = "DHCP4.OPTION[1]:domain_name = http://not/this\n\
            DHCP4.OPTION[2]:wpad = http://wpad.corp/wpad.dat\n\
            DHCP4.OPTION[3]:wpad = \n\
            DHCP4.OPTION[4]:wpad = none\n\
            DHCP4.OPTION[5]:wpad = \" \"\n\
            DHCP4.OPTION[6]:wpad = file\\:///etc/passwd\n\
            DHCP6.OPTION[1]:private_252 = https\\://p.corp/p.pac\n\
            IP4.ADDRESS[1]:10.0.0.5/24\n";
        assert_eq!(
            super::leased(output),
            [
                "http://wpad.corp/wpad.dat",
                "file:///etc/passwd",
                "https://p.corp/p.pac"
            ]
        );
    }
    #[test]
    fn only_a_whole_web_address_is_fetched() {
        for (location, expected) in [
            ("http://p.corp/p.pac", true),
            ("HTTPS://p.corp:8443", true),
            ("http://[::1]/", true),
            ("file:///etc/passwd", false),
            ("ftp://p.corp/p.pac", false),
            ("http:/p.corp/p.pac", false),
            ("http:p.corp/p.pac", false),
            ("http:///p.corp/p.pac", false),
            ("http://\\p.corp/p.pac", false),
            ("http://\t/p.corp/p.pac", false),
            ("http://p.corp/p p.pac", false),
            ("http://", false),
            ("p.corp:8080", false),
        ] {
            assert_eq!(fetchable(location), expected, "{location}");
        }
    }
}
