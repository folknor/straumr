//! Where WPAD looks: the URL in the DHCP lease, then `wpad` in the domains
//! this machine is in.
use crate::error::{FileFailure, HostFile, WpadCandidate, WpadFailure};
use crate::helpers::{HelperEnvironment, process::execute, query::Query};
use crate::host::fits_dns;
use crate::tuning::files;
use crate::work::aside::{aside, bounded::read_within};
use std::io;

static HOST_READS: straumr_base::Capacity = straumr_base::Capacity::new(files::READERS);

/// Parent domains, nearest first, within the configured boundary. In ASCII, as
/// they are asked for and as the list has them. None if there cannot be a host
/// `wpad` in them, which has to fit in a DNS name with them.
///
/// Anyone could register `wpad.co.uk` and serve every machine under it a PAC
/// script. When straumr-pki has the ICANN list, stop before the suffix
/// it reports, whichever dependency enabled it. Without it the three-label minimum is only a heuristic and
/// can still reach a public suffix with three or more labels.
fn domains(fqdn: &str) -> Vec<String> {
    domains_with(fqdn, straumr_pki::registry_suffix)
}

fn domains_with(
    fqdn: &str,
    suffix: impl FnOnce(&straumr_pki::DnsName) -> straumr_pki::RegistrySuffix<'_>,
) -> Vec<String> {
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
    use straumr_pki::{ReferenceName, RegistrySuffix};
    let asked = format!("wpad.{nearest}");
    let Ok(ReferenceName::Dns(name)) = ReferenceName::parse(&asked) else {
        return Vec::new();
    };
    let boundary = match suffix(&name) {
        RegistrySuffix::Listed(s) | RegistrySuffix::Unlisted(s) => s.len(),
        RegistrySuffix::NoList(_) => nearest.rsplit('.').take(2).map(str::len).sum::<usize>() + 1,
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
/// DHCP option 252 in `nmcli -t -f DHCP4,DHCP6 device show`. Administrators
/// lease a blank or a word to keep Windows from asking on, so only a value
/// with a scheme names a script. That one may still be unusable.
fn leased(output: &str) -> Vec<crate::secret::SecretText> {
    output
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let (name, value) = rest.split_once('=')?;
            let value = crate::helpers::query::unescape(value);
            let field = value.trim();
            let value = field
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(field);
            let known = ["wpad", "wpad_url", "private_252", "option_252"];
            (key.contains(".OPTION[")
                && known.contains(&name.trim())
                && scheme(value.trim()).is_some())
            .then(|| crate::secret::SecretText::from(value))
        })
        .collect()
}
fn leases(
    end: &straumr_base::time::Cutoff,
    helpers: &HelperEnvironment,
) -> Result<Vec<crate::secret::SecretText>, WpadFailure> {
    // 8 is a NetworkManager that does not run. 1 can be any failure, but it is
    // also what a machine without a message bus gives, which has no lease to
    // read there and never will. Taken for an error it would fail every lookup.
    let output = execute(Query::Lease, helpers, end).map_err(WpadFailure::Lease)?;
    Ok(output.map_or_else(Vec::new, |out| leased(&out)))
}

fn failed(file: HostFile) -> impl FnOnce(FileFailure) -> WpadFailure {
    move |cause| WpadFailure::Domain {
        file: Some(file),
        cause,
    }
}

// Only absence allows fallback. A failure reading the kernel file
// cannot be remedied by a possibly stale configured host name.
fn fqdn(
    read: impl Fn(HostFile) -> Result<Option<Vec<u8>>, FileFailure>,
) -> Result<Option<String>, WpadFailure> {
    let hostname = |file| read(file).map_err(failed(file));
    let mut source = HostFile::KernelHostname;
    let mut name = hostname(source)?;
    if name.is_none() {
        source = HostFile::EtcHostname;
        name = hostname(source)?;
    }
    let Some(name) = name else {
        return Ok(None);
    };
    let name = std::str::from_utf8(&name)
        .map_err(|_| failed(source)(FileFailure::InvalidUtf8))?
        .trim();
    qualify(name, || read(HostFile::ResolvConf))
}

// Without a name nothing says which domains are parents of this host.
// Only the first name on the last nonempty search or domain line counts.
// Decode that field alone, since comments can contain arbitrary bytes.
fn qualify(
    name: &str,
    resolv: impl FnOnce() -> Result<Option<Vec<u8>>, FileFailure>,
) -> Result<Option<String>, WpadFailure> {
    if name.is_empty() {
        return Ok(None);
    }
    if name.contains('.') {
        return Ok(Some(name.into()));
    }
    let resolv = resolv()
        .map_err(failed(HostFile::ResolvConf))?
        .unwrap_or_default();
    let mut domain = None;
    for line in resolv.split(|b| *b == b'\n') {
        let mut words = line
            .split(u8::is_ascii_whitespace)
            .filter(|word| !word.is_empty())
            .take_while(|word| !matches!(word.first(), Some(b'#' | b';')));
        if matches!(words.next(), Some(b"search" | b"domain")) {
            domain = words.next().or(domain);
        }
    }
    let domain = domain
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| failed(HostFile::ResolvConf)(FileFailure::InvalidUtf8))?;
    Ok(domain.map(|domain| format!("{name}.{domain}")))
}
fn open_host<T>(
    file: HostFile,
    open: impl FnOnce(&std::path::Path) -> io::Result<T>,
) -> Result<Option<T>, FileFailure> {
    opened(open(file.path()))
}

fn opened<T>(file: io::Result<T>) -> Result<Option<T>, FileFailure> {
    match file {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FileFailure::Open(e.into())),
    }
}
// The BSDs need neither procfs nor a hostname file. Use the fallible
// system call so a failed query cannot look like an absent domain.
#[cfg(any(
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[allow(unsafe_code)]
fn system_name(bytes: &mut [u8]) -> io::Result<()> {
    use std::ffi::{c_char, c_int};
    unsafe extern "C" {
        fn gethostname(name: *mut c_char, len: usize) -> c_int;
    }
    // SAFETY: the system writes at most the supplied length into this
    // exclusively borrowed slice and retains no pointer.
    if unsafe { gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn host_name(end: &straumr_base::time::Cutoff) -> Result<Option<String>, WpadFailure> {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let query = Some(system_name as fn(&mut [u8]) -> io::Result<()>);
    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let query = None;
    read_name(end, query, &HOST_READS)
}

type HostQuery = fn(&mut [u8]) -> io::Result<()>;

fn read_name(
    end: &straumr_base::time::Cutoff,
    query: Option<HostQuery>,
    places: &'static straumr_base::Capacity,
) -> Result<Option<String>, WpadFailure> {
    let deadline = || WpadFailure::Domain {
        file: None,
        cause: FileFailure::Deadline,
    };
    let name = if let Some(query) = query {
        if end.expired() {
            return Err(deadline());
        }
        // Leave room beyond the longest DNS name and reject even an
        // apparently terminated result if it might have been truncated.
        let mut bytes = [0xff; crate::tuning::pac::fetch::HOSTNAME_BYTES];
        let result = query(&mut bytes);
        if end.expired() {
            return Err(deadline());
        }
        result.map_err(|e| WpadFailure::Hostname(e.into()))?;
        let invalid = || WpadFailure::Hostname(io::ErrorKind::InvalidData.into());
        let n = bytes
            .iter()
            .position(|b| *b == 0)
            .filter(|n| *n < bytes.len() - 1)
            .ok_or_else(invalid)?;
        let name = std::str::from_utf8(&bytes[..n]).map_err(|_| invalid())?;
        // Without a reader where the search domain does not matter.
        if name.is_empty() || name.contains('.') {
            return qualify(name, || Ok(None));
        }
        Some(name.to_owned())
    } else {
        None
    };
    let until = end.clone();
    aside(end, places, move |_slot| {
        let read = |file: HostFile| {
            if until.expired() {
                return Err(FileFailure::Deadline);
            }
            let Some(file) = open_host(file, |path| std::fs::File::open(path))? else {
                return Ok(None);
            };
            let mut bytes = read_within(file, files::BYTES, &until)?;
            Ok(Some(std::mem::take(&mut *bytes)))
        };
        match name {
            Some(name) => qualify(&name, || read(HostFile::ResolvConf)),
            None => fqdn(read),
        }
    })
    .unwrap_or_else(|why| {
        Err(WpadFailure::Domain {
            file: None,
            cause: why.into(),
        })
    })
}
fn guesses(name: Option<&str>) -> Vec<crate::secret::SecretText> {
    domains(name.unwrap_or_default())
        .into_iter()
        .map(|d| format!("http://wpad.{d}/wpad.dat").into())
        .collect()
}

/// An address that may have the script. It stays in here: what is told of it is who
/// named it, and as which one.
pub(super) struct Candidate {
    at: WpadCandidate,
    url: Option<crate::pac_source::ScriptLocation>,
}
impl Candidate {
    fn new(at: WpadCandidate, raw: &str) -> Self {
        Self {
            at,
            url: crate::pac_source::ScriptLocation::discovered(raw),
        }
    }
    #[cfg(test)]
    pub(super) fn fixture(at: WpadCandidate, url: String) -> Self {
        Self::new(at, &crate::secret::SecretText::from(url))
    }
    pub(super) fn at(&self) -> WpadCandidate {
        self.at
    }
    pub(super) fn url(&self) -> Option<&crate::pac_source::ScriptLocation> {
        self.url.as_ref()
    }
}
pub(super) type Found = Result<Candidate, WpadFailure>;

/// Where to look, the nearest first. Nothing is read before the search gets to
/// it, so that a source that fails does not matter behind a script.
pub(super) fn discover(
    end: &straumr_base::time::Cutoff,
    helpers: &HelperEnvironment,
    host: Option<&crate::tuning::HostName>,
) -> impl Iterator<Item = Found> {
    let domain = move || {
        match host {
            Some(read) => read(end).map_err(|e| WpadFailure::Hostname(e.into())),
            None => host_name(end),
        }
        .map(|name| {
            if name.is_none() {
                straumr_diagnostics::report!(crate::telemetry::Event::ProxyWpadHostUnknown);
            }
            guesses(name.as_deref())
        })
    };
    in_order(|| leases(end, helpers), domain)
}
fn in_order(
    leases: impl FnOnce() -> Result<Vec<crate::secret::SecretText>, WpadFailure>,
    guesses: impl FnOnce() -> Result<Vec<crate::secret::SecretText>, WpadFailure>,
) -> impl Iterator<Item = Found> {
    fn each(
        read: impl FnOnce() -> Result<Vec<crate::secret::SecretText>, WpadFailure>,
        make: fn(crate::model::CandidateIndex) -> WpadCandidate,
    ) -> impl Iterator<Item = Found> {
        std::iter::once_with(read).flat_map(move |list| {
            let (list, failure) = match list {
                Ok(list) => (list, None),
                Err(why) => (Vec::new(), Some(Err(why))),
            };
            list.into_iter()
                .enumerate()
                .map(move |(index, url)| {
                    Ok(Candidate::new(
                        make(crate::model::CandidateIndex::new(index)),
                        &url,
                    ))
                })
                .chain(failure)
        })
    }
    each(leases, |index| WpadCandidate::Lease { index })
        .chain(each(guesses, |index| WpadCandidate::Guess { index }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn system_paths_are_independent_of_error_wording() {
        for (file, expected) in [
            (HostFile::KernelHostname, "/proc/sys/kernel/hostname"),
            (HostFile::EtcHostname, "/etc/hostname"),
            (HostFile::ResolvConf, "/etc/resolv.conf"),
        ] {
            let read = |kind: io::ErrorKind| {
                open_host::<()>(file, |path| {
                    assert_eq!(path, std::path::Path::new(expected));
                    Err(kind.into())
                })
            };
            assert!(read(io::ErrorKind::NotFound).unwrap().is_none());
            assert!(matches!(
                read(io::ErrorKind::PermissionDenied),
                Err(FileFailure::Open(_))
            ));
        }
    }

    use super::*;
    use crate::SettingsProgramFailure;
    #[test]
    fn sources_are_read_in_order_and_only_when_needed() {
        let read = std::cell::Cell::new(false);
        let lease = "http://lease.example/wpad.dat";
        let mut found = in_order(
            || Ok(vec![lease.into(), "file:///etc/passwd".into()]),
            || {
                read.set(true);
                Ok(guesses(Some("machine.office.corp.example.com")))
            },
        );
        let mut next = || {
            let candidate = found.next().unwrap().unwrap();
            let at = candidate.at();
            (at, candidate.url().map(|s| s.to_string()))
        };
        let leased = |index| WpadCandidate::Lease {
            index: crate::model::CandidateIndex::new(index),
        };
        assert_eq!(next(), (leased(0), Some(lease.into())));
        // One that cannot be used has its place all the same.
        assert_eq!(next(), (leased(1), None));
        assert!(!read.get());
        for (index, domain) in ["office.corp.example.com", "corp.example.com"]
            .into_iter()
            .enumerate()
        {
            let url = format!("http://wpad.{domain}/wpad.dat");
            assert_eq!(
                next(),
                (
                    WpadCandidate::Guess {
                        index: crate::model::CandidateIndex::new(index)
                    },
                    Some(url)
                )
            );
        }
        let failing: Vec<_> = in_order(
            || Err(WpadFailure::Lease(SettingsProgramFailure::Deadline)),
            || {
                Err(WpadFailure::Domain {
                    file: None,
                    cause: FileFailure::Worker(crate::WorkerFailure::Stopped),
                })
            },
        )
        .map(Result::err)
        .collect();
        assert!(matches!(
            &failing[..],
            [
                Some(WpadFailure::Lease(SettingsProgramFailure::Deadline)),
                Some(WpadFailure::Domain { .. })
            ]
        ));
    }

    #[test]
    fn comments_do_not_replace_the_last_search_domain() {
        for line in ["search # empty", "domain ;none", "search ; another.example"] {
            let mut bytes = format!("domain office.example.com\n{line}").into_bytes();
            bytes.push(0xff);
            let name = qualify("pc", || Ok(Some(bytes))).unwrap();
            assert_eq!(name.as_deref(), Some("pc.office.example.com"), "{line}");
        }
    }

    #[test]
    fn discovery_unreadable_domain_is_not_an_absent_domain() {
        for (name, bad) in [
            (b"pc.\xff.example.org".as_slice(), HostFile::KernelHostname),
            (b"pc", HostFile::ResolvConf),
        ] {
            let result = fqdn(|file| match file {
                HostFile::KernelHostname => Ok(Some(name.into())),
                HostFile::ResolvConf => Ok(Some(b"search \xff.example.org".to_vec())),
                HostFile::EtcHostname => unreachable!(),
            });
            assert!(matches!(
                result,
                Err(WpadFailure::Domain { file: Some(file), cause: FileFailure::InvalidUtf8 })
                    if file == bad
            ));
        }
    }

    /// Only a file that is not there says nothing. One that cannot be read may
    /// hold the domain.
    #[test]
    fn a_domain_that_cannot_be_read_is_an_error() {
        use HostFile::{EtcHostname as ETC, KernelHostname as PROC, ResolvConf as RESOLV};
        type File = (HostFile, Result<&'static [u8], io::ErrorKind>);
        let denied = Err(io::ErrorKind::PermissionDenied);
        for (files, expected) in [
            (&[][..], Ok(None)),
            (
                &[(PROC, Ok(&b"pc.a.x\n"[..])), (RESOLV, denied)],
                Ok(Some("pc.a.x")),
            ),
            (&[(ETC, Ok(b"pc.a.x"))], Ok(Some("pc.a.x"))),
            (&[(PROC, Ok(b"pc"))], Ok(None)),
            // Not the name of a host in the parent of that domain, and not asked for one.
            (&[(PROC, Ok(b" \n")), (RESOLV, denied)], Ok(None)),
            (&[(ETC, Ok(b"")), (RESOLV, Ok(b"search b.a.x"))], Ok(None)),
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
            (&[(PROC, denied), (ETC, Ok(b"pc.a.x"))], Err(PROC)),
            (&[(ETC, denied)], Err(ETC)),
            (&[(PROC, Ok(b"pc")), (RESOLV, denied)], Err(RESOLV)),
        ] as [(&[File], Result<Option<&str>, HostFile>); 11]
        {
            let name = fqdn(|asked| {
                let file = files.iter().find(|(name, _)| *name == asked);
                let content = file.map_or(Err(io::ErrorKind::NotFound), |(_, content)| *content);
                opened(content.map(<[u8]>::to_vec).map_err(io::Error::from))
            });
            assert_eq!(
                name.map_err(|why| match why {
                    WpadFailure::Domain {
                        file: Some(file),
                        cause: FileFailure::Open(error),
                    } if error.kind() == io::ErrorKind::PermissionDenied => file,
                    other => panic!("{other:?}"),
                }),
                expected.map(|n| n.map(String::from)),
                "{files:?}"
            );
        }
    }

    #[test]
    fn a_system_name_needs_a_reader_only_for_the_search_domain() {
        static FULL: straumr_base::Capacity = straumr_base::Capacity::new(0);
        let clock = std::sync::Arc::new(straumr_host::SystemClock);
        let end = straumr_base::time::Cutoff::after(
            std::sync::Arc::<straumr_host::SystemClock>::clone(&clock),
            straumr_base::time::Timeout::Off,
        );
        let ask = |query| read_name(&end, Some(query), &FULL);
        let dotted = |buf: &mut [u8]| {
            buf[..12].copy_from_slice(b"pc.a.b.test\0");
            Ok(())
        };
        assert_eq!(ask(dotted).unwrap().as_deref(), Some("pc.a.b.test"));
        assert!(
            ask(|b| {
                b[0] = 0;
                Ok(())
            })
            .unwrap()
            .is_none()
        );
        assert!(matches!(
            ask(|b| {
                b[..3].copy_from_slice(b"pc\0");
                Ok(())
            }),
            Err(WpadFailure::Domain {
                cause: FileFailure::Worker(crate::WorkerFailure::Capacity),
                ..
            })
        ));
        assert_eq!(
            qualify("pc", || Ok(Some(b"search a.b.test".to_vec())))
                .unwrap()
                .as_deref(),
            Some("pc.a.b.test")
        );
        for query in [
            (|_: &mut [u8]| Ok(())) as HostQuery,
            |b| {
                *b.last_mut().unwrap() = 0;
                Ok(())
            },
            |b| {
                b[..4].copy_from_slice(b"\xff.x\0");
                Ok(())
            },
            |_| Err(io::ErrorKind::PermissionDenied.into()),
        ] {
            let cause = crate::PacFailureCause::Discovery(ask(query).unwrap_err());
            assert!(matches!(
                cause,
                crate::PacFailureCause::Discovery(WpadFailure::Hostname(_))
            ));
            assert!(std::error::Error::source(&cause).unwrap().is::<io::Error>());
        }
        let none = straumr_base::time::Cutoff::after(clock, std::time::Duration::ZERO);
        assert!(matches!(
            read_name(&none, Some(|_| panic!()), &FULL),
            Err(WpadFailure::Domain {
                cause: FileFailure::Deadline,
                ..
            })
        ));
    }

    #[test]
    fn a_host_name_is_not_read_out_of_time() {
        let clock = std::sync::Arc::new(straumr_host::SystemClock);
        let none = straumr_base::time::Cutoff::after(clock, std::time::Duration::ZERO);
        assert!(matches!(
            host_name(&none),
            Err(WpadFailure::Domain {
                file: None,
                cause: FileFailure::Deadline
            })
        ));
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

    // The dev dependency on TLS enables the list even without the proxy feature.
    #[test]
    fn the_search_stays_inside_the_organisation() {
        assert_eq!(domains("pc.corp.intranet"), ["corp.intranet"]);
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
    #[test]
    fn without_the_list_only_three_labels_or_more() {
        let domains = |host: &str| {
            domains_with(host, |name| {
                straumr_pki::RegistrySuffix::NoList(name.as_str().rsplit('.').next().unwrap())
            })
        };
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
            super::leased(r"DHCP4.OPTION[1]:wpad = http\://p/a\\b")
                .iter()
                .map(|s| &**s)
                .collect::<Vec<_>>(),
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
            super::leased(output)
                .iter()
                .map(|s| &**s)
                .collect::<Vec<_>>(),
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
            assert_eq!(
                crate::ScriptLocation::discovered(location).is_some(),
                expected,
                "{location}"
            );
        }
    }
}
