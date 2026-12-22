//! What CFNetwork is asked and what its answers mean, apart from the calls
//! themselves, so that it is tested on every host.
use crate::{Error, NativeErrorDomain, NativePacFailure, Result, Route, pac::Pac};

/// The script of the network when DHCP names none, as configd has it.
const WELL_KNOWN: &str = "http://wpad/wpad.dat";

/// The script that automatic discovery stands for. While discovery is on and
/// no script is configured, configd publishes the one it found as if it were
/// configured. It turns discovery off when a script is configured, so a
/// location that comes with discovery on is always a discovered one. An
/// application can ask for discovery on a machine that has it off: then a
/// configured script is not an answer.
///
/// `location` is None when there is none, and holds None when it cannot be
/// read.
pub(super) fn discovered(
    discovery: bool,
    enabled: bool,
    location: Option<Option<String>>,
) -> Result<String> {
    match location {
        Some(location) if discovery && enabled => {
            let location = location.ok_or(Error::NativePac(NativePacFailure::ScriptLocation))?;
            let location = location.trim();
            Ok(if location.is_empty() {
                WELL_KNOWN.into()
            } else {
                location.into()
            })
        }
        _ => Ok(WELL_KNOWN.into()),
    }
}

/// CFNetwork takes no WebSocket URL, so a script sees the HTTP one, as in
/// Chromium.
pub(super) fn query(url: String) -> String {
    for (web_socket, http) in [("ws://", "http://"), ("wss://", "https://")] {
        if let Some(rest) = url.strip_prefix(web_socket) {
            return format!("{http}{rest}");
        }
    }
    url
}

/// How one evaluation ended.
#[derive(Debug)]
pub(super) enum Outcome {
    /// What the script answered. None is an entry that cannot be used.
    Answered(Vec<Option<Route>>),
    Failed {
        domain: String,
        code: isize,
    },
    /// Neither an answer nor an error.
    Silent,
    /// The time ran out. Nobody knows whether the script was running.
    Expired,
}

/// Only an error that says there was no way to a script makes it unreachable.
/// Everything else is an error, or a script that ran and failed could be
/// passed over. That includes `kCFErrorPACFileError` (308), which is reported
/// for a script that cannot be loaded and for one that cannot be run.
pub(super) fn judge(outcome: Outcome) -> Result<Pac> {
    let failure = match outcome {
        Outcome::Answered(routes) => return crate::pac::collect(routes).map(Pac::Routes),
        Outcome::Failed { domain, code } => {
            let domain = match domain.as_str() {
                "NSURLErrorDomain" => NativeErrorDomain::Url,
                "kCFErrorDomainCFNetwork" => NativeErrorDomain::CfNetwork,
                _ => NativeErrorDomain::Other,
            };
            if unreachable(domain, code) {
                return Ok(Pac::Unreachable);
            }
            NativePacFailure::CfNetwork { domain, code }
        }
        Outcome::Silent => NativePacFailure::NoCfNetworkAnswer,
        Outcome::Expired => NativePacFailure::CfNetworkWait,
    };
    Err(Error::NativePac(failure))
}

fn unreachable(domain: NativeErrorDomain, code: isize) -> bool {
    match (domain, code) {
        // The name lookup failed: kCFHostErrorHostNotFound and
        // kCFHostErrorUnknown, which stands for the resolver's own error.
        (NativeErrorDomain::CfNetwork, 1 | 2) => true,
        // Cannot find the host, cannot connect, connection lost, DNS lookup
        // failed, not connected to the internet. CFNetwork has these under
        // its own domain too. A timeout (-1001) is not among them, as with
        // every other engine.
        (
            NativeErrorDomain::Url | NativeErrorDomain::CfNetwork,
            -1003 | -1004 | -1005 | -1006 | -1009,
        ) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScriptFailure;

    #[test]
    fn only_a_discovered_script_answers_discovery() {
        let found = || Some(Some("http://dhcp.x/p.pac".to_string()));
        for (discovery, enabled, location, expected) in [
            (true, true, found(), "http://dhcp.x/p.pac"),
            // A script that is configured, and one that is off.
            (false, true, found(), WELL_KNOWN),
            (true, false, found(), WELL_KNOWN),
            (true, true, None, WELL_KNOWN),
            (true, true, Some(Some(" ".into())), WELL_KNOWN),
            (false, true, Some(None), WELL_KNOWN),
        ] {
            assert_eq!(discovered(discovery, enabled, location).unwrap(), expected);
        }
        assert!(matches!(
            discovered(true, true, Some(None)),
            Err(Error::NativePac(NativePacFailure::ScriptLocation))
        ));
    }

    #[test]
    fn a_script_sees_no_web_socket_url() {
        for (url, expected) in [
            ("ws://a.x/chat", "http://a.x/chat"),
            ("ws://a.x:443/", "http://a.x:443/"),
            ("wss://[::1]:8443/", "https://[::1]:8443/"),
            ("https://a.x/", "https://a.x/"),
            ("http://a.x/ws://", "http://a.x/ws://"),
        ] {
            assert_eq!(query(url.into()), expected);
        }
    }

    /// What a script that ran and failed can look like is never unreachable.
    #[test]
    fn only_a_failure_to_get_there_is_unreachable() {
        const URL: &str = "NSURLErrorDomain";
        const OWN: &str = "kCFErrorDomainCFNetwork";
        for (domain, code, expected) in [
            (URL, -1003, true),
            (URL, -1004, true),
            (URL, -1005, true),
            (URL, -1006, true),
            (URL, -1009, true),
            (OWN, -1003, true),
            (OWN, -1009, true),
            (OWN, 1, true),
            (OWN, 2, true),
            (URL, 1, false),
            (URL, 2, false),
            (OWN, 308, false),
            (OWN, 309, false),
            (URL, -1001, false),
            (URL, -1002, false),
            (URL, -1011, false),
            (URL, -1202, false),
            ("NSPOSIXErrorDomain", 61, false),
            ("NSPOSIXErrorDomain", 1, false),
            ("", -1003, false),
        ] {
            let failed = Outcome::Failed {
                domain: domain.into(),
                code,
            };
            match judge(failed) {
                Ok(Pac::Unreachable) => assert!(expected, "{domain} {code}"),
                Err(Error::NativePac(NativePacFailure::CfNetwork { code: told, .. })) => {
                    assert!(!expected, "{domain} {code}");
                    assert_eq!(told, code);
                }
                other => panic!("{domain} {code}: {other:?}"),
            }
        }
        assert!(matches!(
            judge(Outcome::Silent),
            Err(Error::NativePac(NativePacFailure::NoCfNetworkAnswer))
        ));
        assert!(matches!(
            judge(Outcome::Expired),
            Err(Error::NativePac(NativePacFailure::CfNetworkWait))
        ));
    }

    #[test]
    fn an_answer_without_a_usable_route_is_an_error() {
        for routes in [vec![], vec![None], vec![None, Some(Route::Direct)]] {
            assert!(matches!(
                judge(Outcome::Answered(routes)),
                Err(Error::Script(ScriptFailure::UnusableAnswer))
            ));
        }
        assert!(matches!(
            judge(Outcome::Answered(vec![Some(Route::Direct), None])),
            Ok(Pac::Routes(routes)) if routes == [Route::Direct]
        ));
    }
}
