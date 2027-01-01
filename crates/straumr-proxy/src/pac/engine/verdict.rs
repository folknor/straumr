//! What the answers of CFNetwork mean, apart from the calls themselves, so that it is tested
//! on every host.
use crate::error::{LookupResult as Result, NativeErrorDomain, NativePacFailure};
use crate::pac::Pac;
use crate::pac_source::Source;
use crate::proxy::Route;

/// How one evaluation ended.
#[derive(Debug)]
pub(super) enum Outcome {
    /// The bounded answer decoded while the native array was live.
    Answered(Result<Vec<Route>>),
    Failed {
        domain: String,
        code: isize,
    },
    /// Neither an answer nor an error.
    Silent,
    /// What would have brought the answer is gone.
    Lost,
    /// A text was not copied to Core Foundation or from it. CFNetwork was not asked, or nobody
    /// knows all of its answer.
    NoCopy,
    /// The time ran out. Nobody knows whether the script was running.
    Expired,
}

/// Only an error that says there was no way to a script makes it unreachable.
/// Everything else is an error, or a script that ran and failed could be
/// passed over. So is every error of a script given as text, which is there
/// already, whatever its own lookups may have met. That includes `kCFErrorPACFileError` (308), which is reported
/// for a script that cannot be loaded and for one that cannot be run.
pub(super) fn judge(outcome: Outcome, source: &Source) -> Result<Pac> {
    let failure = match outcome {
        Outcome::Answered(routes) => return routes.map(Pac::Routes),
        Outcome::Failed { domain, code } => {
            let domain = match domain.as_str() {
                "NSURLErrorDomain" => NativeErrorDomain::Url,
                "kCFErrorDomainCFNetwork" => NativeErrorDomain::CfNetwork,
                _ => NativeErrorDomain::Other,
            };
            // Detect can mean a DHCP location as well as a guessed host.
            // Neither the source nor a generic PAC error establishes that a
            // guess returned 404, 410 or 421. Treating it as absent could
            // bypass a named or broken script and send traffic directly.
            if !matches!(source, Source::Text(_)) && unreachable(domain, code) {
                return Ok(Pac::Unreachable(
                    crate::error::PacUnreachable::CfNetwork { domain, code },
                    Default::default(),
                ));
            }
            NativePacFailure::CfNetwork { domain, code }
        }
        Outcome::Silent => NativePacFailure::NoCfNetworkAnswer,
        Outcome::Lost => NativePacFailure::CfNetworkCallbackLost,
        Outcome::NoCopy => NativePacFailure::CoreFoundationCopy,
        Outcome::Expired => NativePacFailure::CfNetworkWait,
    };
    Err(source.native_failure(failure))
}

fn unreachable(domain: NativeErrorDomain, code: isize) -> bool {
    match (domain, code) {
        // Host not found, connection refused or connection lost. A resolver
        // error (2 or -1006) and offline (-1009) say nothing about the server.
        (NativeErrorDomain::CfNetwork, 1) => true,
        (NativeErrorDomain::Url | NativeErrorDomain::CfNetwork, -1005..=-1003) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LookupError as Error, PacFailureCause, ScriptFailure, pac::answer::collect};

    fn named() -> Source {
        Source::Location("http://w/p".into())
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
            (URL, -1006, false),
            (URL, -1009, false),
            (OWN, -1003, true),
            (OWN, -1009, false),
            (OWN, 1, true),
            (OWN, 2, false),
            (OWN, -1006, false),
            (URL, 1, false),
            (URL, 2, false),
            (OWN, 308, false),
            (OWN, 404, false),
            (URL, 404, false),
            (OWN, 309, false),
            (URL, -1001, false),
            (URL, -1002, false),
            (URL, -1011, false),
            (URL, -1202, false),
            ("NSPOSIXErrorDomain", 61, false),
            ("NSPOSIXErrorDomain", 1, false),
            ("", -1003, false),
        ] {
            // A script that is there already is never out of reach.
            for (source, expected) in [
                (named(), expected),
                (Source::Detect, expected),
                (Source::Text("".into()), false),
            ] {
                let failed = Outcome::Failed {
                    domain: domain.into(),
                    code,
                };
                match judge(failed, &source) {
                    // The code is told either way.
                    Ok(Pac::Unreachable(why, _)) => {
                        assert!(expected, "{source:?} {domain} {code}");
                        assert!(matches!(
                            why,
                            crate::PacUnreachable::CfNetwork { code: told, .. } if told == code
                        ));
                    }
                    Err(Error::PacLookup { cause, .. }) => {
                        assert!(!expected, "{source:?} {domain} {code}");
                        assert!(matches!(
                            *cause,
                            PacFailureCause::Native(NativePacFailure::CfNetwork {
                                code: told, ..
                            }) if told == code
                        ));
                    }
                    other => panic!("{source:?} {domain} {code}: {other:?}"),
                }
            }
        }
        assert!(matches!(
            judge(Outcome::Silent, &named()),
            Err(Error::PacLookup { cause, .. })
                if matches!(*cause, PacFailureCause::Native(NativePacFailure::NoCfNetworkAnswer))
        ));
        assert!(matches!(
            judge(Outcome::Lost, &named()),
            Err(Error::PacLookup { cause, .. })
                if matches!(*cause, PacFailureCause::Native(NativePacFailure::CfNetworkCallbackLost))
        ));
        // That is of this host, and no word about the script.
        for source in [named(), Source::Detect, Source::Text("".into())] {
            let error = judge(Outcome::NoCopy, &source).err().unwrap();
            assert_eq!(error.cause(), crate::model::ProxyLookupFailure::Host);
            assert!(matches!(
                error,
                Error::PacLookup { cause, .. }
                    if matches!(*cause, PacFailureCause::Native(NativePacFailure::CoreFoundationCopy))
            ));
        }
        use crate::{NativeSettingsFailure::CoreFoundationCopy, model::ProxyLookupFailure};
        let settings = Error::MacOsSettings(CoreFoundationCopy);
        assert_eq!(settings.cause(), ProxyLookupFailure::Host);
        let (_, told) = settings.settings_summary();
        assert_eq!(told, crate::model::ProxySettingsFailure::CoreFoundationCopy);
        assert!(matches!(
            judge(Outcome::Expired, &named()),
            Err(Error::PacLookup { cause, .. })
                if matches!(*cause, PacFailureCause::Native(NativePacFailure::CfNetworkWait))
        ));
    }

    #[test]
    fn an_answer_without_a_usable_route_is_an_error() {
        let bad = Err(crate::PacRejection::Endpoint);
        for routes in [
            vec![],
            vec![bad.clone()],
            vec![bad.clone(), Ok(Route::Direct)],
        ] {
            assert!(matches!(
                judge(
                    Outcome::Answered(collect(routes).map(crate::PacAnswer::into_routes)),
                    &named()
                ),
                Err(Error::Script(ScriptFailure::UnusableAnswer))
            ));
        }
        assert!(matches!(
            judge(Outcome::Answered(collect([Ok(Route::Direct), bad]).map(crate::PacAnswer::into_routes)), &named()),
            Ok(Pac::Routes(routes)) if routes == [Route::Direct]
        ));
    }
}
