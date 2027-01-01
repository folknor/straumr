//! Proxy defaults and fixed resource limits. A resolver cannot resize
//! process-wide pools that other resolvers are already using.
use std::time::Duration;

#[cfg(feature = "pac")]
mod inputs;
#[cfg(all(feature = "pac", any(test, not(any(windows, target_os = "macos")))))]
pub(crate) use inputs::HostName;
#[cfg(feature = "pac")]
pub use inputs::{PacInputs, PacNameFailure};

pub(crate) const ADMISSION_WAIT: Duration = Duration::from_secs(120);
pub(crate) const RESOLVER_CALLERS: usize = 256;
pub(crate) const TOTAL_CALLERS: usize = 4096;

/// Resolver reports retained while delivery stalls. One additional
/// summary counts omitted reports. Distinct failures have their own cap.
pub(crate) mod news {
    pub(crate) const QUEUED: usize = 256;
    pub(crate) const CAUSES: usize = 32;
}

pub(crate) mod handshake {
    pub(crate) const HEAD_BYTES: usize = 16 << 10;
    pub(crate) const HANDSHAKE_BYTES: usize = 128 << 10;
    pub(crate) const LOGIN_REQUESTS: usize = 6;
    pub(crate) const HANDSHAKE_READ_SIZE: usize = 4096;
}

// PAC answers also come from native engines without the portable engine.
pub(crate) const PAC_ROUTES: usize = 32;
pub(crate) const PAC_PLACE_BYTES: usize = 300;

pub(crate) mod glob {
    pub(crate) const GLOB_POLL: u64 = 1 << 16;
    pub(crate) const GLOB_FIRST: usize = 1 << 8;
    /// Both window sizes grow to fit twice the literal being sought.
    pub(crate) const GLOB_WIDEST: usize = 1 << 16;
    const _: () = assert!(GLOB_FIRST <= GLOB_WIDEST);
}

pub(crate) const SETTINGS_FAILURE_TTL: Duration = Duration::from_secs(30);
pub(crate) const SETTINGS_REFRESH: Duration = Duration::from_secs(60);
pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) const NM_ATTEMPTS: usize = 2;
#[cfg(any(all(unix, not(target_os = "macos")), test))]
pub(crate) const NM_BATCH: usize = 64;
pub(crate) const SOCKS_ADDRESSES: usize = 4;
#[cfg(any(
    all(unix, any(test, not(target_os = "macos"))),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod helper {
    pub(crate) const OUTPUT: usize = 1 << 20;
    pub(crate) const READERS: usize = crate::tuning::BLOCKING_READERS;
}

pub(crate) mod login {
    use std::time::Duration;
    /// Initial allocation only. The header grows with its fields.
    pub(crate) const DIGEST_HEADER_BYTES: usize = 512;
    pub(crate) const LOGIN_SWEEP: usize = 64;
    pub(crate) const LOGIN_CAPACITY: usize = 1024;
    /// Of the Digest challenges that a login knows and nobody uses, this many are kept, and as
    /// many nonces with their counts.
    pub(crate) const IDLE_NONCES: usize = 16;
    pub(crate) const LOGIN_BACKOFF: Duration = Duration::from_secs(64);

    /// The first doubt costs two seconds, then twice as much each time.
    /// Even without a maximum, a login is slowed, never shut out for good.
    pub(crate) fn login_delay(doubts: u32, maximum: straumr_base::time::Timeout) -> Duration {
        maximum
            .budget()
            .capped(Duration::from_secs(1 << doubts.min(63)))
    }

    #[test]
    fn login_delays_double_within_both_limits() {
        for (doubts, seconds) in [(1, 2), (2, 4), (3, 8), (63, 1 << 63), (u32::MAX, 1 << 63)] {
            assert_eq!(
                login_delay(doubts, straumr_base::time::Timeout::Off),
                Duration::from_secs(seconds)
            );
            for cap in [Duration::ZERO, Duration::from_millis(500)] {
                assert_eq!(
                    login_delay(doubts, straumr_base::time::Timeout::After(cap)),
                    cap
                );
            }
        }
    }
}
pub(crate) mod health {
    use std::time::Duration;
    /// Shared history expires independently of any one reader's mark lifetime.
    pub(crate) const SHORT_GAP: Duration = Duration::from_secs(300);
    pub(crate) const DOWN_TTL: Duration = Duration::from_secs(300);
    /// A proxy that is silent for this long is down, whoever's limit ended the wait. A lost SYN
    /// is sent again after a second, so less than that would not tell a proxy that is gone from
    /// one lost packet. It is well below what each of two or three proxies gets of a connect
    /// timeout of 5 seconds. Shorter waits add up to it, see `BUDGETS`.
    pub(crate) const FAIR_WAIT: Duration = Duration::from_millis(1500);
    /// The fair wait begins a class of its own so that budgets below it
    /// cannot contribute to that class.
    /// Exclusive upper bounds of the classes of requests for which waits below `FAIR_WAIT` add up, by the
    /// time that a request has for each of its routes. Finer means that who has a little more
    /// time is less often bound by what others found out with less. Coarser means that the
    /// requests of one client, which differ by what came before the proxy, learn together.
    pub(crate) const BUDGETS: [Duration; 9] = [
        Duration::from_millis(125),
        Duration::from_millis(250),
        Duration::from_millis(500),
        Duration::from_millis(750),
        Duration::from_millis(1000),
        Duration::from_millis(1250),
        FAIR_WAIT,
        Duration::from_millis(2000),
        Duration::from_millis(3000),
    ];
    const _: () = {
        let mut i = 1;
        while i < BUDGETS.len() {
            assert!(BUDGETS[i - 1].as_nanos() < BUDGETS[i].as_nanos());
            i += 1;
        }
    };
    /// Of proxies, and again of what is known of them for single targets.
    pub(crate) const DOWN_CAPACITY: usize = 1024;
}
pub(crate) const LOOKUP_CAPACITY: usize = 16;
// Each independent reader pool can lose a full wave to abandoned reads
// and still serve new lookups. KDE and host files have separate pools.
const BLOCKING_READERS: usize = 64;
const _: () = assert!(BLOCKING_READERS > LOOKUP_CAPACITY);
/// Of the process lookup places, for one resolver. More than one because WinHTTP and CFNetwork
/// evaluate a script for several targets at once.
pub(crate) const LOOKUP_PLACES: usize = 4;
#[cfg(any(
    all(unix, not(target_os = "macos")),
    all(feature = "pac", any(test, not(any(windows, target_os = "macos"))))
))]
pub(crate) mod files {
    /// Each group of settings or host files gets its own permits. A reader can
    /// hold a thread after its caller gives up.
    pub(crate) const READERS: usize = crate::tuning::BLOCKING_READERS;
    /// Shared by the settings files together, or applied to each host file.
    pub(crate) const BYTES: usize = 1 << 20;
}
/// Evaluations of a script by CFNetwork, one for each lookup under way. Each holds
/// a thread, also when it was given up. Well above `LOOKUP_CAPACITY`, since every
/// thread that calls the synchronous interface can have one too.
#[cfg(target_os = "macos")]
pub(crate) const CF_EVALUATIONS: usize = 256;
#[cfg(target_os = "macos")]
const _: () = assert!(CF_EVALUATIONS > LOOKUP_CAPACITY);
/// Native settings reads, including any still running after timeout.
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) const SETTINGS_READERS: usize = BLOCKING_READERS;
pub(crate) const CONNECT_MARGIN: Duration = Duration::from_secs(1);

#[cfg(feature = "pac")]
pub(crate) mod pac {
    use std::time::Duration;

    /// Only report a position for primitive string exceptions up to this many bytes.
    pub(crate) const THROWN_TEXT: usize = 64 << 10;
    // Documentation addresses for local routing decisions. No datagram is sent.
    pub(crate) const PROBE_V4: (&str, &str) = ("0.0.0.0:0", "192.0.2.1:9");
    pub(crate) const PROBE_V6: (&str, &str) = ("[::]:0", "[2001:db8::1]:9");
    pub(crate) const SCRIPT_BYTES: usize = 1 << 20;
    /// Every permitted Latin-1 source can expand to two UTF-8 bytes per byte.
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    pub(crate) const DECODED_SCRIPT_BYTES: usize = 2 * SCRIPT_BYTES;
    /// UTF-16 units, at most three UTF-8 bytes each. Even 32 routes of 300
    /// bytes each leave room for schemes, separators and whitespace.
    pub(crate) const ANSWER_UNITS: usize = 64 << 10;
    /// Allow the large literal searches supported by shExpMatch.
    pub(crate) const ARGUMENT_UNITS: usize = 8 << 20;
    /// One backing store, including capacity reserved for later growth.
    pub(crate) const BUFFER_BYTES: usize = 1 << 20;
    pub(crate) const SCRIPT_STACK: usize = 16 << 20;
    /// Combined scheme, authority and visible path before the question
    /// crosses the worker channel. Includes room for brackets and port.
    pub(crate) const QUESTION_BYTES: usize = 1 << 20;
    pub(crate) const HEAP_BYTES: usize = 32 << 20;
    pub(crate) const STEPS: u64 = 1_000_000;
    // Small deterministic budgets for the synchronous coverage runner.
    pub(crate) mod exercise {
        pub(crate) const BYTES: usize = 64 << 10;
        pub(crate) const STEPS: u64 = 4096;
        pub(crate) const GLOB_STEPS: u64 = 64 << 10;
    }
    pub(crate) const RECURSION: usize = 64;
    #[cfg(any(test, not(target_os = "macos")))]
    pub(crate) const CACHED_SCRIPTS: usize = 8;
    pub(crate) const CACHED_NAMES: usize = 256;
    // Per entry, including names still being resolved and negative answers.
    pub(crate) const DNS_NAME_BYTES: usize = 1024;
    pub(crate) use straumr_host::dns::MAX_ADDRESSES as DNS_ADDRESSES;
    /// How long a name is not asked for again after the resolver could not say anything
    /// about it, if answers are kept for as long.
    pub(crate) const UNKNOWN_NAME_PAUSE: Duration = Duration::from_secs(5);
    pub(crate) const GLOB_STEPS: u64 = 50_000_000;
    pub(crate) const LOOKUPS_PER_CALL: u32 = 32;
    pub(crate) const DNS_WORKERS: usize = 16;
    pub(crate) const SCRIPT_WORKERS: usize = 64;
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    pub(crate) mod fetch {
        pub(crate) const READERS: usize = crate::tuning::BLOCKING_READERS;
        pub(crate) const HOSTNAME_BYTES: usize = 1024;
        pub(crate) const REDIRECTS: usize = 3;
    }
}

/// What holds within one script on the portable PAC engine, for a
/// [`PacScript`](crate::PacScript) as for those of a resolver. Any of them can be
/// `straumr_base::time::Timeout::Off`: that limit is then off, and what would have expired is kept.
#[cfg(feature = "pac")]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PacScriptTuning {
    pub inputs: PacInputs,
    /// For each name that the script looks up. After that the script goes on as if there
    /// were no such name, until the lookup is over.
    pub dns_timeout: straumr_base::time::Timeout,
    /// How long the script is given the same answer for a name, also that it does not
    /// exist. That a name is not known is no answer, and is asked again after five
    /// seconds, or after this if it is shorter.
    pub dns_ttl: straumr_base::time::Timeout,
    /// How long a script that did not answer in time is not asked again.
    pub quarantine: straumr_base::time::Timeout,
}

#[cfg(feature = "pac")]
impl Default for PacScriptTuning {
    fn default() -> Self {
        Self {
            inputs: Default::default(),
            dns_timeout: straumr_base::time::Timeout::After(Duration::from_secs(2)),
            dns_ttl: straumr_base::time::Timeout::After(Duration::from_secs(30)),
            quarantine: straumr_base::time::Timeout::After(Duration::from_secs(30)),
        }
    }
}

/// For the scripts that a resolver loads and keeps on the portable PAC engine. A
/// lifetime of `straumr_base::time::Timeout::Off` keeps what it is for. A script in quarantine without
/// an end is then not asked again while it is kept.
#[cfg(feature = "pac")]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PacTuning {
    pub script: PacScriptTuning,
    /// How long a script is kept.
    pub script_ttl: straumr_base::time::Timeout,
    /// How long a failure to load one is kept.
    pub failure_ttl: straumr_base::time::Timeout,
}

#[cfg(feature = "pac")]
impl Default for PacTuning {
    fn default() -> Self {
        Self {
            script: PacScriptTuning::default(),
            script_ttl: straumr_base::time::Timeout::After(Duration::from_secs(300)),
            failure_ttl: straumr_base::time::Timeout::After(Duration::from_secs(30)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn connector_defaults_follow_dial() {
        use straumr_base::time::Timeout;
        let connect = straumr_dial::socket::DEFAULT_CONNECT_TIMEOUT;
        let settings =
            crate::connector::ProxyConnector::new(crate::resolver::Resolver::builder().build())
                .settings();
        assert_eq!(
            settings.timeout,
            Timeout::After(connect.checked_sub(CONNECT_MARGIN).unwrap())
        );
        assert_eq!(settings.socks_addresses, SOCKS_ADDRESSES);
        assert_eq!(
            settings.keepalive,
            Timeout::After(straumr_dial::socket::DEFAULT_TCP_KEEPALIVE)
        );
    }
}
