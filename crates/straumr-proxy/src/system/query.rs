//! A request determines the executable, its arguments and its exit policy.
use crate::SettingsHelper;
use crate::model::ProxyHelperQuery;

pub(super) const SCHEMA: &str = "org.gnome.system.proxy";

#[derive(Clone, Copy)]
pub(crate) enum Query<'a> {
    Gnome,
    Active,
    Methods(&'a [&'a str]),
    Profile(&'a str),
    #[cfg(any(test, feature = "pac"))]
    Lease,
}
impl<'a> Query<'a> {
    pub(crate) fn program(self) -> SettingsHelper {
        match self {
            Self::Gnome => SettingsHelper::Gsettings,
            #[cfg(any(test, feature = "pac"))]
            Self::Lease => SettingsHelper::LEASE,
            Self::Active | Self::Methods(_) | Self::Profile(_) => SettingsHelper::Nmcli,
        }
    }
    pub(crate) fn purpose(self) -> ProxyHelperQuery {
        match self {
            Self::Gnome => ProxyHelperQuery::GnomeSettings,
            Self::Active | Self::Methods(_) | Self::Profile(_) => {
                ProxyHelperQuery::NetworkManagerSettings
            }
            #[cfg(any(test, feature = "pac"))]
            Self::Lease => ProxyHelperQuery::NetworkManagerLease,
        }
    }
    pub(crate) fn args(self) -> Vec<&'a str> {
        match self {
            Self::Gnome => vec!["list-recursively", SCHEMA],
            Self::Active => vec!["-g", "UUID", "connection", "show", "--active"],
            Self::Methods(ids) => {
                let mut args = vec!["-g", "proxy.method", "connection", "show"];
                for &id in ids {
                    args.extend(["uuid", id]);
                }
                args
            }
            Self::Profile(id) => vec![
                "-g",
                "proxy.method,proxy.pac-url,proxy.pac-script",
                "connection",
                "show",
                "uuid",
                id,
            ],
            #[cfg(any(test, feature = "pac"))]
            Self::Lease => vec!["-t", "-f", "DHCP4,DHCP6", "device", "show"],
        }
    }
}

#[test]
fn each_request_selects_its_program_and_exit_policy() {
    use ProxyHelperQuery::{GnomeSettings, NetworkManagerLease, NetworkManagerSettings};
    for (query, command, purpose) in [
        (Query::Gnome, "gsettings", GnomeSettings),
        (Query::Active, "nmcli", NetworkManagerSettings),
        (Query::Methods(&["a", "b"]), "nmcli", NetworkManagerSettings),
        (Query::Profile("a"), "nmcli", NetworkManagerSettings),
        (Query::Lease, "nmcli", NetworkManagerLease),
    ] {
        assert_eq!(query.program().command(), command);
        assert_eq!(query.purpose(), purpose);
        // A report of a hung one names the program.
        let owner = super::process::owner(crate::model::HelperInvocation::new(purpose));
        assert!(
            matches!(owner, straumr_host::process::ProcessOwner::Helper { name, .. } if name == command)
        );
    }
    assert_eq!(
        Query::Lease.args(),
        ["-t", "-f", "DHCP4,DHCP6", "device", "show"]
    );
}
