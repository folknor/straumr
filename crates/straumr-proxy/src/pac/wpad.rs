//! Where WPAD looks: the URL in the DHCP lease, then `wpad` in the domains
//! this machine is in.
use crate::system::process::run;

/// Whether the search must stop at `domain`. Anyone could register
/// `wpad.co.uk` and serve every machine under it a PAC script, so the search
/// never reaches a public suffix. With the `public-suffix` feature that is
/// straumr-tls's ICANN Public Suffix List; without it no multi-label suffix
/// is known, so only names of three labels or more are searched.
fn stops_at(domain: &str) -> bool {
    if cfg!(feature = "public-suffix") {
        straumr_tls::tls::is_public_suffix(domain)
    } else {
        domain.split('.').count() < 3
    }
}
/// Parent domains, nearest first, up to the first public suffix.
fn domains(fqdn: &str) -> Vec<String> {
    let fqdn = fqdn.trim_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = fqdn.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return Vec::new();
    }
    (1..labels.len())
        .map(|i| labels[i..].join("."))
        .take_while(|domain| !stops_at(domain))
        .collect()
}
/// DHCP option 252 in `nmcli -t -f DHCP4,DHCP6 device show`.
fn leased(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            let (name, value) = rest.split_once('=')?;
            let value = value.trim().trim_matches('"').replace("\\:", ":");
            let known = ["wpad", "wpad_url", "private_252", "option_252"];
            let url = value.starts_with("http://") || value.starts_with("https://");
            (key.contains(".OPTION[") && url && known.contains(&name.trim())).then_some(value)
        })
        .collect()
}
// These files are the portable backend's hostname sources. If the local
// hostname lacks a domain, the first configured search domain supplies it.
fn fqdn() -> Option<String> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()?;
    let name = name.trim();
    if name.contains('.') {
        return Some(name.into());
    }
    let resolv = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    let domain = resolv.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        matches!(words.next()?, "search" | "domain").then(|| words.next())?
    })?;
    Some(format!("{name}.{domain}"))
}

pub(super) fn discover(budget: &crate::tuning::Budget) -> Vec<String> {
    let args = ["-t", "-f", "DHCP4,DHCP6", "device", "show"];
    let dhcp = run("nmcli", &args, budget.remaining()).ok().flatten();
    candidates(
        fqdn().as_deref(),
        dhcp.as_ref().map_or("", |out| out.as_str()),
    )
}

fn candidates(name: Option<&str>, dhcp: &str) -> Vec<String> {
    let mut urls = leased(dhcp);
    urls.extend(
        domains(name.unwrap_or_default())
            .into_iter()
            .map(|d| format!("http://wpad.{d}/wpad.dat")),
    );
    urls
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dhcp_precedes_candidates_from_the_host_domain() {
        let dhcp = "DHCP4.OPTION[1]:wpad = http://lease.example/wpad.dat";
        let leased = "http://lease.example/wpad.dat";
        assert_eq!(candidates(None, dhcp), [leased]);
        let all = candidates(Some("machine.office.corp.example.com"), dhcp);
        assert_eq!(all[0], leased);
        assert_eq!(all[1], "http://wpad.office.corp.example.com/wpad.dat");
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
        assert_eq!(
            domains("pc.city.kawasaki.jp"),
            ["city.kawasaki.jp", "kawasaki.jp"]
        );
        for none in [
            "pc.com",
            "pc",
            "",
            "pc.co.uk",
            "pc.k12.ca.us",
            "pc.ca.us",
            "pc.foo.kawasaki.jp",
            "pc..example.com",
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
    fn leases() {
        let output = "DHCP4.OPTION[1]:domain_name = http://not/this\n\
            DHCP4.OPTION[2]:wpad = http://wpad.corp/wpad.dat\n\
            DHCP4.OPTION[3]:wpad = \n\
            DHCP6.OPTION[1]:private_252 = https\\://p.corp/p.pac\n\
            IP4.ADDRESS[1]:10.0.0.5/24\n";
        assert_eq!(
            leased(output),
            ["http://wpad.corp/wpad.dat", "https://p.corp/p.pac"]
        );
    }
}
