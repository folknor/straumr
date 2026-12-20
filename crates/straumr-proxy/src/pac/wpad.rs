//! Where WPAD looks: the URL in the DHCP lease, then `wpad` in the domains
//! this machine is in.
use crate::system::process::run;
use std::time::Duration;

/// Labels that country registries sell names under. Anyone could register
/// `wpad.co.uk`, so the search stops below them.
const REGISTRY: &[&str] = &[
    "ac", "ad", "asn", "biz", "co", "com", "ed", "edu", "firm", "gen", "go", "gob", "gov", "govt",
    "gr", "id", "idv", "ind", "info", "lg", "ltd", "me", "mil", "muni", "ne", "net", "nhs", "nom",
    "or", "org", "pe", "per", "plc", "police", "re", "res", "sch", "school", "web",
];
/// Parent domains, nearest first, without any that is a public suffix.
fn domains(fqdn: &str) -> Vec<String> {
    let fqdn = fqdn.trim_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = fqdn.split('.').collect();
    (1..labels.len())
        .map(|i| &labels[i..])
        .take_while(|rest| match rest {
            [_] => false,
            [second, top] => top.len() != 2 || !REGISTRY.contains(second),
            _ => true,
        })
        .map(|rest| rest.join("."))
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

pub(super) fn candidates(timeout: Duration) -> Vec<String> {
    let args = ["-t", "-f", "DHCP4,DHCP6", "device", "show"];
    let mut urls = match run("nmcli", &args, timeout) {
        Ok(Some(out)) => leased(&out),
        _ => Vec::new(),
    };
    urls.extend(
        domains(&fqdn().unwrap_or_default())
            .into_iter()
            .map(|d| format!("http://wpad.{d}/wpad.dat")),
    );
    urls
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_search_stays_inside_the_organisation() {
        assert_eq!(
            domains("pc.eng.corp.example.com."),
            ["eng.corp.example.com", "corp.example.com", "example.com"]
        );
        assert_eq!(domains("pc.example.CO.uk"), ["example.co.uk"]);
        for none in ["pc.com", "pc", "", "pc.co.uk"] {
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
