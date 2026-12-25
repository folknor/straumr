// A small PAC script of a company: its own names and private addresses go direct, one
// partner has a proxy of its own, and everything else has a first and a second one. All
// names are made up. No function that needs DNS or an address of this host is used.
//
// expect http://intranet/ => DIRECT
// expect https://wiki.corp.example/page => DIRECT
// expect http://10.1.2.3/ => DIRECT
// expect http://192.168.7.7:8080/status => DIRECT
// expect http://203.0.113.9/ => PROXY proxy.corp.example:8080; PROXY backup.corp.example:8080; DIRECT
// expect https://api.vendor.example/ => PROXY vendor-proxy.corp.example:8080; DIRECT
// expect http://api.vendor.example/v1 => PROXY proxy.corp.example:8080; PROXY backup.corp.example:8080; DIRECT
// expect https://www.elsewhere.example/ => PROXY proxy.corp.example:8080; PROXY backup.corp.example:8080; DIRECT
function FindProxyForURL(url, host) {
    if (isPlainHostName(host) || dnsDomainIs(host, ".corp.example")) {
        return "DIRECT";
    }
    if (/^[0-9.]+$/.test(host) &&
        (isInNet(host, "10.0.0.0", "255.0.0.0") ||
         isInNet(host, "192.168.0.0", "255.255.0.0"))) {
        return "DIRECT";
    }
    if (shExpMatch(host, "*.vendor.example") &&
        shExpMatch(url, "https://*")) {
        return "PROXY vendor-proxy.corp.example:8080; DIRECT";
    }
    return "PROXY proxy.corp.example:8080; PROXY backup.corp.example:8080; DIRECT";
}
