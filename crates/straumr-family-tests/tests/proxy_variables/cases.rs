//! One isolated environment per comparison. The target is the URL before any routing.
pub(super) struct Row {
    pub variables: &'static [(&'static str, &'static str)],
    pub target: &'static str,
    pub ours: &'static str,
    pub ureq: &'static str,
}

const fn row(
    variables: &'static [(&'static str, &'static str)],
    target: &'static str,
    ours: &'static str,
    ureq: &'static str,
) -> Row {
    Row {
        variables,
        target,
        ours,
        ureq,
    }
}

const ONE: &str = "http://one.test:8080";
const TWO: &str = "http://two.test:8080";
const HTTP: &str = "http://example.com";
const HTTPS: &str = "https://example.com";
const DIRECT: &str = "direct";

pub(super) const PORTABLE: &[Row] = &[
    row(&[("HTTP_PROXY", "")], HTTP, DIRECT, DIRECT),
    row(&[("HTTP_PROXY", ONE)], HTTPS, DIRECT, ONE),
    row(&[("HTTPS_PROXY", ONE)], HTTP, DIRECT, ONE),
    row(&[("HTTP_PROXY", ONE), ("HTTPS_PROXY", TWO)], HTTP, ONE, TWO),
    row(&[("HTTPS_PROXY", ONE), ("ALL_PROXY", TWO)], HTTPS, ONE, TWO),
    row(
        &[("HTTPS_PROXY", "ftp://one.test"), ("HTTP_PROXY", TWO)],
        HTTPS,
        "fails",
        TWO,
    ),
    row(&[("HTTPS_PROXY", "ftp://one.test")], HTTPS, "fails", DIRECT),
    row(
        &[("HTTP_PROXY", ONE), ("REQUEST_METHOD", "GET")],
        HTTP,
        DIRECT,
        ONE,
    ),
    row(&[("ALL_PROXY", ONE)], "http://127.0.0.1", DIRECT, ONE),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "example.com")],
        HTTPS,
        DIRECT,
        DIRECT,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "example.com")],
        "https://a.example.com",
        DIRECT,
        ONE,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", ".example.com")],
        "https://a.example.com",
        DIRECT,
        DIRECT,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", ".example.com")],
        HTTPS,
        DIRECT,
        ONE,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "example.com:443")],
        HTTPS,
        DIRECT,
        ONE,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "[2001:db8::1]:443")],
        "https://[2001:db8::1]",
        DIRECT,
        ONE,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "[2001:db8::1]:443")],
        "https://[2001:db8::1]:8443",
        ONE,
        ONE,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "10.0.0.0/8")],
        "https://10.1.2.3",
        DIRECT,
        ONE,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "other.test, example.com")],
        HTTPS,
        DIRECT,
        DIRECT,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "other.test example.com")],
        HTTPS,
        DIRECT,
        ONE,
    ),
    row(
        &[("ALL_PROXY", ONE), ("NO_PROXY", "other.test")],
        HTTPS,
        ONE,
        ONE,
    ),
    row(
        &[("ALL_PROXY", "socks://one.test:1080")],
        HTTPS,
        "socks4://one.test:1080",
        "socks5://one.test:1080",
    ),
];

// Only Unix can represent both spellings at once.
#[cfg(unix)]
const BOTH_SPELLINGS: &[Row] = &[
    row(
        &[
            ("HTTP_PROXY", "http://upper.test:80"),
            ("http_proxy", "http://lower.test:80"),
        ],
        HTTP,
        "http://upper.test:80",
        "http://upper.test:80",
    ),
    row(
        &[("HTTP_PROXY", ""), ("http_proxy", "http://lower.test:80")],
        HTTP,
        "http://lower.test:80",
        "http://lower.test:80",
    ),
];

pub(super) fn rows() -> impl Iterator<Item = &'static Row> {
    let rows = PORTABLE.iter();
    #[cfg(unix)]
    let rows = rows.chain(BOTH_SPELLINGS);
    rows
}
