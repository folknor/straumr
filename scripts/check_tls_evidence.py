#!/usr/bin/env python3
"""Check that the conformance table of straumr-tls's HANDSHAKE.md names files and
tests that exist, and that the guides in docs/ have the limits of the code.

The table is the crate's list of evidence for the rules of the RFCs. A test that is
renamed or removed would otherwise leave a claim behind that nothing backs. This does
not judge whether a test proves what its row says.

A test of the crate holds the pages that ship with it to the limits. The guides in docs/
do not ship, so they are held to them here.
"""

from pathlib import Path
import re
import sys

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import ROOT, report

TLS = ROOT / "crates/straumr-tls"
PKI = ROOT / "crates/straumr-pki"
TABLE = TLS / "HANDSHAKE.md"
HEADING = "## Conformance evidence"
# The section says that its paths are relative to this.
SOURCES = TLS / "src/tls"

TEST = re.compile(r"""^[ ]*\#\[(?:\w+::)?test(?:\([^\]]*\))?\]\s*
                      (?:\#\[[^\]]*\]\s*|//[^\n]*\s*)*
                      (?:async\s+)?fn\s+(\w+)""", re.M | re.X)
CODE = re.compile(r"`([^`]+)`")

LIMITS = (*sorted((TLS / "src").rglob("limits.rs")), *sorted((PKI / "src").rglob("limits.rs")))
CONSTANT = re.compile(r"\bconst (\w+): ([^=;]+?)\s*=\s*([^;]+);")
FIELD = re.compile(r"^    (\w+): ([^,]+),$", re.M)
TRUST = "docs/tls-trust.md"
TIMEOUTS = "docs/timeouts-and-errors.md"
# How the guides word each limit, by its name in the code. `n` is the number, `plain` the same
# without commas, `kib` and `size` are of bytes, and `hours` of seconds.
EVENTS = "crates/straumr-tls/src/telemetry.rs"
ABANDONED = "crates/straumr-tls/tests/drivers/abandoned_checks.rs"
ROOTS = "crates/straumr-pki/src/roots/installed/load.rs"
POLICY = "crates/straumr-tls/src/tls/policy.rs"
WORDING = [
    ("DEFAULT_MIN_RSA_BITS", POLICY, "RSA from {plain} bits, P-256"),
    ("DEFAULT_MIN_RSA_BITS", POLICY, "profile's own {plain} bits stay"),
    ("DEFAULT_MIN_RSA_BITS", POLICY, "own key can be RSA from {plain}"),
    ("DEFAULT_MIN_RSA_BITS", "docs/security.md", "RSA (>= {plain} bits)"),
    ("DEFAULT_MIN_RSA_BITS", TRUST, "requires RSA keys of at least {plain} bits"),
    ("DEFAULT_MIN_RSA_BITS", TRUST, "RSA below {plain} bits is refused"),
    ("DETAILS", "crates/straumr-pki/src/telemetry.rs", "more than {plain} of them."),
    ("ROOT_BUNDLE_BYTES", ROOTS, "Bundles must be regular files of at most {size}"),
    ("HASHED_ROOT_BYTES", ROOTS, "hashed files /// regular files of at most {size}."),
    ("ABANDONED_VERIFIER_THREADS", ABANDONED, "const LIMIT: usize = {plain};"),
    ("WORKER_REFUSALS_QUIET", ABANDONED, "let quiet = Duration::from_secs({plain});"),
    ("certificates", TRUST, "At most **{n} certificates** in the chain"),
    ("certificate_bytes", TRUST, "At most **{kib} KiB** per certificate"),
    ("chain_bytes", TRUST, "**{kib} KiB** total across the pool"),
    ("DEFAULT_CERTIFICATE_MESSAGE", TRUST, "with what is stapled in it, has at most **{kib} KiB**"),
    ("MAX_CERTIFICATE_MESSAGE", TRUST, "They go up to **{kib} KiB**"),
    ("depth", TRUST, "At most **{n} certificates** below the trust anchor"),
    ("signatures", TRUST, "**{n}** signature verifications, including CRLs"),
    ("signatures", TRUST, "an allowance of **{n}** signature verifications of their own"),
    ("expansions", TRUST, "**{n}** candidate expansions"),
    ("closures", TRUST, "**{n}** complete path closures"),
    ("comparisons", TRUST, "**{n}** name-constraint comparisons"),
    ("EXTENSIONS", TRUST, "At most **{n}** extensions in one list"),
    ("POLICY_ENTRIES", TRUST, "At most **{n}** entries in one `certificatePolicies` or `policyMappings`"),
    ("SCTS", TRUST, "At most **{n}** SCTs in one list"),
    ("RDN_ATTRIBUTES", TRUST, "more than **{n}** attributes"),
    ("OCSP_MAX_AGE", TRUST, "counts for {hours} hours from its `thisUpdate`"),
    ("OCSP_MAX_AGE", TIMEOUTS, "| {hours} hours (`OcspCheckOptions::DEFAULT_MAX_AGE`) |"),
    ("ROOT_BUNDLE_BYTES", TRUST, "Bundles must be regular files of at most {size}."),
    ("HASHED_ROOT_BYTES", TRUST, "Each hashed file must be a regular file of at most {size}."),
    ("REVOCATION_FETCH", TRUST, "with a {n}-second accumulative fetch timeout"),
    ("DETAILS", TIMEOUTS, "`PkiDetailOmitted` if there are more than {n}, since"),
    ("ABANDONED_VERIFIER_THREADS", TRUST, "While {plain} threads work for such handshakes"),
    ("CREW_THREADS", TRUST, "share {n} threads in the whole process"),
    ("GUARANTEED_THREADS", TRUST, "{plain} of them are kept for each"),
    ("DEFAULT_CERTIFICATE_MESSAGE", TIMEOUTS, "`ClientAuth::max_certificate_message` | {size} |"),
    ("MIN_CERTIFICATE_MESSAGE", TIMEOUTS, "stapled to it. From {size} to"),
    ("MAX_CERTIFICATE_MESSAGE", TIMEOUTS, "to {size}. A longer one is `TlsLimit::CertificateMessage`"),
    ("MAX_HANDSHAKE_MESSAGE", TIMEOUTS, "| Handshake message | {size} |"),
    ("MAX_CLIENT_HELLO", TIMEOUTS, "| ClientHello | {size} |"),
    ("MAX_VERSION_SELECTION", TIMEOUTS, "| Version selection | {size} |"),
    ("MAX_HRR_COOKIE_LEN", TIMEOUTS, "| Retry cookie | {size} |"),
    ("MAX_EXTENSIONS", TIMEOUTS, "| Extensions | {plain} |"),
    ("MAX_QUIET_BYTES", TIMEOUTS, "| Quiet bytes | {size} |"),
    ("MAX_QUIET_MESSAGES", TIMEOUTS, "| Quiet messages | {plain} |"),
    ("MAX_EMPTY_RECORDS", TIMEOUTS, "| Empty records | {plain} |"),
    ("MAX_CONSECUTIVE_KEY_UPDATES", TIMEOUTS, "| Key updates | {plain} |"),
    ("MAX_PENDING_PLAINTEXT", TIMEOUTS, "| Unread plaintext | {size} |"),
    ("MAX_PENDING_OUTPUT", TIMEOUTS,
     "| Pending output | {size} | Sealed bytes after `Connection::send` adds to a nonempty queue. "
     "On `Error::OutputBufferFull` nothing was accepted. Drain and retry the whole write. "
     "An empty queue accepts one larger write. This limit does not apply to handshake output. |"),
    ("SIGNER_LISTEN_BYTES", TIMEOUTS, "| Input during a signature | {size} |"),
    ("REJECTED_EARLY_DATA_BUDGET", TIMEOUTS, "| Skipped early data | {size} |"),
    ("CREW_THREADS", TIMEOUTS, "| TLS workers | {plain} |"),
    ("GUARANTEED_THREADS", TIMEOUTS, "| Guaranteed workers | {plain} |"),
    ("CREW_IDLE", TIMEOUTS, "At most {plain} idle workers stay"),
    ("ABANDONED_VERIFIER_THREADS", TIMEOUTS, "| Abandoned checks | {plain} |"),
]


def number(expression):
    """The value of a number, a product or a shift of numbers, alone, as the maximum of a
    `Bound` or in the declared unit of a duration or nonzero count. Anything else is a ValueError."""
    inner = re.fullmatch(r"Bound::new\((.+), TlsLimit::\w+\)|Duration::from_(?:secs|millis|micros)\((.+)\)|NonZeroU32::new\((\d+)\)\.unwrap\(\)",
                         " ".join(expression.split()))
    if inner:
        expression = inner[1] or inner[2] or inner[3]
    shifted = [1]
    for place, part in enumerate(expression.split("<<")):
        product = 1
        for factor in part.split("*"):
            if not re.fullmatch(r"\d[\d_]*", factor.strip()):
                raise ValueError(expression)
            product *= int(factor.strip().replace("_", ""))
        shifted[0] = shifted[0] << product if place else product
    return shifted[0]


def words(value):
    """The forms in which a guide can have a number. One in bytes that is no round number of
    KiB has no such form, and finds nothing."""
    kib, rest = divmod(value, 1024)
    size = f"{value} B" if rest else f"{kib} KiB" if kib % 1024 else f"{kib // 1024} MiB"
    return {
        "n": f"{value:,}",
        "plain": value,
        "kib": f"{value}/1024" if rest else kib,
        "size": size,
        "hours": f"{value}/3600" if value % 3600 else value // 3600,
    }


def guide_errors():
    limits = {}
    for name in LIMITS:
        source = name.read_text(encoding="utf-8")
        for constant, kind, expression in CONSTANT.findall(source):
            fields = FIELD.findall(expression) if kind == "VerifyLimits" else [(constant, expression)]
            for limit, value in fields:
                if limit == "_":
                    continue
                if limit in limits:
                    yield f"{name}: a second {limit}"
                limits[limit] = value
    guides = {name: " ".join((ROOT / name).read_text(encoding="utf-8").split())
              for name in {EVENTS, *(path for _, path, _ in WORDING)}}
    # Check units as well as the numbers. The comment on the pause has no digits in its fraction.
    for name, unit in [("SIGNER_FIRST_PAUSE", "micros"), ("SIGNER_LONGEST_PAUSE", "millis"),
                       ("OCSP_MAX_AGE", "secs")]:
        if not limits[name].startswith(f"Duration::from_{unit}("):
            yield f"{name} must be expressed in {unit}"
    first = number(limits["SIGNER_FIRST_PAUSE"])
    last = number(limits["SIGNER_LONGEST_PAUSE"])
    part = number(limits["SIGNER_PAUSE_PART"])
    if part != 8:
        yield "signer polling prose assumes an eighth"
    row = (f"| Signer polling | {first} µs to {last} ms | Without a descriptor the driver "
           f"waits {first} µs before asking again. Each pause grows by 1/{part} up to {last} ms. |")
    if guides[TIMEOUTS].count(row) != 1:
        yield f"{TIMEOUTS}: expected once: {row!r}"
    signing = (TLS / "src/stream/signing.rs").read_text(encoding="utf-8")
    pause = (f"no more than {first} microseconds and an eighth of the pauses "
             f"before, and never by more than {last} milliseconds")
    if pause not in " ".join(signing.replace("///", "").split()):
        yield f"SignerPause: expected {pause!r}"
    if (limits["WORKER_REFUSALS_QUIET"] != "Duration::from_secs(60)"
            or any("a minute or more" not in guides[path] for path in (EVENTS, TIMEOUTS))):
        yield "worker refusal notices must agree on one minute"
    for path in (PKI / "src").rglob("*.rs"):
        if re.search(r"///.*\b\d+ extensions\b", path.read_text(encoding="utf-8")):
            yield f"{path}: refer to ParseLimit::Extensions"
    for name, guide, wording in WORDING:
        if name not in limits:
            yield f"no limit {name} in the sources of straumr-tls and straumr-pki"
            continue
        try:
            expected = wording.format(**words(number(limits[name])))
        except ValueError:
            yield f"{name}: this script cannot work out {limits[name]!r}"
            continue
        if guides[guide].count(expected) != 1:
            yield f"{guide}: expected once: {expected!r}"


def main():
    tests = set()
    for folder in (TLS / "src", TLS / "tests", PKI / "src", PKI / "tests"):
        for path in folder.rglob("*.rs"):
            tests.update(TEST.findall(path.read_text(encoding="utf-8")))
    errors = list(guide_errors())
    rows = 0
    inside = False
    for number, line in enumerate(TABLE.read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("## "):
            inside = line == HEADING
        if not inside or not line.startswith("|"):
            continue
        cells = line.strip("|").split("|")
        place = f"{TABLE.relative_to(ROOT)}:{number}"
        if len(cells) != 3:
            errors.append(f"{place}: expected three cells")
            continue
        paths, names = CODE.findall(cells[1]), CODE.findall(cells[2])
        if not names:
            # The head of the table and the line below it.
            if rows:
                errors.append(f"{place}: names no test")
            continue
        rows += 1
        for path in paths:
            if not ((PKI / "src" if path.startswith(("pki/", "system/")) else SOURCES) / path).exists():
                errors.append(f"{place}: no file {path}")
        for name in names:
            if name not in tests:
                errors.append(f"{place}: no test {name}")
    if not rows:
        errors.append(f"{TABLE.relative_to(ROOT)}: no table under {HEADING!r}")
    return report(errors, "tls evidence ok")


if __name__ == "__main__":
    sys.exit(main())
