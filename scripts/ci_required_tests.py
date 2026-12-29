#!/usr/bin/env python3
"""Fail unless the tests that count on this platform ran once and passed.

    ci_required_tests.py workspace|probe REPORT
    ci_required_tests.py --check-sources

REPORT is nextest's JUnit report of the whole workspace, or of the probe of
straumr-tls (tests/probe.rs with `straumr_probe`). A test that a `cfg` takes away, or that skips
itself, fails nothing by that, so the tests that show the platform's own code at
work are named here. A test is named as nextest prints it, by its binary and
its path. Also lists the tests that said they skipped something, since nextest
does not show the output of a test that passed.
"""

import platform
import re
from pathlib import Path
import sys
import tomllib
import xml.etree.ElementTree as ElementTree

OUTPUT = {"system-out", "system-err"}

EVERYWHERE = [
    "straumr-tls::system http::system_ureq",
    "straumr-tls::system system_handshakes",
    # Only a recent enough OpenSSL can do this one.
    "straumr-tls::openssl openssl_staples_for_the_whole_chain",
    # Socket options and pipes, which each system has in its own way.
    "straumr-http::keepalive a_dialled_socket_has_the_keepalive_asked_for",
    "straumr-http::keepalive a_dialled_socket_has_the_keepalive_asked_for_on_tokio",
    "straumr-server::keepalive an_accepted_socket_has_the_keepalive_asked_for",
    "straumr-family-tests::sftp_process a_process_that_fails_says_why",
    "straumr-family-tests::sftp_process a_process_that_never_stops_writing_is_given_up_on_time",
    "straumr-family-tests::sftp_process stderr_is_let_go_while_a_descendant_holds_it",
    "straumr-family-tests::sftp_process stderr_is_let_go_while_a_descendant_holds_it_on_tokio",
    # What the probe runs as well, here in the crate as it is published.
    "straumr-tls::probe a_client_whose_own_key_fails_shows_no_certificate",
    "straumr-tls::probe full_records_arrive_in_both_versions",
    "straumr-tls::probe issuing_with_pss_is_repeatable",
    "straumr-tls::probe mldsa87_fragmented_mutual_authentication_after_retry",
    "straumr-tls::probe the_suites_offered_do_not_vary",
]

# The certificate checks of CryptoAPI and Security.framework. The fixtures give
# SystemTrust their own roots.
VERIFIERS = [
    "straumr-tls system::tests::system_extra_root_limits",
    "straumr-tls system::tests::system_hostname_exemption",
    "straumr-tls system::tests::system_private_root",
    "straumr-tls system::tests::system_self_signed_server",
    "straumr-tls system::tests::system_stapled_response",
]

# The one list of the programs that the tests run. The workflows install them and leave
# it to this test to say what is missing. Windows has fewer.
PEERS = ["straumr-test-support host_peers_are_installed"]

# By `sys.platform`.
REQUIRED = {
    "linux": EVERYWHERE + PEERS + [
        # The local gate builds for the CPU of its machine, which this leaves out.
        "straumr-crypto cpu::tests::build_stays_within_sandy_bridge",
        "straumr-tls::system http::system_ureq_hostname_exemption",
        # epoll here.
        "straumr-server web::park::tests::native_backend",
        "straumr-sftp::suite openssh::a_key_opens_a_working_session",
    ],
    "darwin": EVERYWHERE + PEERS + VERIFIERS + [
        # Only CFNetwork itself can say what an exception to the proxy covers.
        "straumr-proxy system::cfnetwork::tests::exceptions_cover_what_cfnetwork_says",
        # Nowhere else is a PAC script in the settings read and run.
        "straumr-proxy system::cfnetwork::tests::a_script_in_the_settings_is_asked",
        "straumr-proxy system::cfnetwork::tests::a_text_script_without_an_end_runs_out_of_time",
        # The Arm instructions themselves. Elsewhere the kernel runs over a model.
        "straumr-crypto hash::sha512_arm::tests::instructions_match_the_model_and_the_standard",
        "straumr-crypto hash::sha512::tests::every_kernel_matches_the_textbook_loop",
        "straumr-crypto hash::sha512::tests::dispatched_digest_at_every_level",
        "straumr-server web::park::tests::native_backend",
        "straumr-server web::park::tests::parks_expires_notifies_and_stops",
    ],
    "win32": EVERYWHERE + VERIFIERS + [
        "straumr-tls system::tests::on_windows::system_many_checks",
        "straumr-tls system::tests::on_windows::system_verification_time",
        # Nothing but the permissions of Windows can say who may read the file.
        "straumr-tls tls::keylog::windows::tests::file_keylog_does_not_follow_a_link",
        "straumr-tls tls::keylog::windows::tests::file_keylog_is_private_in_an_open_directory",
        "straumr-tls tls::keylog::windows::tests::file_keylog_refuses_what_others_may_read",
    ],
}

# The tests that exist only with `straumr_probe`.
PROBE = [
    "straumr-tls::probe a_level_ends_with_what_ran_under_it",
    "straumr-tls::probe deterministic_pss_issuance_does_not_repeat_the_blinding",
]
PROBE_X86_64 = [
    "straumr-tls::probe mldsa_on_baseline_and_avx2_without_aes",
    "straumr-tls::probe tls_gcm_dispatch",
]

# By kind of report, `sys.platform` and architecture: those of the workflows.
KINDS = {
    "workspace": {
        ("linux", "x86_64"): REQUIRED["linux"],
        ("darwin", "aarch64"): REQUIRED["darwin"],
        ("win32", "x86_64"): REQUIRED["win32"],
    },
    "probe": {
        ("linux", "x86_64"): PROBE + PROBE_X86_64,
        ("darwin", "aarch64"): PROBE,
        ("win32", "x86_64"): PROBE + PROBE_X86_64,
    },
}
# What `platform.machine` calls them.
ARCHITECTURES = {"AMD64": "x86_64", "arm64": "aarch64"}


def check_probe(root):
    """The probe's tests are named by substring in brokkr.toml, whose lanes run on
    x86-64. A filter that some other test matches too would not miss its own."""
    probed = {test.split()[1] for test in PROBE + PROBE_X86_64}
    source = (root / "crates/straumr-tls/tests/probe.rs").read_text(encoding="utf-8")
    tests = re.findall(r"#\[test\]\n(\s*)fn (\w+)", source)
    if any(indent for indent, _ in tests):
        yield "tests/probe.rs: a test in a module, which the reports name by its path"
    names = [name for _, name in tests]
    behind = re.findall(r"#\[cfg\([^\n]*straumr_probe[^\n]*\]\n#\[test\]\nfn (\w+)", source)
    if set(behind) != probed:
        yield f"tests/probe.rs: not the tests listed for the probe: {sorted(set(behind) ^ probed)}"
    for name in sorted(probed):
        matches = [other for other in names if name in other]
        if matches != [name]:
            yield f"tests/probe.rs: {name} matches {matches}"
    ordinary = {test.split()[1] for test in EVERYWHERE if test.startswith("straumr-tls::probe ")}
    if ordinary != set(names) - set(behind):
        yield f"tests/probe.rs: not the tests listed for the workspace: {sorted(ordinary ^ (set(names) - set(behind)))}"
    config = tomllib.loads((root / "brokkr.toml").read_text(encoding="utf-8"))
    lanes = [check for check in config["check"] if "straumr_probe" in check.get("rustflags", [])]
    if len(lanes) != 3:
        yield f"brokkr.toml: {len(lanes)} lanes with straumr_probe, not 3"
    for lane in lanes:
        if sorted(lane.get("only", [])) != sorted(probed):
            yield f"brokkr.toml: {lane['name']} does not name the probe's tests"


def check_sources():
    # CI still checks the full module path, cfgs and actual execution.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from workspace import ROOT, report, workspace

    members = workspace()
    names = {}
    errors = []
    for test in sorted({test for kind in KINDS.values() for tests in kind.values() for test in tests}):
        binary, path = test.split()
        crate, _, integration = binary.partition("::")
        if binary not in names:
            kind = "test" if integration else "lib"
            targets = [Path(target["src_path"]) for target in members.get(crate, {}).get("targets", [])
                       if kind in target["kind"] and (not integration or target["name"] == integration)]
            names[binary] = set()
            for target in targets:
                # A main.rs has its directory to itself. Beside others are other binaries.
                alone = integration and target.name != "main.rs"
                files = [target] if alone else target.parent.rglob("*.rs")
                for file in files:
                    text = file.read_text(encoding="utf-8")
                    # The park backend tests are generated by backend!(name, ...).
                    names[binary].update(re.findall(r"\b(?:fn\s+|backend!\(\s*)(\w+)", text))
        if path.split("::")[-1] not in names[binary]:
            errors.append(f"required CI test missing from sources: {test}")
    errors.extend(check_probe(ROOT))
    return report(errors, "ci test names ok")


def main():
    if sys.argv[1:] == ["--check-sources"]:
        return check_sources()
    # The Windows console encoding cannot hold everything a test may print.
    sys.stdout.reconfigure(errors="backslashreplace")
    if len(sys.argv) != 3 or sys.argv[1] not in KINDS:
        print(__doc__, file=sys.stderr)
        return 2
    kind, report = sys.argv[1:]
    machine = platform.machine()
    here = sys.platform, ARCHITECTURES.get(machine, machine)
    if here not in KINDS[kind]:
        print(f"No tests are named for {here}", file=sys.stderr)
        return 2

    results = {}
    skipped = set()
    for case in ElementTree.parse(report).getroot().iter("testcase"):
        test = f"{case.get('classname')} {case.get('name')}"
        # A testcase that passed the first time holds nothing but its output.
        faults = [f"{child.tag} ({child.get('type')})"
                  for child in case if child.tag not in OUTPUT]
        results.setdefault(test, []).append(faults)
        for child in case:
            if child.tag in OUTPUT:
                for line in (child.text or "").splitlines():
                    if line.startswith("SKIPPED:"):
                        print(f"{test}: {line}")
                        skipped.add(test)

    missing = False
    for test in KINDS[kind][here]:
        runs = results.get(test, [])
        if runs == [[]] and test not in skipped:
            print(f"passed: {test}")
            continue
        missing = True
        if not runs:
            why = "it did not run"
        elif len(runs) > 1:
            why = f"reported {len(runs)} times"
        else:
            why = ", ".join(runs[0]) or "it skipped something"
        print(f"Required test did not pass: {test}: {why}")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
