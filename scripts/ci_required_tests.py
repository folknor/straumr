#!/usr/bin/env python3
"""Fail unless the tests that count on this platform ran once and passed.

    ci_required_tests.py REPORT

REPORT is nextest's JUnit report. A test that a `cfg` takes away, or that skips
itself, fails nothing by that, so the tests that show the platform's own code at
work are named here. A test is named as nextest prints it, by its binary and
its path. Also lists the tests that said they skipped something, since nextest
does not show the output of a test that passed.
"""

import sys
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
]

# The certificate checks of CryptoAPI and Security.framework. The fixtures give
# SystemTrust their own roots.
VERIFIERS = [
    "straumr-tls system::tests::system_hostname_exemption",
    "straumr-tls system::tests::system_private_root",
    "straumr-tls system::tests::system_self_signed_server",
    "straumr-tls system::tests::system_stapled_response",
]

# By `sys.platform`.
REQUIRED = {
    "linux": EVERYWHERE + [
        # The local gate builds for the CPU of its machine, which this leaves out.
        "straumr-tls cpu::tests::build_stays_within_sandy_bridge",
        "straumr-tls::system http::system_ureq_hostname_exemption",
        # epoll here.
        "straumr-server web::park::tests::native_backend",
        "straumr-sftp::openssh a_key_opens_a_working_session",
    ],
    "darwin": EVERYWHERE + VERIFIERS + [
        # Only CFNetwork itself can say what an exception to the proxy covers.
        "straumr-proxy system::cfnetwork::tests::exceptions_cover_what_cfnetwork_says",
        # Nowhere else is a PAC script in the settings read and run.
        "straumr-proxy system::cfnetwork::tests::a_script_in_the_settings_is_asked",
        "straumr-proxy system::cfnetwork::tests::a_text_script_without_an_end_runs_out_of_time",
        # The Arm instructions themselves. Elsewhere the kernel runs over a model.
        "straumr-tls hash::sha512_arm::tests::instructions_match_the_model_and_the_standard",
        "straumr-tls hash::sha512::tests::every_kernel_matches_the_textbook_loop",
        "straumr-tls hash::sha512::tests::dispatched_digest_at_every_level",
        "straumr-server web::park::tests::native_backend",
        "straumr-server web::park::tests::parks_expires_notifies_and_stops",
    ],
    "win32": EVERYWHERE + VERIFIERS + [
        "straumr-tls system::tests::on_windows::system_many_checks",
        "straumr-tls system::tests::on_windows::system_verification_time",
    ],
}


def main():
    # The Windows console encoding cannot hold everything a test may print.
    sys.stdout.reconfigure(errors="backslashreplace")
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    if sys.platform not in REQUIRED:
        print(f"No tests are named for {sys.platform}", file=sys.stderr)
        return 2

    results = {}
    skipped = set()
    for case in ElementTree.parse(sys.argv[1]).getroot().iter("testcase"):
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
    for test in REQUIRED[sys.platform]:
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
