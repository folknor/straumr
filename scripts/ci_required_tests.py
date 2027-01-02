#!/usr/bin/env python3
"""Fail unless the tests that count on this platform ran once and passed.

    ci_required_tests.py workspace|probe REPORT
    ci_required_tests.py --run workspace|probe LOG_DIRECTORY
    ci_required_tests.py --check-sources

REPORT is nextest's JUnit report of the whole workspace, or of the probe of
straumr-tls (tests/probe.rs with `straumr_probe`). A test that a `cfg` takes away, or that skips
itself, fails nothing by that, so the tests that show the platform's own code at
work are named here. A test is named as nextest prints it, by its binary and
its path. Also lists the tests that said they skipped something, since nextest
does not show the output of a test that passed.
"""

import os
import platform
import secrets
import subprocess
import re
from pathlib import Path
import sys
import tomllib
import xml.etree.ElementTree as ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rust_tests import TEST

OUTPUT = {"system-out", "system-err"}

CAPTURE = "straumr-test-base tests::capture_skip_protocol"
# The Rust capture test emits its actual prefix into the report. Require
# that handshake even on a run where no test has a reason to skip.
SKIP_PREFIX = "SKIPPED:"

EVERYWHERE = [
    CAPTURE,
    "straumr-tls::system http::system_ureq",
    "straumr-tls::system system_handshakes",
    "straumr-test-base program::tests::product_arguments_and_binary_pipes",
    "straumr-sftp::suite encrypted::encrypted_setup_idle_eof_and_transfer",
    "straumr-ssh trust::tests::scoped_names_hashes_and_ports",
    "straumr-sftp::suite encrypted::encrypted_opening_checks_endpoint_and_login_before_sftp",
    # Replay the recorded whole-chain response.
    "straumr-tls::openssl openssl_staples_for_the_whole_chain",
    # Socket options and pipes, which each system has in its own way.
    "straumr-dial::keepalive a_dialled_socket_has_the_keepalive_asked_for",
    "straumr-dial::keepalive a_dialled_socket_has_the_keepalive_asked_for_on_tokio",
    "straumr-server::keepalive an_accepted_socket_has_the_keepalive_asked_for",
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
    "straumr-pki system::tests::system_extra_root_limits",
    "straumr-pki system::tests::system_hostname_exemption",
    "straumr-pki system::tests::system_private_root",
    "straumr-pki system::tests::system_self_signed_server",
    "straumr-pki system::tests::system_stapled_response",
]

# By `sys.platform`.
REQUIRED = {
    "linux": EVERYWHERE + [
        # The local gate builds for the CPU of its machine, which this leaves out.
        "straumr-crypto cpu::tests::build_stays_within_sandy_bridge",
        "straumr-tls::system http::system_ureq_hostname_exemption",
        # epoll here.
        "straumr-server blocking::park::tests::backends::native_backend",
    ],
    "darwin": EVERYWHERE + VERIFIERS + [
        "straumr-pki system::macos::decision::tests::trust_settings_stop_at_the_first_decisive_domain",
        # Only CFNetwork itself can say what an exception to the proxy covers.
        "straumr-proxy pac::engine::cfnetwork::tests::exceptions_cover_what_cfnetwork_says",
        # Nowhere else is a PAC script in the settings read and run.
        "straumr-proxy system::macos::store::tests::a_script_in_the_settings_is_asked",
        "straumr-proxy pac::engine::cfnetwork::tests::a_text_script_without_an_end_runs_out_of_time",
        # The Arm instructions themselves. Elsewhere the kernel runs over a model.
        "straumr-crypto cpu::tests::a_mac_has_every_token",
        "straumr-crypto hash::sha512::arm_sha512::tests::instructions_match_the_model_and_the_standard",
        "straumr-crypto hash::sha512::tests::every_kernel_matches_the_textbook_loop",
        "straumr-crypto hash::sha512::tests::dispatched_digest_at_every_level",
        "straumr-server blocking::park::tests::backends::native_backend",
        "straumr-server blocking::park::tests::parks_expires_notifies_and_stops",
        "straumr-server blocking::bell::tests::a_bell_is_rung_until_it_is_drained",
        "straumr-server blocking::endpoint::tests::no_socket_lingers",
        "straumr-server local::tests::a_path_without_a_lock_is_never_removed",
        "straumr-server streaming::runtime::local::tests::a_locked_path_does_not_delay_the_stop",
        "straumr-server::suite callback_cancellation::an_answer_or_the_end_of_the_job_wakes_the_handler",
        "straumr-server streaming::blocking::tests::goodbye::the_close_timeout_ends_a_goodbye_without_room",
        "straumr-server streaming::blocking::tests::goodbye::the_close_timeout_ends_a_goodbye_of_a_session_without_room",
    ],
    "win32": EVERYWHERE + VERIFIERS + [
        "straumr-pki system::tests::on_windows::system_many_checks",
        "straumr-pki system::tests::on_windows::system_verification_time",
        # Nothing but the permissions of Windows can say who may read the file.
        "straumr-tls tls::keylog::windows::tests::effective_token_follows_impersonation",
        "straumr-tls tls::keylog::windows::tests::effective_token_matches_windows_sdk",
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
    tests = list(TEST.finditer(source))
    if any(test["indent"] for test in tests):
        yield "tests/probe.rs: a test in a module, which the reports name by its path"
    names = [test["name"] for test in tests]
    behind = {test["name"] for test in tests
              if re.search(r"#\[cfg\([^\]]*\bstraumr_probe\b", test["attrs"])}
    if behind != probed:
        yield f"tests/probe.rs: not the tests listed for the probe: {sorted(behind ^ probed)}"
    for name in sorted(probed):
        matches = [other for other in names if name in other]
        if matches != [name]:
            yield f"tests/probe.rs: {name} matches {matches}"
    ordinary = {test.split()[1] for test in EVERYWHERE if test.startswith("straumr-tls::probe ")}
    if ordinary != set(names) - behind:
        yield f"tests/probe.rs: not the tests listed for the workspace: {sorted(ordinary ^ (set(names) - behind))}"
    config = tomllib.loads((root / "brokkr.toml").read_text(encoding="utf-8"))
    profiles = {"tls-probe": {}}
    for cpu in ("portable", "sandybridge"):
        profiles[f"tls-probe-{cpu}-cpu"] = {"STRAUMR_TEST_CPU": cpu}
    lanes = [lane for lane in config["check"]
             if lane["name"] in profiles or "straumr_probe" in lane.get("rustflags", [])]
    if sorted(lane["name"] for lane in lanes) != sorted(profiles):
        yield "brokkr.toml: expected exactly one TLS probe per CPU profile"
    for lane in lanes:
        name = lane["name"]
        if (lane.get("packages") != ["straumr-tls"] or lane.get("tests") != ["probe"]
                or lane.get("rustflags") != ["--cfg", "straumr_probe"]
                or lane.get("env", {}) != profiles.get(name)
                or sorted(lane.get("only", [])) != sorted(probed)):
            yield f"brokkr.toml: wrong probe configuration for {name}"

    filters = ["a_long_message_takes_the_stitched_kernel_of_each_level", "cpu_profile_tier"]
    for name, env in profiles.items():
        if env:
            crypto = name.replace("tls-probe", "crypto")
            matches = [lane for lane in config["check"] if lane["name"] == crypto]
            if (len(matches) != 1 or matches[0].get("env") != env
                    or matches[0].get("packages") != ["straumr-crypto"]
                    or matches[0].get("lib_tests") is not True
                    or sorted(matches[0].get("only", [])) != filters):
                yield f"brokkr.toml: wrong CPU sweep for {crypto}"


def workflow_filters(source):
    for binary, test in re.findall(r"binary_id\(=([\w:-]+)\)\s*&\s*test\(=([\w:]+)\)", source):
        yield f"{binary} {test}"


# The CI lists also require tests generated by the park backend and
# crypto kernel macros. Match their test arguments, not arbitrary functions.
ITEM = re.compile(TEST.pattern + r"""|^(?P<space>[ ]*)(?:
    (?:pub(?:\([\w:]+\))?\s+)?mod\s+(?P<module>\w+)\s*\{
    |\}|backend!\(\s*(?P<backend>\w+)
    |(?:\w+::)*kernel_suite!\s*\{\s*fn\s+(?P<kernel>\w+)\s*=>)""", TEST.flags)


def source_names(target, file, text):
    # Follow the ordinary file layout and rustfmt indentation of inline
    # modules.
    parts = file.relative_to(target.parent).with_suffix("").parts
    modules = () if file == target else parts[:-1] if file.name == "mod.rs" else parts
    inline = []
    for match in ITEM.finditer(text):
        indent, module = match["space"], match["module"]
        name = match["name"] or match["backend"] or match["kernel"]
        if module:
            inline.append((indent, module))
        elif name:
            yield "::".join([*modules, *(part for _, part in inline), name])
        elif inline and indent == inline[-1][0]:
            inline.pop()


def check_sources():
    # CI still checks cfgs and actual execution.
    from workspace import ROOT, report, workspace

    members = workspace()
    names = {}
    errors = []
    expected = {test for kind in KINDS.values() for tests in kind.values() for test in tests}
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        expected.update(workflow_filters(workflow.read_text(encoding="utf-8")))
    for test in sorted(expected):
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
                    names[binary].update(source_names(target, file, text))
        if path not in names[binary]:
            errors.append(f"required CI test missing from sources: {test}")
    errors.extend(check_probe(ROOT))
    return report(errors, "ci test names ok")


def run_stage(kind, logs, root=Path(".")):
    """Own nextest's single report slot from cleanup to validation."""
    report = root / "target/nextest/ci/junit.xml"
    archive = logs / ("probe-junit.xml" if kind == "probe" else "junit.xml")
    archive.unlink(missing_ok=True)
    report.unlink(missing_ok=True)
    env = os.environ.copy()
    args = ["cargo", "nextest", "run", "--profile", "ci", "--locked"]
    if kind == "probe":
        env.update(CARGO_TARGET_DIR=str((root / "target/probe").resolve()),
                   RUSTFLAGS="--cfg straumr_probe")
        args.extend(["-p", "straumr-tls", "--test", "probe"])
    else:
        args.extend(["--workspace", "--all-features"])
    log = logs / f"{kind}.txt"
    # Keep nextest's own diagnostics, even if discovery fails before JUnit
    # starts. Read failures separately so captured output never enters artifacts.
    args.extend(["--failure-output", "never", "--success-output", "never",
                 "--status-level", "fail"])
    with log.open("w", encoding="utf-8") as output, subprocess.Popen(
            args, cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace") as child:
        for line in child.stderr:
            print(line, file=sys.stderr, end="", flush=True)
            print(line, file=output, end="", flush=True)
        status = child.wait()
        print(f"nextest exit {status}", file=output)
    if not report.is_file():
        print(f"{kind}: nextest left no fresh report", file=sys.stderr)
        return 1
    try:
        evidence = validate(kind, report)
        archive_results(report, archive)
    except ElementTree.ParseError:
        print(f"{kind}: malformed nextest report", file=sys.stderr)
        return 1
    finally:
        report.unlink(missing_ok=True)
    return status or evidence


def show_failure(case):
    """Send only failed captures through Actions' masked log, never the artifact."""
    # Arbitrary captured lines must not be interpreted as workflow commands.
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}", file=sys.stderr)
    try:
        print(f"{case.get('classname')} {case.get('name')}", file=sys.stderr)
        for child in case:
            if child.tag in {"failure", "error"}:
                print(child.get("message", ""), child.text or "", file=sys.stderr)
            elif child.tag in OUTPUT and child.text:
                print(f"[{child.tag}]", child.text, sep="\n", file=sys.stderr)
    finally:
        print(f"::{token}::", file=sys.stderr)


def archive_results(report, archive):
    """Retain test identities and results only. No messages, output or paths."""
    suite = ElementTree.Element("testsuite", name="nextest")
    for case in ElementTree.parse(report).getroot().iter("testcase"):
        if any(child.tag in {"failure", "error"} for child in case):
            show_failure(case)
        if len(suite) >= 50000:
            suite.set("truncated", "true")
            break
        item = ElementTree.SubElement(suite, "testcase", **{
            key: re.sub(r"[^a-zA-Z0-9_:.-]", "_", case.get(key, "")[:256])
            for key in ("classname", "name")
        })
        for child in case:
            if child.tag not in OUTPUT:
                ElementTree.SubElement(item, child.tag if child.tag in {"error", "skipped"} else "failure")
                break
            if any(line.startswith(SKIP_PREFIX) for line in (child.text or "").splitlines()):
                ElementTree.SubElement(item, "skipped")
                break
    ElementTree.ElementTree(suite).write(archive, encoding="utf-8")


def main():
    if sys.argv[1:] == ["--check-sources"]:
        return check_sources()
    # The Windows console encoding cannot hold everything a test may print.
    sys.stdout.reconfigure(errors="backslashreplace")
    if len(sys.argv) == 4 and sys.argv[1] == "--run" and sys.argv[2] in KINDS:
        return run_stage(sys.argv[2], Path(sys.argv[3]))
    if len(sys.argv) != 3 or sys.argv[1] not in KINDS:
        print(__doc__, file=sys.stderr)
        return 2
    return validate(*sys.argv[1:])


def validate(kind, report):
    machine = platform.machine()
    here = sys.platform, ARCHITECTURES.get(machine, machine)
    if here not in KINDS[kind]:
        print(f"No tests are named for {here}", file=sys.stderr)
        return 2

    results = {}
    skipped = set()
    captured = 0
    for case in ElementTree.parse(report).getroot().iter("testcase"):
        test = f"{case.get('classname')} {case.get('name')}"
        # A testcase that passed the first time holds nothing but its output.
        faults = [f"{child.tag} ({child.get('type')})"
                  for child in case if child.tag not in OUTPUT]
        results.setdefault(test, []).append(faults)
        for child in case:
            if child.tag in OUTPUT:
                for line in (child.text or "").splitlines():
                    if test == CAPTURE and line == f"capture-v1 {SKIP_PREFIX}":
                        captured += 1
                    if line.startswith(SKIP_PREFIX):
                        # Optional skips are visible, but do not block a release.
                        # Reasons may contain paths or output from a child process.
                        print(f"{test}: {SKIP_PREFIX} (reason omitted)")
                        skipped.add(test)

    missing = False
    if CAPTURE in KINDS[kind][here] and captured != 1:
        print("missing or duplicate successful stderr capture evidence")
        missing = True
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
