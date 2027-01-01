"""Test controls, their sole readers, and the value domains in the guide."""

import re

from test_scratch import SETTING as SCRATCH

SUPPORT = "crates/straumr-test-base/src/settings.rs"
MACHINE = "crates/straumr-test-support/src/machine.rs"
CPU = "crates/straumr-crypto/src/cpu/process.rs"
CPU_MACHINE = "crates/straumr-crypto/src/cpu/process/machine.rs"
WS = "crates/straumr-ws/tests/support/test_env.rs"
WAIT = "crates/straumr-test-wait/src/patience.rs"

INPUTS = {
    SCRATCH: (SUPPORT, "Absolute directory"),
    "STRAUMR_TEST_ROOT": (SUPPORT, "Nonempty directory"),
    "STRAUMR_LIMBO_JSON": ("crates/straumr-pki/tests/limbo/settings.rs", "Required path"),
    "STRAUMR_SURVEY_HOSTS": ("crates/straumr-tls/tests/survey/settings.rs", "Required path"),
    "STRAUMR_SURVEY_GROUPS": ("crates/straumr-tls/tests/survey/settings.rs", "Comma-separated UTF-8"),
    "STRAUMR_TEST_PATIENCE": (WAIT, "Positive whole number"),
    "STRAUMR_TEST_CPU": (CPU, "Capability level"),
    "STRAUMR_EXPECT_CPU": (CPU_MACHINE, "For a run by hand"),
    "STRAUMR_NATIVE_BUILD": (CPU_MACHINE, "Unset or `1`"),
    "STRAUMR_WS_MODEL_SEEDS": (WS, "Number of"),
    "STRAUMR_WS_SOAK_PAIRS": (WS, "Number of"),
    "STRAUMR_WS_SOAK_ROUNDS": (WS, "Length of"),
}

# Only private harness variables and platform inputs need entries here.
# Re-exec cases are passed as arguments by straumr-test-wait::child.
PRIVATE = {
    "SSL_CERT_FILE": MACHINE, "SSL_CERT_DIR": MACHINE,
    "PATH": "crates/straumr-test-base/src/tools.rs", "CARGO_TARGET_DIR": "crates/straumr-test-base/src/scratch.rs",
    "OUT_DIR": "crates/straumr-test-compiler/build.rs",
    "GITHUB_ACTIONS": "crates/straumr-server/tests/suite/web/static_files.rs",
}


def owner_errors(config, load):
    rule, = (item for item in config["textlint"] if item["name"] == "test-environment-owners")
    expected = {owner for owner, _ in INPUTS.values()} | {MACHINE}
    if sorted(rule["exclude"]) != sorted(expected):
        yield "test environment owner exclusions differ from declarations"
    guide = load("docs/test-environment.md")
    for name, (owner, domain) in INPUTS.items():
        found = [path for path in sorted(expected) for _ in re.finditer(f'"{name}"', load(path))]
        if found != [owner]:
            yield f"{name}: expected one declaration in {owner}, found {found}"
        if not re.search(rf"^\| `{name}` \|[^|]*\| {re.escape(domain)}", guide, re.M):
            yield f"{name}: guide must describe {domain}"
    readers = expected | set(PRIVATE.values())
    for name, owner in PRIVATE.items():
        found = {path for path in readers if f'var_os("{name}")' in load(path)}
        if found != {owner}:
            yield f"{name}: expected a private reader in {owner}, found {sorted(found)}"
