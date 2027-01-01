"""Test controls and their sole readers."""

import re

from test_scratch import SETTING as SCRATCH

SUPPORT = "crates/straumr-test-base/src/settings.rs"
MACHINE = "crates/straumr-test-support/src/machine.rs"
CPU = "crates/straumr-crypto/src/cpu/process.rs"
CPU_MACHINE = "crates/straumr-crypto/src/cpu/process/machine.rs"
WS = "crates/straumr-test-ws/src/test_env.rs"
WAIT = "crates/straumr-test-wait/src/patience.rs"

INPUTS = {
    SCRATCH: SUPPORT,
    "STRAUMR_TEST_ROOT": SUPPORT,
    "STRAUMR_LIMBO_JSON": "crates/straumr-pki/tests/limbo/settings.rs",
    "STRAUMR_SURVEY_HOSTS": "crates/straumr-tls/tests/survey/settings.rs",
    "STRAUMR_SURVEY_GROUPS": "crates/straumr-tls/tests/survey/settings.rs",
    "STRAUMR_TEST_PATIENCE": WAIT,
    "STRAUMR_TEST_CPU": CPU,
    "STRAUMR_EXPECT_CPU": CPU_MACHINE,
    "STRAUMR_NATIVE_BUILD": CPU_MACHINE,
    "STRAUMR_WS_MODEL_SEEDS": WS,
    "STRAUMR_WS_SOAK_PAIRS": WS,
    "STRAUMR_WS_SOAK_ROUNDS": WS,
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
    expected = set(INPUTS.values()) | {MACHINE}
    if sorted(rule["exclude"]) != sorted(expected):
        yield "test environment owner exclusions differ from declarations"
    for name, owner in INPUTS.items():
        found = [path for path in sorted(expected) for _ in re.finditer(f'"{name}"', load(path))]
        if found != [owner]:
            yield f"{name}: expected one declaration in {owner}, found {found}"
    readers = expected | set(PRIVATE.values())
    for name, owner in PRIVATE.items():
        found = {path for path in readers if f'var_os("{name}")' in load(path)}
        if found != {owner}:
            yield f"{name}: expected a private reader in {owner}, found {sorted(found)}"
