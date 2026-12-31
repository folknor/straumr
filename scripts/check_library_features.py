#!/usr/bin/env python3
"""Release check for the library a single consumer gets. Run outside the brokkr lock."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import ROOT, published, run, workspace


def selections(pkg):
    features = sorted(pkg["features"].keys() - {"default"})
    policy = (pkg["metadata"] or {}).get("straumr", {})
    if not isinstance(policy, dict):
        raise ValueError(f"{pkg['name']}: package.metadata.straumr must be a table")
    refused = policy.get("refused-alone", {})
    if not isinstance(refused, dict):
        raise ValueError(f"{pkg['name']}: refused-alone must be a table")
    for feature, message in refused.items():
        if feature not in features or not isinstance(message, str) or not message.strip():
            raise ValueError(f"{pkg['name']}: invalid refused-alone entry for {feature}")
    # Ad-hoc clippy needs one value for the conflicting test CPU masks.
    # Production libraries do not apply the mask.
    base = ["brokkr", "clippy", "--lib", "-p", pkg["name"],
            "--env", "CARGO_RESOLVER_FEATURE_UNIFICATION=selected", "--env", "STRAUMR_TEST_CPU=sandybridge"]
    yield base, None
    bare = [*base, "--no-default-features"]
    yield bare, None
    for feature in features:
        yield [*bare, "--features", feature], refused.get(feature)


def accepted(pkg, result, expected):
    if expected is None:
        return result.returncode == 0
    # Brokkr counts warnings as errors too. Require one uncoded error in this
    # library and its exact message. A stale declaration must fail even on success.
    source = Path(pkg["manifest_path"]).parent.relative_to(ROOT) / "src"
    return (result.returncode == 1
            and re.search(r"clippy: 1 error$", result.stdout, re.M) is not None
            and re.search(rf"^\[error\] +error {re.escape(str(source))}/.+\.rs:\d+:\d+ {re.escape(expected)}$",
                          result.stdout, re.M) is not None)


def check(members):
    env = {**os.environ, "CARGO_NET_OFFLINE": "true", "RUSTUP_AUTO_INSTALL": "0"}
    failures = 0
    count = 0
    for name, pkg in sorted(members.items()):
        print(f"library features: {name}", flush=True)
        for command, expected in selections(pkg):
            count += 1
            result = subprocess.run(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if not accepted(pkg, result, expected):
                failures += 1
                print(shlex.join(command), file=sys.stderr)
                if expected:
                    print(f"expected only: {expected}", file=sys.stderr)
                print(result.stdout, file=sys.stderr)
                if result.returncode not in (0, 1) or "[error]   config:" in result.stdout:
                    sys.exit("library feature check interrupted or misconfigured")
    if failures:
        sys.exit(f"{failures} of {count} library checks failed")
    print(f"library features ok ({count} checks)")


def main():
    # Only metadata under lock run. Each compile takes its own lock.
    check(json.loads(run("brokkr", "lock", "run", "--", sys.executable, "-IB",
                         str(Path(__file__).resolve()), "--inventory")))


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--inventory"]:
            print(json.dumps(published(workspace())))
        elif len(sys.argv) == 1:
            main()
        else:
            sys.exit("usage: python3 -IB scripts/check_library_features.py")
    except (OSError, ValueError) as error:
        sys.exit(f"library feature check failed: {error}")
