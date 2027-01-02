"""Give one brokkr or CI invocation its own scratch and collect even killed tests."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SETTING = "STRAUMR_TEST_SCRATCH"


def configured_builds(root, home):
    # Check every candidate, including an overridden directory that another
    # concurrent sweep might be using. No metadata call during a build.
    for directory in [home, *(parent / ".cargo" for parent in (root, *root.parents))]:
        for name in ("config.toml", "config"):
            config = directory / name
            if not config.is_file():
                continue
            with config.open("rb") as stream:
                build = tomllib.load(stream).get("build", {})
            for key in ("target-dir", "build-dir"):
                if key in build:
                    yield directory.parent / build[key]


def scratch(raw=None):
    if raw is None:
        raw = os.environ.get(SETTING)
    # gettempdir probes candidates by writing. Validate an explicit TMPDIR
    # before tempfile has any opportunity to touch it.
    if raw is None:
        raw = next((os.environ[key] for key in ("TMPDIR", "TEMP", "TMP") if os.environ.get(key)), None)
    directory = Path(tempfile.gettempdir() if raw is None else raw)
    if not directory.is_absolute() or not directory.is_dir():
        raise ValueError(f"expected an absolute scratch directory, got {directory}")
    directory = directory.resolve(strict=True)
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    builds = (ROOT / os.environ[key] for key in
              ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_BUILD_DIR")
              if key in os.environ)
    for excluded in (ROOT, ROOT / "target", *builds, *configured_builds(ROOT, home)):
        if directory.is_relative_to(excluded.resolve()):
            raise ValueError(f"scratch directory inside {excluded}")
    return directory


def run_directory(parent=None):
    return tempfile.TemporaryDirectory(dir=scratch(parent), prefix="s-")


def main(args):
    ci = args[:1] == ["--ci"]
    with run_directory(os.environ["RUNNER_TEMP"] if ci else None) as directory:
        # A run owns only this fresh directory. Never scan the parent for
        # stale names, even if a previous run's PID has been reused.
        command = args[1:] if ci else ["brokkr", *args]
        return subprocess.run(command, env={**os.environ, SETTING: directory}).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
