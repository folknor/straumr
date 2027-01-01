#!/usr/bin/env python3
"""Check Cargo feature references in workspace Rust and Markdown files, and what features do to enums."""

from pathlib import Path
import re
import sys

# Brokkr runs Python isolated. Import only from this script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from workspace import ROOT, published, report, workspace

CFG = re.compile(r'(?<![\w_])feature\s*=\s*"([^"]+)"')
BEFORE = re.compile(r"`([A-Za-z0-9_/-]+)`\s+feature\b")
AFTER = re.compile(r"\bfeature\s+`([A-Za-z0-9_/-]+)`")
FLAG = re.compile(r"--features[ =]([A-Za-z0-9_/,-]+)")

ENUM = re.compile(r"^([ \t]*)pub enum (\w+)[^{;]*\{\n(.*?)^\1\}", re.M | re.S)
# The attributes and the documentation between the `cfg` and the variant, whose name begins with a
# capital letter. That of a field does not.
GATED = re.compile(r"#\[cfg\([^\]]*\bfeature\s*=[^\]]*\]\s*(?:(?:///[^\n]*|#\[[^\]]*\])\s*)*[A-Z]")


def enum_errors(source):
    # A compiled enum has already lost the inactive variants and cfgs.
    # Check the declaration before that selection, even for platform cfgs.
    # Cargo unites the features of a build. Where another crate turns one on, a `match` that names
    # every variant would stop compiling in a crate that never asked for it.
    for found in ENUM.finditer(source):
        above = []
        for line in reversed(source[: found.start()].splitlines()):
            if not line.strip() or line.rstrip().endswith((";", "}")):
                break
            above.append(line.strip())
        if GATED.search(found[3]) and "#[non_exhaustive]" not in above:
            yield f"{found[2]}: has variants behind a feature, so it must be #[non_exhaustive]"


def main():
    members = workspace()
    features = {name: set(pkg["features"]) for name, pkg in members.items()}
    # Shared prose can refer to any member. In a crate, bind unqualified
    # names to the nearest manifest, including nested devtools packages.
    shared = set().union(*features.values())
    roots = {Path(pkg["manifest_path"]).parent: features[name] for name, pkg in members.items()}
    files = {ROOT / "README.md", ROOT / "CHANGELOG.md"}
    for directory in (ROOT / "docs", ROOT / "reference", ROOT / "devtools", ROOT / "crates"):
        for path in directory.rglob("*"):
            if path.suffix in {".md", ".rs"} and "target" not in path.relative_to(ROOT).parts:
                files.add(path)
    errors = []
    for pkg in published(members).values():
        for path in sorted((Path(pkg["manifest_path"]).parent / "src").rglob("*.rs")):
            for error in enum_errors(path.read_text(encoding="utf-8")):
                errors.append(f"{path.relative_to(ROOT)}: {error}")
    for path in sorted(files):
        declared = next((roots[parent] for parent in path.parents if parent in roots), shared)
        text = path.read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), 1):
            names = []
            for match in CFG.finditer(line):
                if line[: match.start()].endswith("target_"):
                    continue
                names.append(match.group(1))
            for pattern in (BEFORE, AFTER):
                for match in pattern.finditer(line):
                    if re.search(r"\btarget\s*$", line[: match.start()]):
                        continue
                    names.append(match.group(1))
            for match in FLAG.finditer(line):
                names.extend(match.group(1).split(","))
            for name in names:
                if not name or name == "FEATURES":
                    continue
                crate, slash, feature = name.rpartition("/")
                allowed = features.get(crate, set()) if slash else declared
                if feature not in allowed:
                    errors.append(f"{path.relative_to(ROOT)}:{number}: undeclared feature `{name}`")
    return report(errors, "features ok")


if __name__ == "__main__":
    sys.exit(main())
