#!/usr/bin/env python3
"""Regenerates public_suffix_list.rs from the Public Suffix List.

The list is data under the Mozilla Public License 2.0; this script and the
matcher in the sibling module public_suffix.rs are ours. Only the ICANN section is used: a
wildcard over a private-section suffix (github.io, herokuapp.com) is how
those operators serve their own subdomains, and browsers accept it.

Use a local publicsuffix/list repository. Review the three unique counts
(exact, wildcard, exception) and the commit date independently before updating:

    python3 -I crates/straumr-pki/src/ident/public_suffix_list.py \
        --repository PATH --revision REVISION --date YYYY-MM-DD \
        --counts EXACT WILDCARD EXCEPTION public_suffix_list.dat

The input must be byte-identical to the file at that commit. The updater
runs the Rust suffix tests through brokkr. Use --check with the
recorded input to verify the rules and their origin. Nothing is fetched when the crate builds
or runs. The input is not vendored, so the gate cannot regenerate the table; the
fixtures gate verifies the rules against public_suffix_list.json.
"""

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import sys
import subprocess
import tempfile
import os

MIN_EXACT_RULES = 1000
BEGIN = "// ===BEGIN ICANN DOMAINS==="
END = "// ===END ICANN DOMAINS==="
TABLE = pathlib.Path(__file__).resolve().with_suffix(".rs")
ORIGIN = TABLE.with_suffix(".json")
NOTICE = TABLE.parents[2] / "NOTICE"
SOURCE = re.compile(r"(file public_suffix_list\.dat,\n)commit [^,]*, input SHA-256\n[0-9a-f]{64}\.")


def ascii_name(rule):
    """A rule's labels as lowercase A-labels, the form names are matched in."""
    labels = []
    for label in rule.lower().split("."):
        if label.isascii():
            labels.append(label)
        else:
            labels.append("xn--" + label.encode("punycode").decode("ascii"))
    if not all(re.fullmatch(r"[a-z0-9_-]+", label) for label in labels):
        sys.exit(f"invalid suffix {rule!r}")
    return ".".join(labels)


def table_digest(table):
    """Hash the generated declarations and rules independently of commentary."""
    lines = (line for line in table.splitlines() if line.strip() and not line.lstrip().startswith("//"))
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


def origin(revision, date, digest, table):
    record = dict(revision=revision, date=date, input_sha256=digest, table_sha256=table_digest(table))
    # Bind the input identity to the generated rules, including when the
    # checkout has no upstream list to regenerate them from.
    record["sha256"] = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
    return record


def normalized(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def replace_outputs(outputs, validate):
    """Stage replacements and backups beside their destinations."""
    staged, backups, replaced = {}, {}, []
    try:
        for path, data in outputs.items():
            for files, content in ((staged, data), (backups, path.read_bytes())):
                with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
                    files[path] = pathlib.Path(stream.name)
                    stream.write(content)
                files[path].chmod(path.stat().st_mode & 0o777)
        try:
            for path in outputs:
                os.replace(staged[path], path)
                replaced.append(path)
            for path, data in outputs.items():
                if path.read_bytes() != data:
                    raise OSError(f"failed to verify {path}")
            validate()
        except BaseException:
            for path in reversed(replaced):
                backup = backups.pop(path)
                try:
                    os.replace(backup, path)
                except OSError as error:
                    print(f"restore {path} from {backup}: {error}", file=sys.stderr)
            raise
    finally:
        for path in (*staged.values(), *backups.values()):
            path.unlink(missing_ok=True)


def check_labels():
    subprocess.run(["brokkr", "test", "--debug", "-p", "straumr-pki", "ident::public_suffix::tests"],
                   cwd=TABLE.parents[2], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", type=pathlib.Path)
    parser.add_argument("--check", action="store_true", help="compare with the checked-in files")
    parser.add_argument("--repository", type=pathlib.Path)
    parser.add_argument("--counts", nargs=3, type=int)
    parser.add_argument("--revision", help="commit of publicsuffix/list that the input is from")
    parser.add_argument("--date", type=datetime.date.fromisoformat, help="date of that commit")
    args = parser.parse_args()
    if args.check:
        if args.revision or args.date or args.repository or args.counts:
            parser.error("--check takes the revision and the date from the origin record")
        record = json.loads(ORIGIN.read_bytes())
        revision, date = record["revision"], record["date"]
    else:
        if not (args.revision and args.date):
            parser.error("name the --revision and the --date of the input")
        revision, date = args.revision, args.date.isoformat()
        if not args.repository or not args.counts:
            parser.error("supply --repository and the three reviewed --counts")
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        parser.error("the revision is not a full commit hash")
    datetime.date.fromisoformat(date)
    raw = args.input.read_bytes()
    if not args.check:
        git = ["git", "--no-replace-objects", "-C", str(args.repository), "show"]
        if subprocess.check_output([*git, revision + ":public_suffix_list.dat"]) != raw:
            parser.error("input differs from the requested commit")
        stamp = int(subprocess.check_output([*git, "-s", "--format=%ct", revision]))
        if datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).date() != args.date:
            parser.error("date differs from the requested commit")
    text = raw.decode("utf-8")
    lines = text.splitlines()
    notice = []
    for line in lines:
        if not line.startswith("//"):
            break
        notice.append(line)
    try:
        start = lines.index(BEGIN)
        end = lines.index(END)
    except ValueError:
        sys.exit("ICANN section markers not found")
    if start >= end or lines.count(BEGIN) != 1 or lines.count(END) != 1:
        parser.error("expected one ordered ICANN section")
    exact, wildcard, exception = set(), set(), set()
    for line in lines[start + 1 : end]:
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        rule = line.split()[0]
        if rule.startswith("!"):
            exception.add(ascii_name(rule[1:]))
        elif rule.startswith("*."):
            wildcard.add(ascii_name(rule[2:]))
        elif "*" in rule:
            sys.exit(f"unsupported rule {rule!r}")
        else:
            exact.add(ascii_name(rule))
    counts = [len(exact), len(wildcard), len(exception)]
    if args.counts and counts != args.counts:
        parser.error(f"reviewed counts differ from {counts}")
    if len(exact) < MIN_EXACT_RULES:
        sys.exit("implausibly few rules; wrong input?")

    def table(name, doc, items):
        body = "".join(f'    "{item}",\n' for item in sorted(items))
        return f"/// {doc}\npub(super) static {name}: &[&str] = &[\n{body}];\n"

    out = []
    out.append("// @generated by public_suffix_list.py - do not edit.\n")
    out.append("//\n")
    out.append("// The data below is the ICANN section of the Public Suffix List\n")
    out.append("// (https://publicsuffix.org/), whose notice follows:\n")
    out.append("//\n")
    out.extend(f"{line}\n" for line in notice)
    out.append("//\n")
    digest = hashlib.sha256(raw).hexdigest()
    out.append("\n")
    out.append(table("EXACT", "Rules that name a public suffix outright.", exact))
    out.append("\n")
    out.append(table("WILDCARD", "`*.P` rules, as `P`: every child of `P` is a public suffix.", wildcard))
    out.append("\n")
    out.append(table("EXCEPTION", "`!N` rules, as `N`: not a public suffix despite a wildcard.", exception))
    generated = "".join(out)
    metadata = origin(revision, date, digest, generated)
    if args.check:
        if metadata != record or table_digest(normalized(TABLE).decode()) != metadata["table_sha256"]:
            sys.exit("suffix rules or origin differ from the recorded input")
        return

    source = rf"\g<1>commit {revision} of {date}, input SHA-256\n{digest}."
    notice, found = SOURCE.subn(source, normalized(NOTICE).decode("utf-8"))
    if found != 1:
        sys.exit(f"expected one source of the list in {NOTICE.name}, found {found}")
    outputs = {TABLE: generated.encode(), ORIGIN: (json.dumps(metadata, indent=2) + "\n").encode(),
               NOTICE: notice.encode()}
    replace_outputs(outputs, check_labels)


if __name__ == "__main__":
    main()
