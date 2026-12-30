#!/usr/bin/env python3
"""Show, drop or rewrite entries of the findings files, notes/*.md, by ID.

An entry runs from its "## ID - Title" heading to the next "## " heading outside
a fenced code block. The file is found from the ID. Every ID must name exactly one
entry, or nothing is written. No other byte of the file changes.

  scripts/notes_entries.py show CON-064
  scripts/notes_entries.py drop CON-064 BUG-012
  scripts/notes_entries.py rewrite CON-064 --title "New title" <<'EOF'
  The new body, without the heading.
  EOF

drop then names what still refers to the dropped IDs. Runs at the same moment wait
for each other. An edit by hand takes no lock: a run that sees one writes nothing
and says so.
"""

import argparse
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import sys
import tempfile

NOTES = Path(__file__).resolve().parents[1] / "notes"
ID = r"[A-Z][A-Z0-9]*-[0-9]+"
ENTRY = re.compile(rf"## ({ID})(?=\s|$)".encode())
# A fence may be indented, or open on the line of a list item.
FENCE = re.compile(rb"[ \t]*(?:(?:[-*+]|[0-9]+[.)])[ \t]+)*(`{3,}|~{3,})(.*)", re.S)


def split(data):
    """The sections of a document as (ID or None, bytes), and the line of a fence left open."""
    sections, start, offset, name = [], 0, 0, None
    fence = opened = None
    for number, line in enumerate(data.splitlines(keepends=True), 1):
        if marker := FENCE.match(line):
            run, info = marker.groups()
            if fence is None:
                if run[:1] == b"~" or b"`" not in info:
                    fence, opened = run, number
            elif run.startswith(fence) and not info.strip():
                fence = opened = None
        elif fence is None and line.startswith(b"## "):
            sections.append((name, data[start:offset]))
            heading = ENTRY.match(line)
            start, name = offset, heading.group(1).decode() if heading else None
        offset += len(line)
    sections.append((name, data[start:]))
    return sections, opened


def load(ids):
    """All documents, as path to (bytes, sections). Exits unless each ID names one entry."""
    documents, errors, places = {}, [], {name: [] for name in ids}
    for path in sorted(NOTES.glob("*.md")):
        data = path.read_bytes()
        sections, opened = split(data)
        documents[path] = data, sections
        found = [name for name, _ in sections if name in places]
        for name in found:
            places[name].append(f"notes/{path.name}")
        if found and opened:
            errors.append(f"notes/{path.name}:{opened}: this code fence is never closed")
    for name, where in places.items():
        if not where:
            errors.append(f"{name}: no such entry")
        elif len(where) > 1:
            errors.append(f"{name}: occurs {len(where)} times, in {', '.join(where)}")
    if errors:
        sys.exit("\n".join([*errors, "nothing done"]))
    return documents


@contextmanager
def locked():
    """Holds a lock on the directory, which stays when a file in it is replaced."""
    directory = os.open(NOTES, os.O_RDONLY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        yield
    finally:
        os.close(directory)


def replace(documents, changed):
    """Writes the changed files, each in one step, unless one was edited since it was read."""
    ready = {}
    try:
        for path, data in changed.items():
            handle, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=NOTES)
            ready[path] = name
            with open(handle, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            os.chmod(name, path.stat().st_mode & 0o7777)
        for path in changed:
            if path.read_bytes() != documents[path][0]:
                sys.exit(f"notes/{path.name}: edited while this ran, nothing written; run it again")
        for path in changed:
            os.replace(ready[path], path)
            del ready[path]
    finally:
        for name in ready.values():
            os.unlink(name)


def show(ids):
    documents = load(ids)
    entries = {name: text for _, sections in documents.values() for name, text in sections}
    sys.stdout.buffer.write(b"".join(entries[name] for name in ids))


def drop(ids):
    with locked():
        documents = load(ids)
        changed, dropped, kept = {}, {}, []
        for path, (_, sections) in documents.items():
            left = [(name, text) for name, text in sections if name not in ids]
            kept += [(path, name, text) for name, text in left]
            if len(left) < len(sections):
                changed[path] = b"".join(text for _, text in left)
                dropped[path] = [name for name, _ in sections if name in ids]
        replace(documents, changed)
    for path, names in dropped.items():
        print(f"notes/{path.name}: dropped {', '.join(names)}")
    for dead in ids:
        mention = re.compile(rf"(?<![A-Za-z0-9-]){dead}(?![0-9])".encode())
        places = []
        for path, name, text in kept:
            if mention.search(text):
                first = text.splitlines()[0].decode(errors="replace")
                places.append(f"  notes/{path.name}: {name or first}")
        print(f"still refer to {dead}:" if places else f"nothing refers to {dead}")
        for place in places:
            print(place)


def rewrite(name, title, body):
    body = re.sub(rb"\A(?:[ \t]*\r?\n)+", b"", body).rstrip()
    sections, opened = split(body)
    if not body:
        sys.exit("the new body on stdin is empty, nothing written")
    if len(sections) > 1:
        sys.exit('the new body has a "## " heading, nothing written; leave the heading out, --title sets the title')
    if opened:
        sys.exit(f"line {opened} of the new body opens a code fence that is never closed, nothing written")
    if title is not None and (not title.strip() or len(title.splitlines()) > 1):
        sys.exit("the title must be one line that is not empty, nothing written")
    with locked():
        documents = load([name])
        for path, (_, sections) in documents.items():
            for index, (found, text) in enumerate(sections):
                if found == name:
                    heading = text.splitlines()[0]
                    if title is not None:
                        heading = f"## {name} - {title.strip()}".encode()
                    # The blank lines before the next heading stay as they were.
                    sections[index] = name, heading + b"\n\n" + body + text[len(text.rstrip()):]
                    target = path
        replace(documents, {target: b"".join(text for _, text in documents[target][1])})
    print(f"notes/{target.name}: rewrote {name}")


def identifier(text):
    if not re.fullmatch(ID, text):
        raise argparse.ArgumentTypeError(f"not an ID such as CON-064: {text!r}")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for command, text in (("show", "print entries"), ("drop", "remove entries")):
        commands.add_parser(command, help=text).add_argument("ids", nargs="+", type=identifier, metavar="ID")
    one = commands.add_parser("rewrite", help="replace the body of an entry with stdin, and its title if given")
    one.add_argument("id", type=identifier, metavar="ID")
    one.add_argument("--title", help="the new title, without the ID")
    args = parser.parse_args()
    if args.command == "rewrite":
        rewrite(args.id, args.title, sys.stdin.buffer.read())
    else:
        {"show": show, "drop": drop}[args.command](list(dict.fromkeys(args.ids)))


if __name__ == "__main__":
    main()
