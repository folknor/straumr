#!/usr/bin/env python3
"""Fail unless each named test ran once and passed, by nextest's JUnit report.

    ci_required_tests.py REPORT 'BINARY-ID TEST'...

A test is named as nextest prints it, for example 'straumr-tls::system
http::system_ureq'. Also lists the tests that said they skipped something,
since nextest does not show the output of a test that passed.
"""

import sys
import xml.etree.ElementTree as ElementTree

OUTPUT = {"system-out", "system-err"}


def main():
    # The Windows console encoding cannot hold everything a test may print.
    sys.stdout.reconfigure(errors="backslashreplace")
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    report, *required = sys.argv[1:]

    results = {}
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

    missing = False
    for test in required:
        runs = results.get(test, [])
        if runs == [[]]:
            print(f"passed: {test}")
            continue
        missing = True
        if not runs:
            why = "it did not run"
        elif len(runs) > 1:
            why = f"reported {len(runs)} times"
        else:
            why = ", ".join(runs[0])
        print(f"Required test did not pass: {test}: {why}")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
