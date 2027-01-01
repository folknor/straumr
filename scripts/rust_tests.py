"""Source references for the background checks, including tests for other platforms.

Cargo metadata lists targets. Only CI on each platform can establish which tests
were compiled and ran. Never read a build's output while it may be changing.
"""

import re

# Match rustfmt's ordinary test declarations, including attributes on either
# side of #[test]. A helper left behind under the same name is not evidence.
TEST = re.compile(r"""^(?P<indent>[ ]*)
    (?P<attrs>(?:\#\[(?!(?:\w+::)?test\b)[^\]]*\]\s*(?://[^\n]*\n\s*)*)*
    \#\[(?:\w+::)?test(?:\([^\]]*\))?\]\s*
    (?:\#\[[^\]]*\]\s*|//[^\n]*\n\s*)*)
    (?:async\s+)?fn\s+(?P<name>\w+)\s*\(""", re.M | re.X)
