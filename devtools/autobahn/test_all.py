"""Exercise the runner with local stand-ins for the suite and peer."""

from contextlib import ExitStack, redirect_stdout
import io
from pathlib import Path
import selectors
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import all as runner


class Runner(unittest.TestCase):
    def test_peer_exit_retains_partial_output(self):
        with ExitStack() as stack:
            suite = runner.start(stack, [
                sys.executable, "-u", "-c",
                "import time; print('detail'); time.sleep(60)",
            ])
            # Wait for output without reading ahead through the text wrapper.
            with selectors.DefaultSelector() as selector:
                selector.register(suite.stdout, selectors.EVENT_READ)
                self.assertTrue(selector.select(timeout=5))
            peer = runner.start(stack, [sys.executable, "-c", "raise SystemExit(7)"])
            output, reason = runner.collect(suite, peer, "client")
            self.assertEqual((reason, peer.returncode), ("peer failed", 7))
            self.assertIn("detail", output)

    def test_timeout_drains_the_suite(self):
        with ExitStack() as stack:
            suite = runner.start(stack, [sys.executable, "-c", "print('partial')"])
            suite.wait(timeout=5)
            peer = runner.start(stack, [sys.executable, "-c", "import time; time.sleep(60)"])
            with patch.object(runner.time, "monotonic", side_effect=[0, 121]):
                output, reason = runner.collect(suite, peer, "server")
            self.assertEqual((output, reason), ("partial\n", "timeout"))

    def test_failure_reports_every_verdict(self):
        output = io.StringIO()
        with (
            patch.object(subprocess, "check_output", return_value=runner.SUITE_REVISION),
            patch.object(runner, "start"),
            patch.object(runner, "ready_port", return_value="1234"),
            patch.object(runner, "collect", return_value=('7.1 {"why":"broken"}\n', "timeout")),
            redirect_stdout(output),
        ):
            self.assertEqual(runner.main(["all.py", "cases", "peer"]), 1)
        self.assertEqual(output.getvalue().count('7.1 {"why":"broken"}'), 4)
        self.assertIn("client tokio", output.getvalue())
        self.assertIn("server blocking", output.getvalue())


if __name__ == "__main__":
    if not unittest.main(exit=False).result.wasSuccessful():
        sys.exit(1)
    print("autobahn harness ok")
