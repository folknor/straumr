"""Exercise script rejection paths without invoking Cargo or killing real processes."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, Mock, mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_package_files as package
import check_release as release
import check_workspace as workspace
import ci_doctest_runner as runner
import ci_required_tests as required
from check_vectors import crypto
import vectors


class Checks(unittest.TestCase):
    def test_converter_checkout(self):
        with patch.object(subprocess, "run") as git:
            git.return_value.returncode = 0
            git.return_value.stdout = b"other"
            with self.assertRaisesRegex(SystemExit, vectors.PIN):
                vectors.checkout(crypto, "wycheproof")
            git.return_value.stdout = (vectors.PIN + "\n").encode()
            with self.assertRaisesRegex(SystemExit, "dirty"):
                vectors.checkout(crypto, "wycheproof")

    def test_compare_reports_stale_and_modified_without_writing(self):
        directory = MagicMock()
        directory.name = "wycheproof"
        directory.glob.return_value = [Path("old.txt")]
        output = Mock()
        output.read_bytes.return_value = b"changed"
        directory.__truediv__.return_value = output
        with self.assertRaises(SystemExit) as failure:
            vectors.finish(directory, {"suite.txt": b"expected"}, True)
        self.assertIn("obsolete", str(failure.exception))
        self.assertIn("missing or different", str(failure.exception))
        output.write_bytes.assert_not_called()
        output.unlink.assert_not_called()

    def test_workspace_default_enables_runtime(self):
        dep = dict(name="tokio", kind=None, rename="runtime", optional=True)
        pkg = dict(name="app", features={}, dependencies=[dep])
        self.assertEqual(list(workspace.tokio_errors(pkg, {"app": pkg})), [])
        pkg["features"]["default"] = ["dep:runtime"]
        self.assertEqual(list(workspace.tokio_errors(pkg, {"app": pkg})),
                         ["app: app/default enables tokio via dep:runtime"])

    def test_workspace_has_one_owner_of_system_entropy(self):
        # Under another name, and in the tests of a crate as well.
        dep = dict(name="getrandom", kind="dev", rename="random", optional=False)
        for name, expected in (("straumr-crypto", 0), ("app", 1)):
            pkg = dict(name=name, dependencies=[dict(dep, name="libc"), dep])
            self.assertEqual(len(list(workspace.entropy_errors(pkg))), expected)

    def test_package_contents(self):
        files = dict.fromkeys(package.GENERATED)
        files["src/lib.rs"] = b"changed"
        files["testdata/key.pem"] = b"key"
        with patch.object(package, "sources", return_value={
            "src/lib.rs": Mock(read_bytes=Mock(return_value=b"original")),
            "src/helper.rs": None,
        }):
            self.assertEqual(list(package.check_files({"name": "app"}, files)), [
                "app: package omits src/helper.rs",
                "app: src/lib.rs is not the one in the tree",
                "app: package includes testdata/key.pem",
            ])

    def test_release_renamed_sibling(self):
        spec = {"package": "app", "path": "app", "version": "1"}
        config = {"package": {"version": "1"}, "dependencies": {"alias": spec}}
        members = {"app": {"manifest_path": str(release.ROOT / "app/Cargo.toml")}}
        self.assertEqual(list(release.check_workspace(config, {}, members, {})), [])
        spec["version"] = "2"
        self.assertEqual(list(release.check_workspace(config, {}, members, {})),
                         ["workspace: alias must name the path and version 1 of app"])

    def test_junit_requires_one_clean_pass(self):
        case = '<testcase classname="app" name="peer">{}</testcase>'
        passed = case.format("<system-out>ok</system-out>")
        for body, status in [
            (passed, 0), ("", 1), (passed * 2, 1),
            (case.format("<skipped/>"), 1), (case.format("<failure/>"), 1),
            (case.format("<error/>"), 1),
            (case.format("<system-err>log\nSKIPPED: no peer</system-err>"), 1),
            (case.format("<system-out>SKIPPED: no peer</system-out>"), 1),
        ]:
            xml = f"<testsuites><testsuite>{body}</testsuite></testsuites>"
            with self.subTest(body=body), patch.dict(required.KINDS["probe"], {("linux", "x86_64"): ["app peer"]}), \
                    patch.object(sys, "platform", "linux"), \
                    patch.object(required.platform, "machine", return_value="AMD64"), \
                    patch.object(sys, "argv", ["ci", "probe", "report"]), \
                    patch("builtins.open", mock_open(read_data=xml.encode())), \
                    patch.object(sys, "stdout", Mock()):
                self.assertEqual(required.main(), status)

    def test_required_tests_of_nobody(self):
        for kind, system, machine in [
            ("other", "linux", "x86_64"),
            ("probe", "linux", "aarch64"),
            ("workspace", "darwin", "x86_64"),
            ("workspace", "freebsd", "AMD64"),
        ]:
            with self.subTest(kind=kind, system=system, machine=machine), \
                    patch.object(sys, "platform", system), \
                    patch.object(required.platform, "machine", return_value=machine), \
                    patch.object(sys, "argv", ["ci", kind, "report"]), \
                    patch.object(sys, "stdout", Mock()), patch.object(sys, "stderr", StringIO()):
                self.assertEqual(required.main(), 2)

    def test_probe_names(self):
        self.assertEqual(list(required.check_probe(release.ROOT)), [])
        source = (release.ROOT / "crates/straumr-tls/tests/probe.rs").read_text(encoding="utf-8")
        config = (release.ROOT / "brokkr.toml").read_text(encoding="utf-8")
        for changed, lanes, count in [
            (source.replace("fn tls_gcm_dispatch(", "fn other("), config, 2),
            (source + "\n#[test]\nfn also_tls_gcm_dispatch() {}\n", config, 2),
            (source + "\nmod more {\n    #[test]\n    fn within() {}\n}\n", config, 2),
            (source, config.replace('    "tls_gcm_dispatch",\n', "", 1), 1),
            (source, config.replace('rustflags = ["--cfg", "straumr_probe"]\n', "", 1), 1),
        ]:
            root = MagicMock()
            root.__truediv__.side_effect = lambda path, changed=changed, lanes=lanes: Mock(
                read_text=Mock(return_value=lanes if path == "brokkr.toml" else changed))
            with self.subTest(count=count):
                self.assertEqual(len(list(required.check_probe(root))), count)

    def test_doctest_exit_and_timeout(self):
        with patch.object(sys, "argv", ["runner", "doc"]), \
                patch.dict(runner.os.environ, DOCTEST_TIMEOUTS="log", CARGO_PKG_NAME="app"), \
                patch.object(subprocess, "Popen") as spawn, patch.object(runner, "kill_tree") as tree, \
                patch("builtins.open", mock_open()) as log, redirect_stdout(StringIO()):
            child = spawn.return_value
            child.wait.return_value = 7
            self.assertEqual(runner.main(), 7)
            log.assert_not_called()
            tree.assert_not_called()
            child.wait.side_effect = [subprocess.TimeoutExpired("doc", runner.LIMIT), -9]
            self.assertEqual(runner.main(), 1)
            log().write.assert_called_once_with(
                f"TIMEOUT: doctests of app killed after {runner.LIMIT} s: doc\n")
            tree.assert_called_once_with(child)
            child.kill.assert_called_once()
            child.wait.assert_called_with(timeout=runner.CLEANUP)


if __name__ == "__main__":
    if not unittest.main(exit=False).result.wasSuccessful():
        sys.exit(1)
    print("script tests ok")
