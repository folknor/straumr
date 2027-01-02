"""Exercise script rejection paths without invoking Cargo or killing real processes."""

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import MagicMock, Mock, mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(1, str(Path(__file__).resolve().parents[2] / "devtools/fuzz-runner"))
import check_features as features
import check_library_features as libraries
import check_package_files as package
import check_release as release
import check_tls_evidence as evidence
import check_workspace as workspace
import ci_doctest_runner as runner
import ci_required_tests as required
import fuzz_runner as fuzz
import test_protocol
import notes_entries as notes
from check_vectors import converter_errors, crypto, limbo_errors, mldsa_pin_errors, origin_errors, suffix
import vectors
from test_scratch import SETTING, main as scratch_main, run_directory, scratch


def file_exceptions(crate, source, text):
    """Check each candidate separately, even when brokkr excused the whole line.

    Require a plain spelling for automatic exceptions. Code regions, including
    comments between tokens, are checked by brokkr with the Rust lexer.
    """
    lines = text.splitlines()
    used = set()
    sites = re.compile(r'\binclude(?:_str|_bytes)?\b(?=\s*(?:!|/|as\b|[,;}]))'
                       r'|#\s*!?\s*\[\s*(?:r#)?(?:cfg_attr\s*\([^\]]*?\b)?path\s*=')
    for site in sites.finditer(text):
        start = site.start()
        line = text.count("\n", 0, start)
        if lines[line].lstrip().startswith("//"):
            continue
        marker = "path" if site[0].startswith("#") else "embedded"
        if site[0] in ("include_str", "include_bytes"):
            literal = re.match(r'\s*!\s*\(\s*"([^"\\:]+)"\s*,?\s*\)', text[site.end():])
            if literal:
                # Climb exactly to the package root. Even a path that leaves
                # and comes back or traverses a symlink needs a reason.
                prefix = "../" * len(source.parent.relative_to(crate).parts)
                name = literal[1].removeprefix(prefix)
                readme = (site[0] == "include_str" and name == "README.md"
                          and re.search(r'\bdoc\s*=\s*$', text[:start]))
                if literal[1].startswith(prefix) and (readme or name.startswith("testdata/")):
                    target = crate / name
                    if ".." not in Path(name).parts and target.resolve() == target and target.is_file():
                        continue
        if line and line not in used and re.fullmatch(rf"\s*// {marker}:\s*\S.*", lines[line - 1]):
            used.add(line)
            continue
        yield f"{source}:{line + 1}: explain this exception on the preceding line with // {marker}:"


class Checks(unittest.TestCase):
    def test_converter_inventory_rejects_extra_missing_and_repeated_files(self):
        expected = {"wycheproof/a.txt", "wycheproof/ab.txt", "mldsa/full.bin"}
        self.assertEqual(list(converter_errors(["ab", "a"], expected)), [])
        for inputs in (["ab"], ["a", "ab", "c"], ["a", "ab", "a"]):
            self.assertTrue(list(converter_errors(inputs, expected)))

    def test_suffix_origin_binds_rules_and_input(self):
        table = '    "example",\n'
        record = suffix.origin("a" * 40, "2026-01-01", "b" * 64, table)
        self.assertEqual(list(origin_errors(record, "// header\r\n" + table.replace("\n", "\r\n"))), [])
        self.assertTrue(list(origin_errors(record, table * 2)))
        for field, value in (("revision", "c" * 40), ("date", "2026-01-02"), ("input_sha256", "d" * 64)):
            self.assertTrue(list(origin_errors({**record, field: value}, table)))

    def test_limbo_origin_requires_full_pins_and_utc(self):
        pin = dict(revision="a" * 40, sha256="b" * 64, excepted="c" * 64, instant="2026-01-01T12:00:00Z")
        self.assertEqual(list(limbo_errors(pin)), [])
        for field in pin:
            self.assertTrue(list(limbo_errors({**pin, field: pin[field][:-1]})))

    def test_mldsa_pins_are_bound_to_filenames(self):
        sample, full = "a" * 64, "b" * 64
        expected = {"mldsa/sample.bin": sample, "mldsa/full.bin": full}
        source = (f'const SAMPLE: Fixture = Fixture {{ file: "sample.bin", digest: "{sample}", }};\n'
                  f'const FULL: Fixture = Fixture {{ file: "full.bin", digest: "{full}", }};\n')
        self.assertEqual(list(mldsa_pin_errors(source, expected)), [])
        swapped = {"mldsa/sample.bin": full, "mldsa/full.bin": sample}
        self.assertEqual(len(list(mldsa_pin_errors(source, swapped))), 2)
        self.assertEqual(len(list(mldsa_pin_errors("", expected))), 2)
        self.assertEqual(len(list(mldsa_pin_errors(source * 2, expected))), 2)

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
        for name, expected in (("straumr-base", 0), ("straumr-crypto", 1), ("app", 1)):
            pkg = dict(name=name, dependencies=[dict(dep, name="libc"), dep])
            self.assertEqual(len(list(workspace.entropy_errors(pkg))), expected)

    def test_dependencies_that_the_rules_find(self):
        """What the rules mean. brokkr reads the graph itself, with the kinds of dependency as they are here."""
        config = workspace.read(release.ROOT / "brokkr.toml")
        rules = {rule["name"]: rule for rule in config["dependency_rule"] if "name" in rule}

        def rejected(rule, edges):
            kinds = rule.get("kinds", ["normal", "build", "dev"])
            reached, pending = set(), [rule["from"]]
            while pending:
                name = pending.pop()
                for parent, child, kind in edges:
                    # The tests of a dependency are not built.
                    if parent == name and kind in kinds and child not in reached and (
                            kind != "dev" or name == rule["from"]):
                        reached.add(child)
                        if "sweep" in rule:
                            pending.append(child)
            forbid = rule["forbid"]
            return not reached.isdisjoint([forbid] if isinstance(forbid, str) else forbid)

        crypto = "straumr-crypto"
        for name, crate, cases in [
            ("bench-without-test-events", "straumr-bench", [
                ([("straumr-test-events", "normal")], True),
                ([("straumr-test-events", "dev")], True),
                ([("straumr-test-crypto", "normal"), ("straumr-test-crypto", "straumr-test-events", "normal")], True),
                ([("straumr-test-crypto", "normal"), ("straumr-test-crypto", "straumr-test-events", "dev")], False),
                ([("straumr-test-base", "normal")], False),
            ]),
            ("test-support-without-host", "straumr-test-support", [
                ([("straumr-host", "normal")], True), ([("straumr-host", "dev")], False),
            ]),
            ("crypto-without-host", crypto, [
                ([("straumr-test-support", "dev"), ("straumr-test-support", "straumr-host", "normal")], True),
                ([("straumr-test-support", "dev"), ("straumr-test-support", "straumr-host", "dev")], False),
            ]),
            ("ws-without-proxy", "straumr-ws", [
                ([("straumr-proxy", "dev")], True),
                ([("straumr-test-ws", "dev"), ("straumr-test-ws", "straumr-proxy", "normal")], True),
            ]),
            ("http-core-without-host", "straumr-http-core", [
                ([("straumr-host", "normal")], True), ([("straumr-host", "build")], True),
                ([("straumr-base", "normal"), ("straumr-base", "straumr-host", "normal")], True),
                ([("straumr-test-support", "dev"), ("straumr-test-support", "straumr-host", "normal")], True),
            ]),
            ("pki-without-tls", "straumr-pki", [
                ([("straumr-tls", "normal")], True), ([("straumr-tls", "dev")], True),
                ([("straumr-test-tls", "dev"), ("straumr-test-tls", "straumr-tls", "normal")], True),
                ([(crypto, "normal")], False),
            ]),
            ("pki-without-host", "straumr-pki", [
                ([("straumr-host", "normal")], True), ([("straumr-host", "build")], True),
                ([(crypto, "normal"), (crypto, "straumr-host", "normal")], True),
                ([("straumr-test-support", "dev"), ("straumr-test-support", "straumr-host", "normal")], True),
            ]),
            ("sftp-without-direct-crypto", "straumr-sftp", [
                ([(crypto, "normal")], True), ([(crypto, "dev")], True), ([(crypto, "build")], True),
                ([("straumr-base", "normal")], False),
            ]),
            ("dial-without-http", "straumr-dial", [
                ([("straumr-http", "dev")], True), ([("straumr-http", "normal")], True),
            ]),
            ("dial-without-bodies", "straumr-dial", [
                ([("mzstd", "normal")], True), ([("straumr-tls", "normal"), ("straumr-tls", "serde_json", "normal")], True),
                ([("serde_json", "dev")], False),
            ]),
            ("proxy-without-http", "straumr-proxy", [
                ([("straumr-http", "dev")], False), ([("straumr-http", "normal")], True),
            ]),
            ("ws-without-http", "straumr-ws", [
                ([("straumr-dial", "normal"), ("straumr-dial", "straumr-http", "normal")], True),
            ]),
            ("http-crypto-through-tls", "straumr-http", [
                ([(crypto, "normal")], True), ([(crypto, "build")], True), ([(crypto, "dev")], False),
                ([("straumr-tls", "normal"), ("straumr-tls", crypto, "normal")], False),
            ]),
        ]:
            for edges, wrong in cases:
                with self.subTest(rule=name, edges=edges):
                    edges = [edge if len(edge) == 3 else (crate, *edge) for edge in edges]
                    self.assertEqual(rejected(rules[name], edges), wrong)

    def test_sftp_crypto_only_through_ssh(self):
        crypto = "straumr-crypto"
        for edges, wrong in [
                ([("straumr-host", "normal"), ("straumr-host", crypto, "normal")], True),
                ([("straumr-test-support", "dev"), ("straumr-test-support", crypto, "normal")], True),
                ([("straumr-host", "normal"), ("straumr-host", crypto, "dev")], False),
                ([("straumr-ssh", "normal"), ("straumr-ssh", crypto, "normal")], False),
        ]:
            inventory = {"straumr-sftp": {"dependencies": []}}
            for edge in edges:
                parent, child, kind = edge if len(edge) == 3 else ("straumr-sftp", *edge)
                inventory.setdefault(parent, {"dependencies": []})["dependencies"].append(
                    dict(name=child, kind=kind))
            with self.subTest(edges=edges):
                self.assertEqual(bool(list(workspace.sftp_crypto_errors(inventory))), wrong)

    def test_http_client_is_only_for_pac(self):
        http = dict(name="straumr-http", dependencies=[], features={})
        fetch = dict(name=http["name"], rename="fetch", kind=None, optional=True,
                     uses_default_features=False, features=[])
        proxy = dict(name="straumr-proxy", dependencies=[fetch], features={
            "pac": ["dep:fetch"], "default": ["fetch?/blocking"], "tokio": ["fetch?/tokio"]})
        ws = dict(name="straumr-ws", dependencies=[
            dict(fetch, name=proxy["name"], rename=None, optional=False, features=["tokio"])],
            features={})
        inventory = {p["name"]: p for p in (http, proxy, ws)}
        for pkg in (ws, proxy):
            self.assertFalse(list(workspace.dial_errors(pkg, inventory)))
        proxy["features"]["tokio"] = ["fetch/tokio"]
        for pkg in (ws, proxy):
            self.assertTrue(list(workspace.dial_errors(pkg, inventory)))
        proxy["features"]["tokio"] = ["pac"]
        self.assertTrue(list(workspace.dial_errors(proxy, inventory)))

    def test_http1_features_cannot_pull_in_h2(self):
        core = dict(name="straumr-http-core", dependencies=[], features={"h2": []})
        edge = dict(name=core["name"], rename="engine", kind=None, optional=True,
                    uses_default_features=False, features=[])
        client = dict(name="straumr-http", dependencies=[edge], features={
            "default": ["driver", "h2"], "driver": ["dep:engine"], "h2": ["engine?/h2"]})
        via = dict(edge, name=client["name"], rename=None, optional=False, features=["driver"])
        consumer = dict(name="consumer", dependencies=[via], features={})
        inventory = {p["name"]: p for p in (core, client, consumer)}
        for pkg in inventory.values():
            self.assertFalse(list(workspace.http1_errors(pkg, inventory)))
        via["uses_default_features"] = True
        self.assertTrue(list(workspace.http1_errors(consumer, inventory)))
        client["features"]["extra"] = ["engine?/h2"]
        self.assertTrue(list(workspace.http1_errors(client, inventory)))

    def test_fixtures_stay_out_of_published_builds(self):
        pki = dict(name="straumr-pki", dependencies=[], features={"default": ["roots"], "roots": [], "test-support": []})
        edge = dict(name=pki["name"], rename=None, kind=None, optional=False,
                    uses_default_features=False, features=[])
        for changed, features, wrong in [
            ({}, {}, False),
            (dict(features=["test-support"], kind="dev"), {}, False),
            (dict(features=["test-support"]), {}, True),
            (dict(features=["test-support"], kind="build"), {}, True),
            ({}, {"system": ["straumr-pki/test-support"]}, True),
            (dict(rename="certs", optional=True), {"system": ["dep:certs", "certs?/test-support"]}, True),
        ]:
            with self.subTest(changed=changed, features=features):
                tls = dict(name="straumr-tls", dependencies=[dict(edge, **changed)], features=features)
                # Through a sibling as well.
                app = dict(name="app", features={}, dependencies=[
                    dict(edge, name="straumr-tls", features=list(features))])
                inventory = {p["name"]: p for p in (pki, tls, app)}
                self.assertFalse(list(workspace.fixture_errors(pki, inventory)))
                for pkg in (tls, app):
                    self.assertEqual(bool(list(workspace.fixture_errors(pkg, inventory))), wrong)

    def test_variants_behind_a_feature_need_an_open_enum(self):
        gate = '    #[cfg(feature = "h2")]\n'
        plain = "pub enum Version {\n    Http1,\n    Http2,\n}\n"
        gated = plain.replace("    Http2", gate + "    /// The other.\n    #[doc(hidden)]\n    Http2")
        several = plain.replace("    Http2", '    #[cfg(any(\n        feature = "a",\n        unix\n    ))]\n    Http2')
        for source, wrong in [
            (plain, 0), (gated, 1), (several, 1),
            ("/// Text.\n#[non_exhaustive]\n#[derive(Debug)]\n" + gated, 0),
            # Not that of the enum before it.
            ("#[non_exhaustive]\n" + plain + gated, 1),
            (gated.replace("pub enum", "pub(crate) enum"), 0),
            (gated.replace('feature = "h2"', "unix"), 0),
            ("pub enum Event {\n    Retired {\n    " + gate + "        code: u32,\n    },\n}\n", 0),
        ]:
            self.assertEqual(len(list(features.enum_errors(source))), wrong, source)

    def test_engines_only_share_base(self):
        for name, kind, count in [("straumr-base", None, 0), ("straumr-diagnostics", None, 1),
                                  ("straumr-new", "build", 1), ("straumr-test-support", "dev", 0)]:
            edge = {"name": name, "kind": kind, "rename": "alias", "optional": True}
            inventory = {"straumr-http-core": {"dependencies": [edge]}, "straumr-base": {"dependencies": []},
                         "straumr-pki": {"dependencies": []}}
            self.assertEqual(len(list(workspace.engine_errors(inventory))), count)
        inventory["straumr-base"]["dependencies"].append({"name": "straumr-host", "kind": None})
        self.assertEqual(len(list(workspace.engine_errors(inventory))), 1)

    def test_certificates_know_nobody_who_connects(self):
        for name, kind, count in [("straumr-crypto", None, 0), ("straumr-diagnostics", None, 0), ("straumr-tls", None, 1),
                                  ("straumr-host", None, 1), ("straumr-new", "build", 1), ("straumr-test-support", "dev", 0)]:
            edge = {"name": name, "kind": kind, "rename": "alias", "optional": True}
            inventory = {"straumr-http-core": {"dependencies": []}, "straumr-base": {"dependencies": []},
                         "straumr-pki": {"dependencies": [edge]}}
            with self.subTest(name=name):
                self.assertEqual(len(list(workspace.engine_errors(inventory))), count)

    def test_leaf_of_the_test_crates(self):
        inventory = {"straumr-test-wait": {"dependencies": [
            {"name": "tokio", "kind": None}, {"name": "straumr-base", "rename": "base", "kind": "dev"},
        ]}, "straumr-base": {}}
        for name in ("wire", "compiler", "base", "support"):
            inventory[f"straumr-test-{name}"] = {"dependencies": []}
        self.assertEqual(len(list(workspace.leaf_errors(inventory))), 1)
        inventory["straumr-diagnostics"] = {}
        for name in ("wire", "compiler", "base", "support"):
            deps = inventory[f"straumr-test-{name}"]["dependencies"]
            deps.append({"name": "straumr-diagnostics", "kind": "dev"})
            self.assertEqual(len(list(workspace.leaf_errors(inventory))), 2)
            deps.clear()

    def test_examples_of_pages_are_compiled(self):
        root = {Path("crates/a/src/lib.rs"): '#[doc = include_str!("../../../docs/a.md")]\nmod a {}\n'
                                             'const TEXT: &str = include_str!("../../../docs/b.md");'}
        for name, text, wrong in [
            ("docs/a.md", "```rust\n", 0), ("docs/b.md", "```rust\n", 1), ("docs/c.md", "  ```rust,no_run\n", 1),
            ("docs/d.md", "```toml\n", 0),
        ]:
            with self.subTest(name=name):
                self.assertEqual(len(list(workspace.example_errors({Path(name): text}, root))), wrong)

    def test_core_foundation_owner(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as directory:
            crates = Path(directory)
            owner = crates / "straumr-base/src/cf.rs"
            other = crates / "client/src/system/mac.rs"
            for path in (owner, other):
                path.parent.mkdir(parents=True)
            owner.write_text("", encoding="utf-8")
            self.assertEqual(list(workspace.core_foundation_errors(crates)),
                             [f"{owner}: no Core Foundation declarations found"])
            owner.write_text("fn CFRelease(value: Ref);", encoding="utf-8")
            other.write_text("pub fn CFNewBinding();", encoding="utf-8")
            self.assertEqual(list(workspace.core_foundation_errors(crates)), [])
            owner.write_text("fn CFRelease(value: Ref);\npub fn CFNewBinding(\n);", encoding="utf-8")
            self.assertEqual(list(workspace.core_foundation_errors(crates)),
                             [f"{other}: use straumr_base::cf for CFNewBinding"])

    def test_patience_of_the_environment(self):
        import json
        rows = release.ROOT / "crates/straumr-test-wait/testdata/patience.txt"
        for row in rows.read_text(encoding="utf-8").splitlines():
            seconds, raw = row.split("|")
            with self.subTest(row=row):
                self.assertEqual(bool(list(workspace.patience_errors(json.loads(raw)))), seconds == "-")
        for value in (None, "0" * 9999 + "1"):
            self.assertEqual(list(workspace.patience_errors(value)), [])
        self.assertEqual(len(list(workspace.patience_errors("\udcff"))), 1)

    def test_environment_reader_locations(self):
        config = workspace.read(release.ROOT / "brokkr.toml")
        def load(name):
            return (release.ROOT / name).read_text(encoding="utf-8")
        self.assertEqual(list(workspace.owner_errors(config, load)), [])
        for duplicate in (True, False):
            def moved(name):
                source = load(name)
                if name.endswith("machine.rs"):
                    return source + '"STRAUMR_TEST_ROOT"'
                if not duplicate and name.endswith("settings.rs"):
                    return source.replace('"STRAUMR_TEST_ROOT"', '""')
                return source
            self.assertTrue(list(workspace.owner_errors(config, moved)))

    def test_cpu_profile_rows(self):
        data = 'profiles ! { shared A "a" [ ],\n arm B "b" ["sha2",], }'
        self.assertEqual(workspace.cpu_profiles(data), {"a": "shared", "b": "arm"})
        for wrong in [data.replace("arm", "other"), data.replace('"b"', '"a"'), data + "extra"]:
            with self.assertRaises(ValueError):
                workspace.cpu_profiles(wrong)

    def test_bench_masks_follow_shared_profiles(self):
        levels = workspace.cpu_profiles((release.ROOT / workspace.CPU_PROFILES).read_text(encoding="utf-8"))
        self.assertEqual(levels["host"], "unmasked")
        table = workspace.read(release.ROOT / "devtools/bench/catalog/benches-crypto.toml")
        mask = table["bench_params"]["crypto_mask"]["mask"]
        self.assertFalse(list(workspace.mask_errors(mask, levels)))
        self.assertTrue(list(workspace.mask_errors(mask, levels | {"host": "arm"})))
        choices = mask["choices"]
        for bad in [choices[1:], choices[:-1], choices + ["host"], choices + ["neon-only"],
                    choices + ["portable"], choices + ["mystery"]]:
            self.assertTrue(list(workspace.mask_errors(mask | {"choices": bad}, levels)))
        self.assertTrue(list(workspace.mask_errors(mask | {"default": "portable"}, levels)))

    def test_environment_of_lanes_and_guide(self):
        rows = {"STRAUMR_NATIVE_BUILD": "A switch.", "STRAUMR_TEST_CPU": "A level.", "STRAUMR_EXPECT_CPU": "A level."}
        source = "".join(f'"{name}"' for name in rows)

        def errors(rows, env, declarations=source):
            guide = "".join(f"| `{name}` | Owner | {meaning} |\n" for name, meaning in rows)
            config = {
                "textlint": [{"name": "test-environment-owners", "exclude": ["owner.rs"]}],
                "check": [{"name": "plain"}, {"name": "lane", "env": env}], "lint_sweep": [],
            }
            def read(path):
                if path == workspace.CPU_PROFILES:
                    return 'profiles! { shared PORTABLE "portable" [], shared HASWELL "haswell" ["avx2"], arm NEON "neon" [], unmasked HOST "host" [], }'
                return guide if path.endswith(".md") else declarations
            return list(workspace.environment_errors(config, read))

        for env, wrong in [
            ({}, 0), ({"STRAUMR_NATIVE_BUILD": "1", "STRAUMR_TEST_CPU": "haswell", "CARGO_TERM_COLOR": "0"}, 0),
            ({"STRAUMR_NATIVE_BUILD": "0"}, 1), ({"STRAUMR_NATIVE_BUILD": ""}, 1),
            ({"STRAUMR_TEST_CPU": "host"}, 0), ({"STRAUMR_TEST_CPU": "neon"}, 1),
            ({"STRAUMR_TEST_CPU": ""}, 1), ({"STRAUMR_TEST_CPU": "none"}, 1), ({"STRAUMR_TEST_CPU2": "haswell"}, 1),
            ({"STRAUMR_EXPECT_CPU": "haswell"}, 1),
        ]:
            with self.subTest(env=env):
                self.assertEqual(len(errors(rows.items(), env)), wrong)
        for changed in [
            [*rows.items(), ("STRAUMR_TEST_CPU", "Again.")],
            [*rows.items(), ("STRAUMR_OTHER_2", "Stale.")],
            list(rows.items())[:-1],
        ]:
            with self.subTest(rows=changed):
                self.assertEqual(len(errors(changed, {})), 1)

        extra = [*rows.items(), ("STRAUMR_OTHER_2", "Extra.")]
        self.assertEqual(errors(extra, {}, source + '"STRAUMR_OTHER_2"'),
                         ["STRAUMR_OTHER_2: no test input owner declared"])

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

    def test_library_features_select_one_package_and_one_feature(self):
        pkg = dict(name="app", publish=None, features={"default": ["a"], "a": [], "b": []}, metadata={})
        inventory = {"app": pkg, "lib": dict(pkg, name="lib", features={"b": []}),
                     "helper": dict(pkg, name="helper", publish=[])}
        members = libraries.published(inventory)
        source = libraries.projection(members)
        lanes = tomllib.loads(source)["lint_sweep"]
        self.assertTrue(all(lane["resolve"] == "alone" and lane["when"] == "off" for lane in lanes))
        self.assertEqual([(lane["packages"], lane.get("no_default_features", False), lane.get("features"))
                          for lane in lanes], [
            (["app", "lib"], False, None), (["app", "lib"], True, None),
            (["app"], True, ["a"]), (["app", "lib"], True, ["b"]),
        ])
        with (patch.object(subprocess, "run") as probe, redirect_stdout(StringIO()),
              patch.object(libraries, "MATRIX") as matrix):
            matrix.read_text.return_value = source.replace('resolve = "alone"', 'resolve = "workspace"')
            with self.assertRaises(ValueError):
                libraries.check(members)
            probe.assert_not_called()
            matrix.read_text.return_value = source
            probe.return_value.returncode = 0
            libraries.check(members)
            self.assertEqual([call.args[0] for call in probe.call_args_list], [
                ["brokkr", "clippy", "--lib", "--sweep", lane["name"]] for lane in lanes])
            probe.return_value.returncode = 1
            probe.return_value.stdout = "error[unused_imports] crates/app/src/lib.rs:1:5 unused import"
            with redirect_stderr(StringIO()), self.assertRaisesRegex(SystemExit, "4 library sweeps"):
                libraries.check(members)

    def test_library_refusal_requires_the_declared_diagnostic_alone(self):
        message = "client needs a driver"
        policy = {"client": message}
        pkg = dict(name="app", features={"client": []}, metadata={"straumr": {"refused-alone": policy}},
                   manifest_path=str(release.ROOT / "crates/app/Cargo.toml"))
        self.assertEqual(list(libraries.sweeps({"app": pkg})), [
            ("refused-app-client", ["app"], "client", message),
            ("defaults", ["app"], None, None), ("bare", ["app"], None, None)])
        output = f"[error]   cargo clippy: 1 error\n[error]     error crates/app/src/lib.rs:2:1 {message}\n"
        result = subprocess.CompletedProcess([], 1, output)
        self.assertTrue(libraries.accepted(pkg, result, message))
        self.assertFalse(libraries.accepted(pkg, result, None))
        for status, text in [(0, ""), (124, output), (1, output.replace("app", "dep")),
                             (1, output.replace(message, "different error")),
                             (1, output.replace("1 error", "2 errors") + "  error[dead_code] unused")]:
            with self.subTest(status=status, output=text):
                self.assertFalse(libraries.accepted(pkg, subprocess.CompletedProcess([], status, text), message))
        for feature, value in [("removed", message), ("default", message), ("client", " ")]:
            policy.clear()
            policy[feature] = value
            with self.assertRaises(ValueError):
                libraries.refusals(pkg)

    def test_release_requires_library_checks_on_the_same_commit(self):
        with (patch.object(release, "run", return_value=b"abc\n"),
              patch.object(libraries, "main") as matrix,
              patch.object(subprocess, "run") as archive):
            matrix.side_effect = SystemExit("broken library")
            with self.assertRaisesRegex(SystemExit, "broken library"):
                release.main()
            archive.assert_not_called()
            matrix.side_effect = None
            archive.return_value.returncode = 0
            release.main()
            self.assertEqual(archive.call_args.args[0], ["brokkr", "run", "release-archives", "abc"])
            release.main(without_sftp=True)
            self.assertEqual(archive.call_args.args[0],
                             ["brokkr", "run", "release-archives", "abc", "--without-sftp"])
            with self.assertRaisesRegex(SystemExit, "HEAD changed"):
                release.archives_for("def")
            archive.return_value.returncode = 1
            with self.assertRaisesRegex(SystemExit, "archive check"):
                release.main()

    def test_sftp_can_only_be_omitted_as_a_leaf(self):
        ssh = {"dependencies": []}
        members = {"straumr-ssh": ssh, "straumr-sftp": {"dependencies": [{"name": "straumr-ssh"}]}}
        self.assertEqual(release.release_members(members, True), {"straumr-ssh": ssh})
        self.assertEqual(len(release.release_members(members, False)), 2)
        ssh["dependencies"].append({"name": "straumr-sftp", "kind": "dev", "rename": "client"})
        with self.assertRaisesRegex(SystemExit, "straumr-ssh depends"):
            release.release_members(members, True)

    def test_release_renamed_sibling(self):
        spec = {"package": "app", "path": "app", "version": "=0.1.2"}
        config = {"package": {"version": "0.1.2"}, "dependencies": {"alias": spec}}
        members = {"app": {"manifest_path": str(release.ROOT / "app/Cargo.toml")}}
        self.assertEqual(list(release.check_workspace(config, {}, members, {})), [])
        for version in ("0.1.2", "^0.1.2", "=0.1", "=0.1.1", None):
            spec["version"] = version
            with self.subTest(version=version):
                self.assertEqual(list(release.check_workspace(config, {}, members, {})),
                                 ["workspace: alias must name the path and version =0.1.2 of app"])

    def test_release_siblings_are_exact_for_cargo_too(self):
        spec = {"path": "app", "version": "=0.1.2"}
        config = {"package": {"version": "0.1.2"}, "dependencies": {"app": spec}}
        dep = dict(name="app", path="app", kind=None, source=None)
        app = dict(version="0.1.2", dependencies=[dep], manifest_path=str(release.ROOT / "app/Cargo.toml"))
        for req, wrong in (("=0.1.2", 0), ("^0.1.2", 1), ("=0.1", 1), ("=0.1.1", 1)):
            dep["req"] = req
            with self.subTest(req=req):
                errors = list(release.check_workspace(config, {"app": app}, {"app": app}, {("app", "0.1.2"): set()}))
                self.assertEqual(errors, [f"app: expected a path and =0.1.2 for app, got {req}"] * wrong)

    def test_registry_minimum_matches_the_members_own_locked_edge(self):
        config = {"package": {"version": "0.1.2"}, "dependencies": {}}
        dep = dict(name="parser", source=release.CRATES_IO, kind="dev", req="^1.0.1")
        tool = dict(version="0.0.0", dependencies=[dep])
        graph = {("tool", "0.0.0"): {("parser", "1.0.2")}, ("parser", "1.0.1"): set()}
        self.assertEqual(list(release.check_workspace(config, {"tool": tool}, {}, graph)),
                         ["tool: asks for parser ^1.0.1, locked 1.0.2"])
        dep["req"] = "^1.0.2"
        self.assertEqual(list(release.check_workspace(config, {"tool": tool}, {}, graph)), [])

    def test_release_siblings_are_exact_in_the_archive(self):
        packages = {"app": {"publish": None}, "peer": {"publish": None}}
        pkg = dict(name="app", version="0.1.2", manifest_path=str(release.ROOT / "crates/app/Cargo.toml"))
        for table in ("[dependencies]", "[dev-dependencies]", "[target.'cfg(unix)'.dependencies]"):
            section = "dev-dependencies" if "dev" in table else "dependencies"
            for version, wrong in (("=0.1.2", 0), ("0.1.2", 1), ("^0.1.2", 1), ("=0.1", 1), ("=0.1.1", 1)):
                files = {
                    ".cargo_vcs_info.json": '{"git": {"sha1": "abc"}, "path_in_vcs": "crates/app"}',
                    "Cargo.lock": "package = []",
                    "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.2"\n'
                                  f'{table}\nalias = {{ package = "peer", version = "{version}" }}\n',
                }
                with self.subTest(table=table, version=version), \
                        tempfile.TemporaryDirectory(dir=scratch()) as name, \
                        patch.object(release, "GENERATED", set()), \
                        patch.object(release, "check_files", return_value=[]), \
                        patch.object(release, "check_metadata", return_value=[]), \
                        patch.object(release, "check_lock", return_value=[]):
                    path = Path(name) / "app-0.1.2.crate"
                    with release.tarfile.open(path, "w:gz") as archive:
                        for file, content in files.items():
                            entry = release.tarfile.TarInfo(f"app-0.1.2/{file}")
                            entry.size = len(content)
                            archive.addfile(entry, BytesIO(content.encode()))
                    errors = list(release.check_package(pkg, path, packages, {}, {}, "abc"))
                    self.assertEqual(errors, [f"app: {section} wants peer {version}, expected =0.1.2"] * wrong)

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

    def test_capture_protocol(self):
        case = '<testcase classname="straumr-test-base" name="tests::capture_skip_protocol"><system-err>{}</system-err></testcase>'
        for output, code in [
            ("", 1), ("capture-v1 SKIPPED:", 0), ("capture-v1 SKIP:", 1),
            ("capture-v1 SKIPPED:\ncapture-v1 SKIPPED:", 1),
        ]:
            xml = "<testsuite>" + case.format(output) + '<testcase classname="optional" name="other"><system-err>SKIPPED: private</system-err></testcase></testsuite>'
            with patch.dict(required.KINDS["workspace"], {("linux", "x86_64"): [required.CAPTURE]}), \
                    patch.object(sys, "platform", "linux"), \
                    patch.object(required.platform, "machine", return_value="AMD64"), \
                    patch("builtins.open", mock_open(read_data=xml.encode())), redirect_stdout(StringIO()) as log:
                self.assertEqual(required.validate("workspace", "report"), code)
                self.assertNotIn("private", log.getvalue())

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

    def test_scratch_excludes_build_and_checkout(self):
        env = workspace.os.environ
        with patch.dict(env, {SETTING: str(release.ROOT)}), self.assertRaises(ValueError):
            scratch()
        with patch.dict(env, {SETTING: "."}), self.assertRaises(ValueError):
            scratch()
        with patch.dict(env, TMPDIR=str(release.ROOT)), self.assertRaises(ValueError):
            env.pop(SETTING, None)
            scratch()
        with run_directory() as root, patch.dict(env, {SETTING: root}):
            for key in ("CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"):
                with self.subTest(key=key), patch.dict(env, {key: root}), self.assertRaises(ValueError):
                    scratch()
            home = Path(root) / "cargo"
            home.mkdir()
            with patch.dict(env, CARGO_HOME=str(home)):
                for key in ("target-dir", "build-dir"):
                    (home / "config.toml").write_text(f'[build]\n{key} = "."\n', encoding="utf-8")
                    with self.subTest(key=key), self.assertRaises(ValueError):
                        scratch()

    def test_only_the_owned_run_is_collected(self):
        with run_directory() as other:
            neighbor = Path(other) / "str-1-0"
            neighbor.mkdir()

            def gate(command, *, env):
                self.assertEqual(command, ["brokkr", "check"])
                run = Path(env[SETTING])
                abandoned = run / neighbor.name
                abandoned.mkdir()
                (abandoned / "partial").write_bytes(b"child output")
                return subprocess.CompletedProcess(command, 1)

            with patch.object(subprocess, "run", side_effect=gate) as start:
                self.assertEqual(scratch_main(["check"]), 1)
            self.assertFalse(Path(start.call_args.kwargs["env"][SETTING]).exists())
            self.assertTrue(neighbor.is_dir())

    def test_ci_collects_failed_test_output(self):
        with run_directory() as parent, patch.dict(workspace.os.environ, RUNNER_TEMP=parent), \
                patch.object(subprocess, "run") as start:
            start.return_value.returncode = 7
            self.assertEqual(scratch_main(["--ci", "cargo", "test"]), 7)
            self.assertEqual(start.call_args.args[0], ["cargo", "test"])
            directory = Path(start.call_args.kwargs["env"][SETTING])
            self.assertEqual(directory.parent, Path(parent).resolve())
            self.assertFalse(directory.exists())

    def test_instrument_guards(self):
        for text in ("const PATIENCE: Duration = duration();", "command.spawn()", "#!/bin/sh", "ip link set lo up"):
            self.assertTrue(list(workspace.instrument_errors(Path("peer.rs"), text)))
        for text in ("std::env::temp_dir()", "fs::create_dir_all(path)", "child.stdout.take()",
                     "stdin().lock().read_line(&mut s)", "observer.lock().unwrap().notify(event)"):
            self.assertTrue(list(workspace.instrument_errors(Path("peer.rs"), text)), text)
        self.assertFalse(list(workspace.instrument_errors(Path("process.rs"), "command.spawn()")))

    def test_sftp_domains(self):
        config = workspace.read(release.ROOT / "brokkr.toml")
        for name, pattern, replacement in [
            ("sftp.lua", "mib = 1048576", "mib = 1000000"),
            ("catalog.lua", '["sftp-list"] = "lists"', '["sftp-list"] = "count"'),
            ("schema.rs", "1024, 261120", "1, 261120"),
        ]:
            def mutate(path):
                source = path.read_text(encoding="utf-8")
                return source.replace(pattern, replacement) if path.name == name else source
            errors = list(workspace.registry_errors(config, text=mutate))
            self.assertEqual(len(errors), 1)
            self.assertIn(name + ": refresh", errors[0])

    def test_orphaned_bench_module(self):
        import bench_inventory as inventory
        config = workspace.read(release.ROOT / "brokkr.toml")
        orphan = inventory.SRC / "server/load/commands.rs"
        remaining = [(path, data) for path, data in inventory.projections() if path != orphan]
        with patch.object(inventory, "projections", return_value=remaining):
            self.assertEqual(list(inventory.errors(config)), [f"{orphan}: no longer projected by the catalog"])

    def test_bench_projections(self):
        config = workspace.read(release.ROOT / "brokkr.toml")
        for name in ("ws/commands.rs", "roles.rs", "lib/catalog.lua", "tests/catalog.lua", "schema.rs",
                     "field.rs", "network/bootstrap.rs", "needs.rs", "dispatch.rs", "schemes.lua", "benches-ws.toml"):
            def mutate(path):
                source = path.read_text(encoding="utf-8")
                return source + "drift" if path.match(name) else source
            errors = list(workspace.registry_errors(config, text=mutate))
            self.assertEqual(len(errors), 1)
            self.assertIn(name + ": refresh", errors[0])

    def test_registry(self):
        config = workspace.read(release.ROOT / "brokkr.toml")

        def rename(path):
            source = path.read_text(encoding="utf-8")
            return source.replace("sftp-files", "oops") if path.stem == "sftp-files" else source

        self.assertEqual(list(workspace.registry_errors(config, text=rename)),
                         ["sftp-files: script does not use its declaration"])
        config["include"].pop()
        self.assertEqual(list(workspace.registry_errors(config)),
                         ["bench include list differs from family tables"])

    def test_bench_recipes(self):
        config = workspace.read(release.ROOT / "brokkr.toml")
        self.assertEqual(list(workspace.bench_errors(config)), [])
        lane = next(lane for lane in config["check"] if lane["name"] == "bench-allocations")
        lane["rustflags"].pop()
        self.assertTrue(list(workspace.bench_errors(config)))

    def test_inventory_projection(self):
        source = (release.ROOT / "brokkr.toml").read_text(encoding="utf-8")
        projected = workspace.project_lanes(source, {"alpha", "beta"}, {"beta/optional"})
        self.assertEqual(workspace.project_lanes(projected, {"beta", "alpha"}, {"beta/optional"}), projected)
        config = tomllib.loads(projected)
        full = [lane for lane in config["check"] + config["lint_sweep"] if lane["name"] in workspace.FULL_SWEEPS]
        self.assertEqual(len(full), 4)
        for lane in full:
            self.assertEqual(lane["packages"], ["alpha", "beta"])
            self.assertEqual(lane["features"], ["beta/optional"])
        self.assertFalse(list(workspace.lane_errors(config)))

    def test_lane_contract(self):
        for label, key in (("alone", "resolve"), ("all", "resolve"), ("all", "rustflags"), ("doctests", "doc_only"),
                           ("windows-all", "target"), ("macos-all", "env")):
            config = workspace.read(release.ROOT / "brokkr.toml")
            self.assertEqual(list(workspace.lane_errors(config)), [])
            lanes = config["check"] + config["lint_sweep"]
            next(lane for lane in lanes if lane["name"] == label).pop(key)
            self.assertTrue(list(workspace.lane_errors(config)))

    def test_standalone_fuzz_observer(self):
        for mode in ("absent", "feature", "dev", "optional"):
            def load(path):
                config = workspace.read(path)
                if path == fuzz.ROOT / "devtools/fuzz/Cargo.toml":
                    name = "straumr-diagnostics"
                    dep = config["dependencies"].pop(name)
                    if mode == "feature":
                        config["dependencies"][name] = {"workspace": True}
                    if mode == "dev":
                        config.setdefault("dev-dependencies", {})[name] = dep
                    if mode == "optional":
                        config["dependencies"][name] = dict(dep, optional=True)
                return config
            with self.subTest(mode=mode):
                self.assertTrue(list(workspace.fuzz_errors(load)))

    def test_coverage_builds(self):
        self.assertEqual(list(workspace.fuzz_errors()), [])
        for directory in (None, *fuzz.packages(fuzz.ROOT).values()):
            for key in ("project", "target-dir", "rustflags", "profile", "overflow-checks"):
                def load(path):
                    config = workspace.read(path)
                    if directory is None or directory in path.parts or path == fuzz.ROOT / "Cargo.toml":
                        for table in (config, config.get("build", {}), config.get("bin", {}),
                                      *config.get("target", {}).values(), config.get("profile", {}).get("fuzz", {})):
                            table.pop(key, None)
                    return config
                with self.subTest(key=key, directory=directory):
                    self.assertTrue(list(workspace.fuzz_errors(load)))

    def test_stage_contract(self):
        label = "windows.yml"
        source = (release.ROOT / ".github/workflows" / label).read_text(encoding="utf-8")
        self.assertEqual(list(workspace.ci_errors(workspace.read(release.ROOT / "Cargo.toml")["workspace"]["package"]["rust-version"])), [])
        for token in ("python -IB scripts/test_scratch.py --ci ", "--run probe", "actions/checkout@", "SHA256:", "cargo test --doc"):
            with self.subTest(token=token):
                self.assertTrue(list(workspace.stage_errors(label, source.replace(token, ""))))

    def test_discovery_diagnostics_reach_job_and_artifact(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as name, patch.object(subprocess, "Popen") as spawn:
            root = Path(name)
            child = spawn.return_value.__enter__.return_value
            message = "error: failed to list tests\n  caused by: invalid line\n"
            child.stderr = StringIO(message)
            child.wait.return_value = 104
            with redirect_stderr(StringIO()) as job:
                self.assertNotEqual(required.run_stage("workspace", root, root), 0)
            self.assertIn(message, job.getvalue())
            self.assertIn("no fresh report", job.getvalue())
            self.assertEqual((root / "workspace.txt").read_text(encoding="utf-8"),
                             message + "nextest exit 104\n")
            self.assertIs(spawn.call_args.kwargs["stderr"], subprocess.PIPE)
            args = spawn.call_args.args[0]
            for flag in ("--failure-output", "--success-output"):
                self.assertEqual(args[args.index(flag) + 1], "never")

    def test_stage_never_reuses_a_report(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as name, patch.object(subprocess, "Popen") as spawn, \
                patch.object(required, "validate", return_value=0) as validate:
            root = Path(name)
            report = root / "target/nextest/ci/junit.xml"
            report.parent.mkdir(parents=True)
            report.write_bytes(b"stale")
            child = spawn.return_value.__enter__.return_value
            child.wait.return_value = 0
            with patch.object(sys, "stderr", StringIO()):
                self.assertEqual(required.run_stage("probe", root, root), 1)
            validate.assert_not_called()
            def finish():
                report.write_bytes(b'<testsuite><testcase name="fresh"><failure message="private"/>'
                                   b'<system-out>fixture</system-out><system-err>panicked</system-err></testcase>'
                                   b'<testcase name="passed"><system-out>hidden</system-out></testcase>'
                                   b'<testcase name="aborted"><error>signal</error></testcase></testsuite>')
                return 7
            child.wait.side_effect = finish
            child.stderr = StringIO("FAIL probe\n")
            with redirect_stderr(StringIO()) as job:
                self.assertEqual(required.run_stage("probe", root, root), 7)
            for message in ("FAIL probe", "private", "fixture", "panicked", "signal"):
                self.assertIn(message, job.getvalue())
            self.assertNotIn("hidden", job.getvalue())
            self.assertEqual((root / "probe.txt").read_text(encoding="utf-8"), "FAIL probe\nnextest exit 7\n")
            validate.assert_called_once_with("probe", report)
            archived = (root / "probe-junit.xml").read_bytes()
            self.assertIn(b"fresh", archived)
            self.assertIn(b"<failure", archived)
            self.assertNotIn(b"private", archived)
            self.assertFalse(report.exists())
            self.assertIs(spawn.call_args.kwargs["stdout"], subprocess.DEVNULL)

    def test_exact_workflow_filters(self):
        source = "cargo nextest run -E 'binary_id(=some-crate::suite) & test(=module::check)'"
        self.assertEqual(list(required.workflow_filters(source)), ["some-crate::suite module::check"])

    def test_required_helpers_do_not_count_as_tests(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as directory:
            root = Path(directory)
            target = root / "lib.rs"
            target.write_text("fn helper() {}", encoding="utf-8")
            inventory = {"app": {"targets": [{"kind": ["lib"], "src_path": str(target)}]}}
            kinds = {"workspace": {("linux", "x86_64"): ["app helper"]}}
            with patch("workspace.ROOT", root), patch("workspace.workspace", return_value=inventory), \
                    patch.object(required, "KINDS", kinds), patch.object(required, "check_probe", return_value=[]), \
                    redirect_stderr(StringIO()) as errors:
                self.assertEqual(required.check_sources(), 1)
                self.assertIn("required CI test missing from sources: app helper", errors.getvalue())

    def test_tls_evidence_references(self):
        header = evidence.HEADING + "\n| A | B | C |\n| --- | --- | --- |\n"
        row = "| rule | `groups.rs`, `pki/verify.rs` | `sample` |\n"
        tests = {"sample"}
        with patch.object(Path, "exists", return_value=True) as exists:
            self.assertEqual(evidence.evidence_errors(header + row, tests), [])
            self.assertEqual(exists.call_count, 2)
        for table, error in [
            (header, "no table"),
            (header + "| only | two |", "expected three cells"),
            (header + row.replace("`groups.rs`, `pki/verify.rs`", ""), "names no implementation"),
            (header + row.replace("groups.rs", "missing.rs"), "no file missing.rs"),
            (header + row.replace("`sample`", ""), "names no test"),
            (header + row.replace("sample", "other"), "no test other"),
            (header + "## Next\n" + row, "no table"),
        ]:
            with self.subTest(table=table), patch.object(
                    Path, "exists", autospec=True, side_effect=lambda path: path.name != "missing.rs"):
                self.assertIn(error, evidence.evidence_errors(table, tests)[0])

    def test_required_test_in_an_inline_module(self):
        source = """mod tests {
    #[test]
    fn check() {}
    fn helper() {}
}
#[tokio::test(flavor = "current_thread")]
#[ignore]
async fn other() {}
backend!(native, sys::Sys);
crate::cpu::observed::kernel_suite! {
    fn dispatch => digests;
    "x86_64" { KERNEL: LEVEL; }
}"""
        names = required.source_names(Path("src/lib.rs"), Path("src/system/decision.rs"), source)
        self.assertEqual(list(names), ["system::decision::tests::check", "system::decision::other",
                                       "system::decision::native", "system::decision::dispatch"])

    def test_probe_names(self):
        self.assertEqual(list(required.check_probe(release.ROOT)), [])
        source = (release.ROOT / "crates/straumr-tls/tests/probe.rs").read_text(encoding="utf-8")
        config = (release.ROOT / "brokkr.toml").read_text(encoding="utf-8")
        for changed, lanes, count in [
            (source.replace("fn tls_gcm_dispatch(", "fn other("), config, 2),
            (source + "\n#[test]\nfn also_tls_gcm_dispatch() {}\n", config, 2),
            (source + "\nmod more {\n    #[test]\n    fn within() {}\n}\n", config, 2),
            (source, config.replace('    "tls_gcm_dispatch",\n', "", 1), 1),
            (source, config.replace('tests = ["probe"]', 'tests = ["other"]', 1), 1),
            (source, config.replace('STRAUMR_TEST_CPU = "portable"', 'STRAUMR_TEST_CPU = "sandybridge"'), 2),
            (source, config.replace('STRAUMR_TEST_CPU = "portable"', '', 1), 1),
            (source, config.replace('rustflags = ["--cfg", "straumr_probe"]\n', "", 1), 1),
        ]:
            root = MagicMock()
            root.__truediv__.side_effect = lambda path, changed=changed, lanes=lanes: Mock(
                read_text=Mock(return_value=lanes if path == "brokkr.toml" else changed))
            with self.subTest(count=count):
                self.assertEqual(len(list(required.check_probe(root))), count)

    def test_file_exceptions(self):
        errors = []
        for root in ("crates", "devtools"):
            for source in (release.ROOT / root).rglob("*.rs"):
                text = source.read_text(encoding="utf-8")
                if "include" in text or "path" in text:
                    crate = next(parent for parent in source.parents if (parent / "Cargo.toml").is_file())
                    errors.extend(file_exceptions(crate, source, text))
        self.assertFalse(errors, "\n".join(errors))

    def test_file_exception_scope(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as folder:
            crate = Path(folder).resolve() / "crate"
            source = crate / "src/lib.rs"
            source.parent.mkdir(parents=True)
            for file in ("README.md", "testdata/a.pem", "../testdata/a.pem", "../other/testdata/a.pem"):
                path = crate / file
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            if sys.platform != "win32":
                (crate / "testdata/link").symlink_to(crate.parent / "testdata/a.pem")
                self.assertTrue(list(file_exceptions(crate, source, 'include_bytes!("../testdata/link")')))
            for text, count in [
                ('#[doc = include_str!("../README.md")]', 0),
                ('write!(out, "These include examples")', 0),
                ('use renamed::{include_bytes as data};', 1),
                ('include_str!("../README.md")', 1),
                ('include_bytes !(\n "../testdata/a.pem"\n)', 0),
                ('include!("../testdata/a.pem")', 1),
                ('include_str!("../../testdata/a.pem")', 1),
                ('include_bytes!("../../other/testdata/a.pem")', 1),
                ('include_str!("../testdata/../../testdata/a.pem")', 1),
                ('include_str!("../testdata/a.pem"); include!("x.rs")', 1),
                ('include_str!(concat!("../testdata/", NAME))', 1),
                ('// embedded:  \ninclude_str!("../model.rs")', 1),
                ('// embedded: generated input\ninclude_bytes!(FILE)', 0),
                ('// embedded: generated input\ninclude_bytes!(FILE); include!(OTHER)', 1),
                ('// path:\n#[path = "a.rs"]', 1),
                ('// path: select the platform\n#[cfg_attr(unix, path = "a.rs")]', 0),
            ]:
                with self.subTest(text=text):
                    self.assertEqual(len(list(file_exceptions(crate, source, text))), count)

    def test_textlint_examples(self):
        """Check patterns and exceptions with Python re. Brokkr handles paths and Rust regions."""
        config = tomllib.loads((release.ROOT / "brokkr.toml").read_text(encoding="utf-8"))
        rules = {rule["name"]: rule for rule in config["textlint"]}

        def found(rule, text):
            pattern = re.compile(rule["pattern"], re.MULTILINE)
            if not rule.get("multiline"):
                spans = [line for line in text.splitlines() if pattern.search(line)]
            else:
                spans = [text[text.rfind("\n", 0, match.end() - len(match[0].lstrip())) + 1:
                              (text + "\n").find("\n", match.end())] for match in pattern.finditer(text)]
            return sum(not any(re.search(form, line) for form in rule.get("except", []) for line in span.splitlines())
                       for span in spans)

        sleeps = [
            ("thread::sleep(MS);", 1), ("tokio::time::sleep(second * 2).await;", 1), ("sleep(MS).await;", 1),
            ("use std::thread::sleep;", 1), ("use tokio::time::{sleep as nap, timeout};", 1),
            ("run(thread::sleep, MS);", 1), ("paused::pass(MS).await;", 0), ("clock.sleep_until(at)", 0),
            ("assert_eq!(clock.sleeps(), 1);", 0),
        ]
        module = [
            ('#![expect(\n    clippy::disallowed_methods,\n    reason = "x"\n)]\n', 1),
            ("#[allow(clippy::unwrap_used, clippy::disallowed_methods)]\npub(crate) mod a;", 1),
            ('#[expect(clippy::disallowed_methods, reason = "x")]\n#[path = "a.rs"]\nmod a;', 1),
            ('#[expect(clippy::disallowed_methods, reason = "x")]\nthread::sleep(MS);\nmod a;', 0),
            ("#[expect(dead_code)]\nmod a;", 0),
        ]
        waits = [
            ("rx.recv_timeout(MS)", 1), ("rx.recv_timeout(Duration::from_secs(5)).unwrap()", 1),
            ("woken_within(second, work).await", 1), ("let x = straumr_test_wait::woken_within(second, work);", 1),
            ("woken_within(\n    Duration::from_millis(5),\n    work,\n)", 1),
            ("thread::park_timeout(MS);", 1), ("woken_within(limit(), work)", 1),
            ("rx.recv_timeout(patience())", 0), ("rx.recv_timeout(straumr_test_wait::patience())", 0),
            ("woken_within(patience() * 2, work)", 0), ("woken_within(3 * patience(), work)", 0),
            ("woken_within(\n    patience(),\n    work,\n)", 0), ("rx.recv_timeout(support::PROMPT)", 0),
            ("rx.recv_timeout(PATIENCE)", 1), ("thread::park_timeout(PATIENCE)", 1),
            ("rx.recv_timeout(PATIENCE_OF_A_PEER)", 1),
            ("paused::within(second, work).await", 0),
            # One line of an argument excuses the others.
            ("woken_within(\n    least(\n        patience(),\n        MS,\n    ),\n    work,\n)", 0),
        ]
        timeouts = [
            ("tokio::time::timeout(second, work).await", 1), ("let x = timeout(second, work);", 1),
            ("timeout(\n    Duration::from_millis(5),\n    work,\n)", 1), ("time::timeout_at(end, work)", 1),
            ("timeout(patience(), work)", 1), ("timeout(\n    patience(),\n    work,\n)", 1),
            ("tokio::time::timeout(support::PROMPT, work)", 1),
            ("timeout(PATIENCE, work)", 1), ("woken_within(patience(), work)", 0),
            # Settings and errors.
            ("request.timeout(second)", 0), ("Error::timeout(stage, end)", 0), ("fn timeout(limit: Duration) {}", 0),
        ]
        joins = [
            ("tokio::join!(a, b)", 1), ("let (a, b) = join!(a, b);", 1), ("tokio::try_join!(a, b)", 1),
            ("join_woken!(a, b)", 0), ("task.join().unwrap()", 0),
        ]
        patience = [
            ("const PATIENCE: Duration = MS;", 1), ("static mut PATIENCE: u32 = 1;", 1),
            ("let PATIENCE = limit();", 1), ("use other::LIMIT as PATIENCE;", 1),
            ("const LONG: Duration = Duration::from_secs(10);", 1),
            ("const LONG: &[u8] = b\"x\";", 0), ("rx.recv_timeout(PATIENCE)", 0),
        ]
        agents = [
            (".timeout_global(Some(Duration::from_secs(10)))", 1),
            (".timeout_global(\n    Some(std::time::Duration::from_millis(5)),\n)", 1),
            (".timeout_global(Some(patience()))", 0), (".timeout_global(None)", 0),
        ]
        prompt = [("pub const PROMPT: Duration = MS;", 1), ("use a::B as PROMPT;", 1), ("use support::PROMPT;", 0)]
        real = [
            ("thread::sleep(MS);", 1), ("std::thread::park_timeout(left);", 1), ("run(thread::sleep, MS);", 1),
            ("::tokio::time::sleep(next).await;", 1), ("tokio::time::sleep_until(at.into())", 1),
            ("tokio::time::timeout(second, work).await", 1), ("time::interval(second)", 1),
            ("use std::thread::{self, sleep};", 1), ("use tokio::{\n    time::{\n        Instant,\n        timeout as limit,\n    },\n};", 1),
            ("async_io::Timer::interval_at(begin, MS)", 1), ("Timer::after(MS).await;", 1),
            ("SystemClock.sleep_until(at).await;", 1), ("SystemClock\n    .sleep_until(at)", 1),
            ("SystemSleep::until(at)", 1), ("SystemSleep::on(&TIMERS, at)", 1),
            ("rx.recv_timeout(step)", 1), ("signal.wait_timeout(state, left)", 1),
            ("signal\n    .wait_timeout_while(state, left, |rung| !*rung)", 1), ("Condvar::wait_timeout(&c, g, left)", 1),
            ("match poll(&mut fds, Some(&limit)) {", 1), ("poll(&mut [], Some(&timespec(length))).ok();", 1),
            ("Ok(poll(&mut fds, timespec.as_ref())? > 0)", 1), ("poll(\n    &mut fds,\n    limit,\n)", 1),
            ("use rustix::event::poll as wait;", 1), ("use rustix::event::{PollFd, poll as wait};", 1),
            ("epoll::wait(&self.epoll, events, Some(&timeout))", 1),
            ("kqueue::kevent(\n    &self.kqueue,\n    &[],\n    events,\n    Some(timeout),\n)", 1),
            ("CFRunLoopRunInMode(kCFRunLoopDefaultMode, slice, 1)", 1),
            # By a clock that was given, without a limit, or of our own.
            ("sleeper.sleep(end, None, |()| true)", 0), ("straumr_base::time::Arm::new(clock, end, at)", 0),
            ("clock.sleep_until(at)", 0), ("Timer::new(clock, waker)", 0), ("timer.wait(end).left(None)", 0),
            ("poll(&mut fds, None)", 0), ("rx.recv()", 0), ("readiness.wait_timeout(Duration::MAX)", 1),
            ("kqueue::kevent(&self.kqueue, &change, &mut none, None)?;", 0), ("work.poll(&mut cx, buf)", 0),
            ("fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {", 0), ("pub fn wait_timeout(&self, limit: Duration)", 0),
            ("fn CFRunLoopRunInMode(mode: Ref, seconds: f64, once: u8) -> i32;", 0),
            ("request.timeout(second)", 0), ("return Err(timeout());", 0), ("use tokio::time::Sleep;", 0),
            ("use straumr_host::socket::{timespec, wait};", 0),
        ]
        spawns = [
            ("std::thread::spawn(move || peer());", 1), ("let _task = tokio::spawn(peer);", 1),
            ("tokio::task::spawn_local(peer);", 1), ("thread::Builder::new()", 1),
            ("use tokio::spawn;", 1), ("use std::thread::{self, spawn};", 1),
            ("peers.start(async { Ok(()) });", 0), ("Command::new(ssh).spawn()", 0), ("use std::thread::{self, JoinHandle};", 0),
        ]
        pumps = [
            ("for _ in 0..16 {\n    let c = client.write_tls();", 1), ("loop {\n    let mut out = client.pop();", 1),
            ("for _ in 0..32 {\n    loop {\n        let out = client.pop();", 1), ("while !done {\n    drop(client.drive());", 1),
            ("loop {\n    match server.drive().unwrap() {", 1), ("for _ in 0..8 {\n    let flight = client.outgoing();", 1),
            ("for mut peer in peers {\n    peer.pop();", 0), ("for _ in 0..3 {\n    client.send(b\"x\");", 0),
            ("let c = client.write_tls();", 0),
        ]
        drops = [
            ("drop(client.process_new_packets());", 1), ("drop(ends[from].drive());", 1), ("drop(\n    auto.feed(X),\n);", 1),
            ("let _ = client.feed(&wire);", 1), ("client.feed(&wire).ok();", 1),
            ("drop(client.pop());", 0), ("client.feed(&wire).unwrap();", 0), ("let error = client.feed(&wire).err();", 0),
        ]
        shares = [
            ("EcPublicKey::from_sec1(curve, peer)", 1), ("EcPublicKey::from_uncompressed_sec1(curve, peer)", 1),
            ("ec::EcPublicKey::a_later_decoder(peer)", 1), ("<X25519PublicKey>::from_bytes(peer)", 1),
            ("peer.map(X25519PublicKey::from_bytes)", 1), ("key.diffie_hellman(&peer)", 1),
            ("fn compressed(key: &straumr_crypto::ec::EcPublicKey) -> Self {", 0),
            ("EcdhPublicKey::from_uncompressed_sec1(peer)", 1), ("EcdhPublicKey::<P384>::try_from(&key)", 1),
            ("<EcdhPublicKey<ec::P384>>::from_uncompressed_sec1(peer)", 1),
            ("AnyPublicKey::from_spki_der(der)", 0), ("SharedSecret<X25519PublicKey>", 0),
            ("dh: &SharedSecret<EcdhPublicKey<P384>>,", 0),
        ]
        switches = [
            ("struct Engine {\n    #[cfg(test)]\n    fixture: bool,", 1),
            ("fn new(#[cfg(test)] limit: u16) {", 1), ("    #[cfg(not(test))]\n    leaf: Key,", 1),
            ("    #[cfg(all(test, unix))]\n    Fixture,", 1), ("#[cfg_attr(test, derive(Default))]", 1),
            ("if cfg!(test) {", 1), ("#[cfg_attr(\n    not(test),\n    deny(clippy::panic)\n)]\nmod tls;", 1),
            ("extern crate std;\n#[cfg(test)]\n#[macro_use(vec)]\nextern crate std as test_macros;", 0),
            ("}\n\n#[cfg(test)]\nimpl Engine {\n    fn look(&self) {}", 0), ("}\n#[cfg(test)]\nmod tests;", 0),
            ("struct Engine {\n    #[cfg(feature = \"ureq\")]\n    role: Role,", 0),
        ]
        impls = [
            ("#[cfg(test)]\nimpl PartialEq for Secret {", 1), ("#[cfg(test)]\n#[expect(x)]\nimpl<W> Deref for Output<W> {", 1),
            ("#[cfg(all(test, unix))]\nimpl Endpoint for Secret {", 1),
            ("#[cfg(test)]\nimpl Secret {\n    fn all(&self) { for x in y {} }", 0), ("impl PartialEq for Secret {", 0),
        ]

        self.assertEqual(len(rules), len(config["textlint"]), "duplicate textlint name")
        covered = set()
        for names, examples in [
            (["tls-tests-one-pump"], pumps),
            (["tls-tests-keep-errors"], drops),
            (["tls-peer-share-owner"], shares),
            (["tls-no-test-switches", "pki-no-test-switches"], switches),
            (["test-macro-imports"], [
                ("#[cfg_attr(test, macro_use(vec))]", 1),
                ("#[cfg_attr(\n all(test, unix),\n macro_use)]", 1),
                ("#[cfg(test)]\n#[macro_use(vec)]\nextern crate std as test_macros;", 0),
                ("#[cfg_attr(test, derive(Default))]", 0),
                ("#![cfg_attr(test, deny(clippy::print_stdout))]", 0),
            ]),
            (["keep-lints-in-test-builds"], [
                ("#![cfg_attr(\n    not(test),\n    deny(clippy::panic)\n)]", 1),
                ("#[cfg_attr(test, allow(clippy::unwrap_used))]", 1),
                ("#[cfg_attr(all(test, unix), expect(clippy::unreachable))]", 1),
                ("#![deny(clippy::panic)]\n#[cfg(test)]\nmod tests;", 0),
                ("#![cfg_attr(test, deny(clippy::print_stdout))]", 0),
                ("#[cfg_attr(test, derive(Debug))]", 0),
            ]),
            (["tls-no-test-trait-impls"], impls),
            (["docs-cite-no-line-numbers"], [("See src/lib.rs:42.", 1)]),
            (["durable-text-never-cites-notes"], [("See notes/" "design.md.", 1)]),
            (["build-scripts-set-no-rustc-env"], [('println!("cargo:rustc-env=KEY=value");', 1)]),
            (["no-constant-cfg-predicates"], [("#[cfg(any())]", 1)]),
            (["crypto-kernel-report-owner"], [('eprintln!("RUNNING aes");', 1)]),
            (["crypto-cpu-probe-owner"], [('is_x86_feature_detected!("aes")', 1)]),
            (["system-entropy-owner"], [("getrandom(&mut bytes)?;", 1)]),
            (["crypto-system-source-is-a-convenience"], [("generate(&mut OsRng)", 1)]),
            (["crypto-attributed-kernels-are-safe"], [
                ('#[target_feature(enable = "aes")]\nunsafe fn encrypt() {}', 1),
                ('#[target_feature(enable = "aes")]\nfn encrypt() {}', 0),
            ]),
            (["ct-barrier-owner"], [("black_box(bit.wrapping_neg())", 1)]),
            (["tls-limits-owner", "pki-limits-owner", "http-core-tuning-owner", "server-tuning-owner",
              "sftp-limits-owner", "proxy-tuning-owner", "ws-tuning-owner", "http-client-tuning-owner"],
             [("const MAX_BYTES: usize = 1024;", 1)]),
            (["tls-ureq-owner"], [("use ureq::Agent;", 1), ("use crate::TlsStream;", 0)]),
            (["tls-record-size-owner"], [("let size = 1 << 14;", 1)]),
            (["tls-engine-handshake-framing"], [("out.push(hs_type::CLIENT_HELLO);", 1)]),
            (["oid-owner"], [("Oid::from_arcs(&[1, 2, 3])", 1)]),
            (["extension-list-owner"], [("reader.read_boolean()?", 1)]),
            (["wipe-owner"], [("ptr::write_volatile(p, 0);", 1)]),
            (["crypto-no-hand-wipe"], [("key.zeroize();", 1)]),
            (["bignum-limbs-owner"], [("let limbs: Vec<Limb> = vec![];", 1)]),
            (["private-key-pem-is-secret"], [('pem_encode("PRIVATE KEY", der)', 1)]),
            (["private-key-readers-decode-secrets"], [("pem_decode(bytes)?", 1)]),
            (["no-allow-dead-code"], [("#[allow(dead_code)]", 1)]),
            (["no-audit-labels"], [("// Finding 42", 1)]),
            (["no-module-wide-casts"], [("#![allow(clippy::cast_possible_truncation)]", 1)]),
            (["doc-examples-compile"], [("/// ~~~ignore", 1)]),
            (["conditional-doc-text"], [('#[cfg_attr(unix, doc = "Unix only")]', 1)]),
            (["test-trust-owner"], [("SystemTrust::new()", 1), ("SystemTrust::with_extra_roots", 1)]),
            (["test-trust-owner-roots"], [("RootPlan::from_env()", 1)]),
            (["test-trust-owner-connectors"], [("HttpConnector::shared_system()", 1)]),
            # This rule scans this file too.
            (["test-scratch-outside-build-dir"], [('env!("CARGO_TARGET_' 'TMPDIR")', 1)]),
            (["test-required-features"], [
                ('#![cfg(feature = "tls")]', 1),
                ('#![cfg(all(\n any(unix, windows), feature = "web"))]', 1),
                ('#![cfg(all(unix, any(feature = "blocking", feature = "tokio")))]', 0),
                ('#[cfg(feature = "tls")]', 0),
            ]),
            (["no-kernel-timeouts"], [("socket.set_read_timeout(Some(limit))?;", 1)]),
            (["no-host-peer"], [('Command::new("ssh")', 1), ('Command::new(\n r"/bin/sh")', 1)]),
            (["test-scratch-owner"], [("std::env::temp_dir()", 1), ("use std::env::temp_dir as root;", 1)]),
            (["test-environment-owners"], [('env::var("STRAUMR_TEST")', 1)]),
            (["test-skip-owner"], [('eprintln!("SKIPPED: no peer");', 1)]),
            (["server-stub-peer", "server-web-test-sockets"], [("TcpStream::connect(addr)?", 1)]),
            (["diagnostic-io-code"], [("kind: std::io::ErrorKind,", 1),
                                      ("failure: Option<io::ErrorKind>,", 1),
                                      ("kind: straumr_base::IoCode,", 0)]),
            (["diagnostic-facade-owner"], [('log::warn!("failed");', 1)]),
            (["thread-start-owner"], [("thread::spawn(worker);", 1)]),
            (["process-kill-owner"], [("child.kill()?;", 1)]),
            (["shared-callback-owner"], [("clock: Option<Arc<dyn time::Clock>>,", 1),
                                         ("resolver: Arc<dyn Resolver>,", 1),
                                         ("clock: Shared<dyn Clock>,", 0)]),
            (["panic-stop-owner"], [("panic::catch_unwind(work)", 1)]),
            (["cutoff-engine"], [("Cutoff::from_engine(engine)", 1)]),
            (["isolated-repoll"], [("cx.waker().wake_by_ref();", 1)]),
            (["waker-owner"], [("waker.wake();", 1)]),
            (["lock-owner", "lock-rank"], [("use std::sync::Mutex;", 1)]),
            (["error-impl-says-its-bounds"], [("impl std::error::Error for Failure {", 1),
                                              ("impl de::Error for Failure {", 0)]),
            (["checked-clock"], [("clock.now()", 1)]),
            (["real-clock-read"], [("Instant::now()", 1)]),
            (["clock-owner", "test-clock-owner"], [("impl Clock for LocalClock {", 1)]),
            (["test-hex-owner"], [("fn unhex(s: &str) -> Vec<u8> {", 1)]),
            (["test-validity-owner"], [("Validity::new(Time::utc(2024, 1, 1, 0, 0, 0), Time::utc(2030, 1, 1, 0, 0, 0))", 1)]),
            (["test-pem-owner"], [('include_str!("ed25519_refusal_root.pem")', 1),('include_bytes!("rsa2048_test_a.pem")', 1),
                                  ('crypto_data!("rsa2048_composite_factor.pem")', 1),
                                  ('"rsa512_selfsigned_cert.pem"', 1),
                                  ('"params-prime256v1.der"', 1), ('"rfc8448_client_hello.hex"', 1),
                                  ('"params-secp112r1.der"', 0)]),
            (["crypto-source-owner"], [('#[path = "../../straumr-crypto/src/test_util.rs"]', 1),
                                       ('use straumr_test_crypto::drbg;', 0)]),
            (["server-test-harness-owner"], [("struct Running {", 1)]),
            (["no-included-files"], [
                ('include!("x.rs")', 1), ('include ! {"x.rs"}', 1),
                ('include_str!("../model.rs")', 1),
                ('include_str!("../../straumr-pki/testdata/a.pem")', 1),
                ('include_str!(\n    "../../../docs/a.md"\n)', 1),
                ('include_bytes \n ! ["data"]', 1),
                ('use core::include_str as text;', 1),
                ('use ::std::{self, include_bytes as data};', 1),
                ('use renamed::{\n r#include as items,\n};', 1),
                ('#[doc = include_str!("../README.md")]', 0),
                ('include_str!("../testdata/a.pem")', 0),
                ('include_bytes!(\n "../../testdata/a.pem"\n)', 0),
            ]),
            (["no-path-modules"], [
                ('#[path = "support/bind.rs"]', 1),
                ('#[cfg_attr(unix, path = "a.rs")]', 1),
                ('#! [cfg_attr(\nany(unix, windows),\n cfg_attr(test, path = "a.rs"))]', 1),
                ('#[r#path="a.rs"]', 1), ('let path = "a.rs";', 0),
            ]),
            (["no-output-handles"], [
                ("let open = io::stderr;", 1), ("std::io::stdout().lock()", 1), ("io::stderr \n ()", 1),
                ("use std::io::{self, stdout as output};", 1),
                ("command.stderr(Stdio::null())", 0),
            ]),
            (["base64-owner"], [('b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"', 1)]),
            (["calendar-owner"], [("let days = days + 719_468;", 1)]),
            (["proxy-login-status-name"], [("if status == 407 {", 1)]),
            (["proxy-login-field-names"], [('headers.get("Proxy-Authenticate")', 1)]),
            (["pem-boundary-owner", "pem-label-owner"], [('"-----BEGIN CERTIFICATE-----"', 1)]),
            (["http2-preface-owner"], [(r'b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"', 1)]),
            (["http-continue-owner"], [('"100-continue"', 1)]),
            (["http1-line-owner"], [('out.extend_from_slice(b": ");', 1)]),
            (["http1-head-budget-owner"], [("limits.try_with_max_field_line(size)", 1)]),
            (["http-named-times"], [("Duration::from_secs(30)", 1)]),
            (["http-named-sizes"], [("Vec::with_capacity(1024)", 1)]),
            (["http-named-defaults"], [("    max_connections: 16,", 1)]),
            (["server-capacity-answer-owner"], [("Status::SERVICE_UNAVAILABLE", 1)]),
            (["server-event-owner"], [("report!(event);", 1)]),
            (["source-silence-owner"], [("source.heartbeat()", 1)]),
            (["http2-initial-values-owner", "http2-fixture-codecs", "http2-initial-values-owner-session-tests"],
             [("Encoder::new(4_096)", 1)]),
            (["sftp-extension-name-owner"], [('"fsync@openssh.com"', 1)]),
            (["sftp-message-kind-names"], [("packet.message(3)", 1)]),
            (["sftp-temporary-name-entropy"], [("RandomState::new()", 1)]),
            (["proxy-trust-files"], [("fs::read(path)?", 1)]),
            (["proxy-trust-paths"], [("env::var_os(key)", 1)]),
            (["lock-emergency-output"], [('eprintln!("poisoned");', 1)]),
            (["panic-payload-owner"], [("mem::forget(payload);", 1)]),
            (["platform-owners"], [("const ERROR_CODE: i32 = 1;", 1)]),
            (["crypto-kernel-tuning-owner", "rsa-work-owner"], [("const WINDOW: usize = 4;", 1)]),
            (["reaper-without-keeper"], [
                ("use crate::SystemClock as Keeper;", 1), ("crate::system::SystemSleep::until(at)", 1),
                ("Sleeper::alone(clock)", 1), ("use crate::{NamedThread, SystemClock};", 1),
                ("use super::super::{SystemClock as Keeper};", 1), ("now: Arc<dyn Clock>,", 1),
                ("use straumr_base::time::{Backoff, Cutoff};", 1), ("limit.alarm(): Alarm", 1),
                ("tokio::time::sleep(pause)", 0), ("use straumr_base::time::Backoff;", 0),
                ("crate::TokioClock::register(open)", 0), ("NamedThread::new(crate::ThreadRole::Reaper)", 0),
            ]),
            (["host-tuning-owner"], [
                ("Duration::from_millis(50)", 1), ("policy.first", 0), ("const PAUSE: Duration = Duration::from_secs(1);", 1),
                ("pub const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);", 0),
            ]),
            (["dial-names-have-one-home"], [
                ("pub use straumr_dial::Direct;", 1), ("    pub use straumr_dial::{\n        Connector, Direct,\n    };", 1),
                ("pub use ::straumr_dial::socket::DialError;", 1), ("pub use straumr_dial as dial;", 1),
                ("pub use straumr_dial;", 0), ("use straumr_dial::Direct;", 0), ("pub(crate) use straumr_dial::tls;", 0),
            ]),
            (["alpn-names-owner"], [
                ("let offer = [straumr_tls::ALPN_H2];", 1), ("use straumr_tls::ALPN_HTTP_11;", 1),
                ("HttpProtocol::Http2.alpn()", 0),
            ]),
            (["alpn-literals-owner"], [
                ('if selected == b"h2" {}', 1), ('config.alpn(vec![b"http/1.1".to_vec()])', 1),
                ('br"h2"', 1), ('br#"http/1.1"#', 1),
                ('is_h2c(b"h2c")', 0), ('conn.feed(b"GET / HTTP/1.1")', 0),
            ]),
            (["server-streaming-boundary"], [
                ("use crate::streaming::Config;", 1),
                ("use crate::{streaming::Config, time};", 1),
                ("use crate::{time, streaming};", 1),
                ("use crate::{\n    time,\n    streaming,\n};", 1),
                ("use super::{streaming as driver};", 1),
                ("use super::super::{time, streaming::Config};", 1),
                ("use crate :: streaming::Config;", 1),
                ("use crate::*;", 1),
                ("use crate::{time, *};", 1),
                ("use crate::time::*;", 0),
                ("use crate::{time::*, pace};", 0),
                ("fn serve(_: crate::streaming::Config) {}", 1),
                ("use crate::tuning::streaming;", 0),
                ("use crate::{tuning::streaming::READY_EVENTS, time};", 0),
                ("let streaming = ExchangeConfig::streaming();", 0),
                ("crate::ExchangeConfig::streaming()", 0),
            ]),
            (["server-event-errors"], [
                ("        error: io::Error,", 1),
                ("    pub error: std::io::Error,", 1),
                ("        error: Arc<io::Error>,", 1),
                ("        cause: Option<std::sync::Arc<std::io::Error>>,", 1),
                ("        error: Reported<Arc<io::Error>>,", 0),
                ("        kind: io::ErrorKind,", 0),
            ]),
            (["server-application-boundary"], [
                ("use crate::web::App;", 1),
                ("use super::{web as framework};", 1),
                ("use crate::router::Router;", 1),
                ("fn serve(app: crate::web::App) {}", 1),
                ("pub mod web;", 0),
            ]),
            (["no-range-fallback"], [
                ("self.data.get(self.pos..self.filled).unwrap_or(&[])", 1), ("input.get(..len).unwrap_or(input)", 1),
                ("self.data.get_mut(filled..).unwrap_or(&mut [])", 1), ("b.get(at..at + f(g(1))).unwrap_or_default()", 1),
                ("head.get(self.start as usize..self.end as usize)\n    .unwrap_or(&[])", 1),
                ("msg.get(from..msg.len().min(limit)).unwrap_or_else(|| &[])", 1), ("b.get(..n).map_or(0, <[u8]>::len)", 1),
                ("&self.data[self.pos..self.filled]", 0), ("b.get(..4)?", 0), ("b.get(..4).ok_or(Error::Short)?", 0),
                ("fields.get(at + 1).unwrap_or(last)", 0), ("b.get(0).copied().unwrap_or(0) + c[1..].len()", 0),
            ]),
            (["no-range-skip"], [
                ("if let Some(chunk) = input.get_mut(start..start + n) {", 1),
                ("if let (Some(k), Some(body)) = (frame.mask, self.out.get_mut(start..)) {", 1),
                ("if let (Some(body), Some(k)) = (self.out.get_mut(start..), frame.mask) {", 1),
                ("if let (Some(k), Some(body)) = (\n    frame.mask,\n    self.out.get_mut(start..),\n) {", 1),
                ("if let Some(x) = match b.get(..4) {", 0), ("let (Some(a), Some(b)) = (bytes.get(..4), other) else {", 0),
                ("if let Some(rest) = bytes.get(taken..).filter(|r| !r.is_empty()) {", 1),
                ("if n > 0\n    && let Some(dst) = self.carry.get_mut(..cut)\n{", 1),
                ("if let Some(dst) = b.get(at..at + f(g(1))) && ready {", 1),
                ("while let Some(next) = b.get(at..at + 2) {", 1),
                ("let Some(out) = out.get_mut(..len) else {", 0), ("match b.get(..4) {", 0), ("let head = b.get(..4)?;", 0),
                ("if let Some(last) = fields.get(at) {", 0), ("if let Some(x) = map.get(&key) { b[1..].len() }", 0),
                ("if b.get(..4).is_some_and(|b| b == PREFIX) {", 0),
            ]),
            (["secret-digest-rewrap"], [
                ("let nt = Zeroizing::new(Md4::digest(&utf16(password)));", 1), ("Zeroizing::from(D::digest(key))", 1),
                ("Zeroizing::new(self.inner.finalize())", 1), ("Zeroizing::new(crate::hash::sha3_512(&input[..]))", 1),
                ("Zeroizing::new(sha256(key))", 1), ("Zeroizing::new(\n    hasher.chain(b).finalize(),\n)", 1),
                ("Zeroizing::new(mac.finalize().into_public())", 1), ("Zeroizing::<[u8; 32]>::new(Sha256::digest(k))", 1),
                ("let g = Sha3_512::digest_secret(&input[..]);", 0), ("hasher.finalize_secret()", 0),
                ("Zeroizing::new(crate::util::hex((*digest).as_ref()))", 0),
                ("let k = Zeroizing::new([0; 32]);\nlet d = Sha256::digest(b);", 0), ("Zeroizing::new(D::zeroed_output())", 0),
            ]),
            (["error-impl-says-whom-it-quotes"], [
                ("impl Error for Mine {}", 1), ("impl std::error::Error for Mine where Self: Send + Sync + 'static {}", 1),
                ("impl StdError for $name\nwhere\n    Self: Send + Sync + 'static,\n{\n    fn source(&self)", 1),
                ("impl<E: Error + 'static> core::error::Error for Head<E> {\n    fn source(&self)", 1),
                ("impl ::core::error::Error for Mine {\n    #[inline]\n    fn source(&self)", 1),
                ("#[cfg(unix)]\nimpl Error for Mine {\n    fn source(&self)", 1),
                ("impl Error for Mine {\n    passes_on!(0);\n}", 1), ("impl Error for Mine {\n    crate::source_by!(0);\n}", 1),
                ("impl Error for Mine {\n    ready! {}\n}", 1), ("impl Error for Mine {\n    nobody!();\n}", 1),
                ("impl Error for Mine {\n    ::helpers::source!();\n}", 1),
                ("impl Error for Mine {\n    straumr_base::quotes_nobody!();\n}", 0),
                ("impl Error for Mine {\n    quotes_nobody!();\n}", 0),
                ("impl<S: 'static> std::error::Error for Head<S> {\n    straumr_base::quotes_nobody!();\n    fn source(&self)", 0),
                ("impl fmt::Debug for Error {\n    fn fmt(&self)", 0), ("impl From<Error> for Mine {\n    fn from(e: Error)", 0),
                # The promise beside an impl that takes it back for one feature is for whoever reads it to see.
                ("impl QuotesNobody for Mine {}\n#[cfg(unix)]\nimpl Error for Mine {}", 1),
            ]),
            (["crypto-unsafe-owners"], [
                ("#![allow(unsafe_code)]", 1), ("    #[expect(unsafe_code, reason = \"x\")]", 1),
                ("#[allow(\n    clippy::x,\n    unsafe_code,\n)]", 1), ("#![deny(unsafe_code)]", 0),
            ]),
            (["crypto-observers-are-modules"], [
                ("#[cfg(any(test, straumr_probe))]\nfn look() {}", 1), ("#[cfg(any(straumr_probe, test))]\nuse a::b;", 1),
                ("#[cfg(not(any(test, straumr_bench, straumr_probe)))]\nlet a = b;", 1),
                ("#[cfg(any(test, straumr_probe))]\n#[inline]\npub(crate) fn look() {}", 1),
                ("#[cfg(any(\n    test,\n    straumr_probe,\n))]\nimpl A {", 1), ("if cfg!(any(test, straumr_probe)) {", 1),
                ("if cfg! { any(test, straumr_probe) } {", 1), ("let a = cfg![any(straumr_probe, test)];", 1),
                ("if cfg! (any(test, straumr_probe)) {", 1), ("let a = cfg!(test);", 0),
                ("#[cfg(any(test, straumr_probe))] model();", 1),
                ("#[cfg(any(test, straumr_probe))]\nmod look;", 0),
                ("#[cfg(not(any(test, straumr_probe)))]\n#[path = \"a/b.rs\"]\npub(crate) mod look;", 0),
                ("#[cfg(all(any(test, straumr_probe), unix))]\nmod look;", 0),
                ("#[cfg(straumr_probe)]\nuse a::b;\n#[cfg(test)]\nmod tests;", 0),
            ]),
            (["foreign-error-debug-owner"], [
                ('f.debug_struct("Custom")', 1), ('f.debug_struct(\n    "Custom",\n)', 0), ('f.debug_struct("Kept")', 0),
            ]),
            (["one-way-off"], [
                ("pub timeout: Option<Duration>", 1),
                ("pub fn set_read_timeout(&mut self, limit: Option<std::time::Duration>)", 1),
                ("pub idle: Option<Timeout>", 0),
                ("pub fn set_read_timeout(&mut self, limit: Timeout)", 0),
            ]),
            (["real-clock-wait"], real),
            (["sftp-test-spawn-owner"], spawns),
            (["sftp-layer-proto"], [
                ("use crate::session::SessionId;", 1), ("error: crate::client::Error,", 1), ("use super::settings::SessionOptions;", 1),
                ("use super::super::transport::Output;", 1), ("use crate::{model, Error};", 1), ("use crate::*;", 1),
                ("use crate::RemotePath;", 1), ("use crate::model::RemotePath;", 0), ("use super::{Op, StatusCode};", 0),
                ("use crate::limits::MAX_PACKET;", 0), ("use crate::text::Hidden;", 0), ("let sessions = 1;", 0),
            ]),
            (["sftp-layer-session"], [
                ("use crate::settings::SessionOptions;", 1), ("use crate::locks::DroppedLock;", 1),
                ("use crate::session::Arrival;", 0), ("use crate::proto::Op;", 0), ("crate::telemetry::Event::A", 0),
            ]),
            (["sftp-layer-local"], [
                ("use crate::failure::Failure;", 1), ("use crate::client::Error;", 1), ("use crate::Error;", 1),
                ("use crate::session::LimitNegotiation;", 0), ("use crate::local::LocalFault;", 0),
            ]),
            (["sftp-layer-failure"], [
                ("use crate::client::Error;", 1), ("use crate::driver::blocking;", 1), ("use crate::failure::Subsystem;", 0),
                ("use crate::transport::Output;", 0),
            ]),
            (["tls-layer-registry"], [
                ("use crate::tls::codec::SignatureScheme;", 1), ("use crate::{tls::ProtocolVersion, version};", 1),
                ("use super::super::tls;", 1), ("use crate::ALPN_H2;", 1), ("crate::model::TlsRole::Client", 1),
                ("use crate::transport_error as cause;", 1), ("crate::failure_cause(&error)", 1),
                ("use crate::version::ProtocolVersion;", 0), ("use super::{SignatureScheme, Use};", 0),
            ]),
            (["tls-layer-names"], [
                ("use crate::tls::crypto::AEAD_TAG_LEN;", 1), ("use crate::tls::codec::RawExtension;", 1),
                ("use crate::tls::codec::{ExtensionType, Cursor};", 1), ("fn a(g: crate::tls::NamedGroup) {}", 1),
                ("use crate::tls::codec::GroupCode as Wire;", 0), ("use crate::tls::codec::ExtensionType;", 0),
                ("use crate::tls::error::{Error, TlsLimit};", 0), ("use straumr_crypto::cipher::AeadTag;", 0),
            ]),
            (["tls-layer-codec"], [
                ("use crate::tls::config::ConfigError;", 1), ("let data = crate::tls::crypto::prf::VerifyData::of(a);", 1),
                ("use crate::tls::{error::Error, plan::Advice};", 1), ("use crate::{model, tls::plan};", 1),
                ("use crate::tls;", 1), ("use crate::tls as t;", 1), ("use crate::tls::*;", 1), ("crate::tls::Error::Closed", 1),
                ("use super::super::super::plan::Advice;", 1), ("crate::telemetry::Event::A", 1),
                ("use crate::transport_error;", 1), ("let cause = crate::failure_cause(&error);", 1),
                ("use crate::tls::peek_client_hello;", 1), ("use crate::x509::Certificate;", 1),
                ("use crate::tls::codec::{Cursor, RawExtension};", 0), ("use super::{Cursor, extension as ext};", 0),
                ("pub(in crate::tls::codec) fn a() {}", 0), ("use crate::tls::groups::NamedGroup;", 0),
                ("use crate::signature_registry::SignatureScheme;", 0),
            ]),
            (["tls-layer-crypto"], [
                ("use crate::tls::policy::Source13;", 1), ("use crate::tls::opts::EngineIdentity;", 1),
                ("use crate::tls::conn::Side;", 1), ("use crate::tls::Role;", 1),
                ("use crate::tls::codec::{Randoms, VerifyData};", 0), ("use super::schedule::HashAlg;", 0),
                ("pub(in crate::tls::crypto) fn bytes(&self) -> &[u8] {", 0),
            ]),
            (["tls-layer-root"], [
                ("use super::policy;", 1), ("use super::{Error, config};", 1), ("use crate::tls::error::Error;", 0),
            ]),
            (["http-core-layer-shared"], [
                ("use crate::h1::ServerConn;", 1), ("use crate::{Error, h2};", 1), ("use crate::{\n    Error,\n    h1::Chunk,\n};", 1),
                ("use super::super::h2::Conn;", 1), ("fn a(h: crate::OwnedRequestHead) {}", 1), ("use crate::*;", 1),
                ("use crate as core;", 1), ("use crate::Error;\nlet h1 = 1;", 0), ("use crate::{Error, Status};", 0),
            ]),
            (["http-core-layer-h1"], [
                ("use crate::h2::Settings;", 1), ("use crate::{OwnedRequestHead, Status};", 1), ("use crate::*;", 1),
                ("use super::super::owned_head::HeadStorage;", 1), ("use crate::h1::lines::Line;", 0), ("use super::raw::Raw;", 0),
            ]),
            (["http-core-layer-head"], [
                ("use crate::h2::Settings;", 1), ("use crate::{Error, h2::Conn};", 1), ("use crate::*;", 1), ("use crate::h1::RequestHead;", 0),
            ]),
            (["http-core-layer-h2"], [
                ("use crate::h1::ServerConn;", 1), ("use crate::{Error, h1};", 1), ("use super::super::super::h1::Chunk;", 1),
                ("use crate::*;", 1), ("use super::super::*;", 1), ("use super::*;", 0), ("use crate::{Error, OwnedRequestHead};", 0), ("use crate::h2::hpack::Encoder;", 0),
            ]),
            (["http-core-layer-root"], [
                ("use super::h1::ServerConn;", 1), ("pub(crate) use super::Error;", 1), ("    use super::*;", 1),
                ("use crate::Error;", 0),
            ]),
            (["proxy-names-the-owner"], [
                ("use crate::Proxy;", 1), ("fn a(p: &crate::Proxy) {}", 1), ("use crate::{Proxy, proxy::Route};", 1),
                ("use crate::{\n    proxy::Route,\n    Proxy,\n};", 1), ("use crate::*;", 1), ("use crate as proxy;", 1),
                ("use crate::drive;", 1), ("crate::parse_pac_result(text)", 1), ("use crate::entropy::OsRng;", 1),
                ("use crate::straumr_dial::TlsPolicy;", 1), ("use super::*;", 1), ("use super::{Error, *};", 1),
                ("use super::super::Error;", 1), ("use super::{Share, super::verdict::Reach};", 1),
                ("use crate::proxy::{Proxy, Route};", 0), ("use super::{Share, verdict::Reach};", 0),
                ("texts.map(crate::parse_pac_result)", 1), ("fn a() -> F {\n    crate::parse_pac_result\n}", 1),
                ("[crate::parse_pac_result]", 1), ("fn a() -> F { return crate::parse_pac_result }", 1),
                ("texts.map(crate::pac::parse_pac_result)", 0),
                ("pub(in crate::connector) struct A;", 0), ("crate::drive::Progress::Open", 0),
            ]),
            (["proxy-layer-words"], [
                ("use crate::proxy::Proxy;", 1), ("fn a(p: &crate::connector::ProxyConnector) {}", 1),
                ("use crate::error::LookupError;", 0), ("use crate::secret::SecretBuf;", 0),
            ]),
            (["proxy-layer-endpoints"], [
                ("use crate::auth::RouteLogin;", 1), ("use crate::system::SystemSettings;", 1),
                ("use crate::credentials::Login;", 0), ("use crate::error::LookupError;", 0),
            ]),
            (["proxy-layer-protocols"], [
                ("use crate::error::{LookupError, HandshakeError};", 1), ("impl From<crate::error::ConnectError> for LoginError {}", 1),
                ("use straumr_dial::TlsPeer;", 1), ("use crate::error::HandshakeError;", 0),
                ("use crate::logins::Key;", 1), ("crate::resolver::Resolver::direct()", 1), ("use crate::environment::Environment;", 1),
                ("use crate::credentials::Login;", 0), ("use crate::auth::Nonces;", 0),
            ]),
            (["proxy-layer-work"], [
                ("use crate::system::SystemSettings;", 1), ("use crate::logins::Helped;", 1),
                ("use crate::work::answer::answer;", 0), ("use crate::pac_source::PacSource;", 0),
            ]),
            (["proxy-layer-system"], [
                ("use crate::pac::Engine;", 1), ("use crate::resolver::Resolver;", 1),
                ("use crate::helpers::query::Query;", 0), ("use crate::pac_source::PacSource;", 0),
            ]),
            (["proxy-layer-pac"], [
                ("use crate::resolver::Resolver;", 1), ("use crate::network::Network;", 1),
                ("use crate::system::SystemSettings;", 0), ("use crate::network_change::NetworkChanges;", 0),
            ]),
            (["proxy-layer-resolver"], [
                ("use crate::connector::ProxyConnector;", 1), ("use crate::logins::Logins;", 1), ("use crate::network::Network;", 1),
                ("use super::logins::ConfiguredLogins;", 0), ("use crate::network_change::NetworkChanges;", 0),
            ]),
            (["proxy-layer-memory"], [
                ("use crate::connector::ProxyConnector;", 1), ("crate::http::HttpConnector", 1),
                ("use crate::network::NetworkStream;", 0), ("use http::HeaderValue;", 0),
            ]),
            (["proxy-layer-connector"], [
                ("use crate::http::HttpConnector;", 1),
                ("use http::HeaderValue;", 0), ("use crate::logins::Permit;", 0),
            ]),
            (["proxy-layer-errors"], [
                ("use crate::auth::LoginScheme;", 1), ("use crate::pac::PacRejection;", 1),
                ("use crate::routing::Origin;", 0), ("use crate::credentials::LoginIdentity;", 0),
            ]),
            (["proxy-layer-root"], [
                ("use super::proxy::Proxy;", 1), ("pub(crate) use super::Error;", 1),
                ("use crate::proxy::Proxy;", 0),
            ]),
            (["proxy-platform-owners"], [
                ('#[cfg(target_os = "macos")]', 1), ("#[cfg(windows)]", 1), ("if cfg!(unix) {", 1),
                ('#[cfg_attr(not(any(windows, target_os = "macos")), expect(dead_code))]', 1),
                ('#[cfg(all(\n    feature = "pac",\n    not(windows),\n))]', 1),
                ('#[cfg(feature = "pac")]', 0), ("bytes.windows(2)", 0), ("Origin::Windows", 0),
            ]),
            (["pki-layer-documents"], [
                ("use crate::pki::profile::CertRole;", 1), ("use super::issue::Profile;", 1),
                ("fn hash(&self) -> crate::CertSha256 {", 1), ("use crate::{x509::Error, pki};", 1),
                ("crate::system::Backend::Platform", 1), ("use crate::refusal::CertificateError;", 1),
                ("use crate::x509::Error;", 0), ("use crate::signature_registry::Use;", 0),
                ("use super::{pki, issue};", 1), ("use crate::registry_suffix;", 1),
                ("use crate::fingerprint::CertSha256;", 0), ("use super::extension::Kind;", 0),
                ("use super::{Error, Time};", 0), ("pub(in crate::x509) fn a(&self) {}", 0),
            ]),
            (["pki-layer-judgement"], [
                ("use crate::issue::Profile;", 1), ("use crate::{\n    x509::Error,\n    issue::Issuer,\n};", 1),
                ("use crate::x509::cert::Issuance;", 0), ("use crate::x509::Error;\nlet issue = 1;", 0),
                ("use super::issuers::IssuerPolicy;", 0), ("use crate::*;", 1),
            ]),
            (["pki-layer-root"], [
                ("use super::RootCertStore;", 1), ("    use super::{Error, Use};", 0),
            ]),
            (["pki-names-what-it-uses"], [
                ("use super::*;", 1), ("pub(crate) use super::super::*;", 1), ("use super::{Error, *};", 1),
                ("mod inner {\n    use super::*;", 1), ("use super::{Error, Time};", 0),
            ]),
            (["tests-in-modules"], [
                ("}\n\n#[test]\nfn a() {}", 1), ("#[::tokio::test]\nasync fn a() {}", 1),
                ("mod tests {\n    #[test]\n    fn a() {}\n}", 0),
                ("#[tokio::test]\nasync fn a() {}", 1),
                ("#[::tokio::test(start_paused = true)]\nasync fn a() {}", 1),
            ]),
            (["ws-layer-shared"], [
                ("use crate::engine::Connection;", 1), ("fn a(e: &crate::opening::ConfigError) {}", 1), ("use crate::Limits;", 1),
                ("use crate::{budget::Budget, memory};", 1), ("use super::driver::error;", 1),
                ("use super::Connection;", 1), ("use crate::frame::Opcode;", 1), ("use crate::memory;", 0), ("use crate::model::Role;", 0), ("use tokio::io::AsyncRead;", 0),
            ]),
            (["ws-layer-engine"], [
                ("use crate::opening::Destination;", 1), ("use crate::driver::error::Error;", 1), ("use crate::WsError;", 1),
                ("pub(crate) fn queue(&mut self) {}", 1), ("use crate::{\n    engine::Limits,\n};", 1),
                ("pub(in crate) fn a() {}", 1), ("use super::super::Error;", 1), ("use super::super::{Error, Dialer};", 1),
                ("use crate::accept_key;", 1), ("let key = crate::accept_key(nonce);", 1), ("use crate::frame;", 1),
                ("pub(super) fn a() {}", 0), ("use super::Limits;", 0), ("use crate::memory;", 0),
                ("use crate::engine::Limits;", 0), ("pub(in crate::engine) fn a() {}", 0), ("use crate::transport::IoOperation;", 0),
            ]),
            (["ws-layer-opening"], [
                ("use crate::driver::error::Error;", 1), ("use crate::dial::Dialer;", 1), ("use crate::*;", 1),
                ("use super::super::Error;", 1), ("use crate::write_refusal;", 1),
                ("use crate::engine::Connection;", 0), ("pub(crate) mod client;", 0),
            ]),
            (["ws-layer-root"], [
                ("use super::memory::Grant;", 1), ("pub(super) fn driver_only() {}", 1), ("use crate::memory::Grant;", 0),
            ]),
            (["ws-names-what-it-uses"], [
                ("use super::*;", 1), ("use super::{Error, *};", 1), ("use super::{Error, Fed};", 0),
            ]),
            (["ws-growth-owner"], [
                ("out.extend_from_slice(payload);", 1), ("text.push_str(part);", 1), ("let own = bytes.to_vec();", 1),
                ("self.buffer.try_reserve(more)?;", 1), ("Vec::with_capacity(length)", 1), ("names.collect::<Vec<_>>()", 1),
                ("let own = Vec::from(peer);", 1), ("let many = text.repeat(n);", 1), ('let one = tokens.join(", ");', 1),
                ("let one = parts.concat();", 1), ("list.push(part);", 1), ("list.extend(parts);", 1),
                ("Vec::push(&mut bytes, byte);", 1), ("Vec::extend_from_slice(&mut bytes, payload);", 1), ("Vec::<u8>::from(payload)", 1),
                ("self.buffer.grant(allowed, no_more)?.add(part);", 0),
            ]),
            (["sftp-pools-owner"], [
                ("static JOBS: Semaphore = Semaphore::const_new(64);", 1), ("straumr_base::Capacity::new(\n    1024,\n)", 1),
                ("Semaphore::const_new(crate::limits::STARTS)", 0),
            ]),
            (["tests-no-sleep", "unit-tests-no-sleep"], sleeps),
            (["sftp-bans-have-no-module-wide-exception"], module),
            (["tests-no-own-wait"], waits),
            (["tests-no-bare-timeout"], timeouts),
            (["tests-no-bare-join"], joins),
            (["test-patience-owner"], patience),
            (["test-agent-patience"], agents),
            (["test-prompt-owner"], prompt),
        ]:
            for name in names:
                for text, count in examples:
                    with self.subTest(rule=name, text=text):
                        self.assertEqual(found(rules[name], text), count)
                        if count > 0:
                            covered.add(name)
        self.assertEqual(set(rules), covered, "each textlint needs an example it rejects")

        systems = '    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]'
        self.assertEqual(found(rules["tls-no-test-switches"], systems), 1)

    def test_doctest_exit_and_timeout(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as directory, \
                patch.dict(runner.os.environ, DOCTEST_TIMEOUTS=str(Path(directory) / "log"), CARGO_PKG_NAME="app"), \
                patch.object(subprocess, "Popen") as spawn, patch.object(runner, "kill_tree") as tree, \
                redirect_stdout(StringIO()), patch.object(sys, "stderr", StringIO()):
            def run(arg):
                with patch.object(sys, "argv", ["runner", arg]):
                    return runner.main()
            self.assertEqual(run("--prepare"), 0)
            self.assertEqual(run("--verify"), 1)
            child = spawn.return_value
            child.wait.return_value = 7
            self.assertEqual(run("doc"), 7)
            self.assertEqual(run("--verify"), 0)
            tree.assert_not_called()
            child.wait.side_effect = [subprocess.TimeoutExpired("doc", runner.LIMIT), -9]
            self.assertEqual(run("doc"), 1)
            self.assertEqual(run("--verify"), 1)
            self.assertEqual((Path(directory) / "log").read_text(),
                             f"TIMEOUT: doctests of app killed after {runner.LIMIT} s\n")
            tree.assert_called_once_with(child)
            child.kill.assert_called_once()
            child.wait.assert_called_with(timeout=runner.CLEANUP)

    def test_fuzz_package_discovery(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as folder, patch.object(workspace, "ROOT", Path(folder)):
            root = Path(folder)
            def member(name):
                path = root / "devtools" / name
                path.mkdir(parents=True)
                return {"manifest_path": str(path / "Cargo.toml"), "targets": [{"kind": ["bin"]}],
                        "dependencies": [{"kind": None, "name": "straumr-fuzz-engine"}]}
            packages = {"a": member("fuzz"), "b": member("fuzz-extra")}
            (root / "devtools/fuzz/milestones.txt").touch()
            self.assertTrue(list(workspace.fuzz_members(packages)))
            (root / "devtools/fuzz-extra/milestones.txt").touch()
            self.assertEqual(fuzz.packages(root), {"general": "fuzz", "extra": "fuzz-extra"})
            self.assertEqual(list(workspace.fuzz_members(packages)), [])
            packages["b"]["targets"][0]["kind"] = ["lib"]
            self.assertTrue(list(workspace.fuzz_members(packages)))
            member("fuzz-general")
            (root / "devtools/fuzz-general/milestones.txt").touch()
            with self.assertRaises(ValueError):
                fuzz.packages(root)

    def test_fuzz_runner_protocol(self):
        test_protocol.check()

    def test_fuzz_cpu_override(self):
        with patch.object(fuzz, "targets") as listing:
            for level in ("", "portable", "host", "unknown", fuzz.os.fsdecode(b"host\xff")):
                with patch.dict(fuzz.os.environ, STRAUMR_TEST_CPU=level):
                    for args in (["run", "--all"], ["run", "x", "--again"], ["minimise", "x"]):
                        with self.assertRaisesRegex(SystemExit, "STRAUMR_TEST_CPU"):
                            fuzz.main(["general", *args])
            listing.assert_not_called()

    @patch.dict(fuzz.os.environ)
    def test_fuzz_short_validates_before_launch(self):
        fuzz.os.environ.pop("STRAUMR_TEST_CPU", None)
        with patch.object(fuzz, "targets", return_value=(["x"], 120)) as listing, \
                patch.object(subprocess, "run") as launch, patch.object(fuzz, "fuzz", return_value=("passed", "ok")) as timed, \
                redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            for args in [["replay"], ["replay", "x"], ["replay", "x", "file", "extra"],
                         ["short", "x", "--seconds", "0"], ["short", "x", "--seed", "-1"],
                         ["short", "x", "extra"], ["run"], ["status"], ["run", "--all", "x"], ["short", "--all"]]:
                with self.assertRaises(SystemExit):
                    fuzz.main(["ws", *args])
            listing.assert_not_called()
            with self.assertRaises(SystemExit):
                fuzz.main(["ws", "short", "x", "--seconds", "121"])
            with self.assertRaises(SystemExit):
                fuzz.main(["ws", "short", "missing"])
            launch.assert_not_called()
            timed.assert_not_called()
            self.assertEqual(fuzz.main(["ws", "short", "x", "--seconds", "120", "--seed", "0"]), 0)
            folder = fuzz.ROOT / "devtools/fuzz-ws"
            timed.assert_called_once_with(["brokkr", "run", "--debug", "straumr-ws-fuzz", "--", "run", "x", "20", "0"], "x", folder, "run")
            fuzz.main(["general", "replay", "x", "file"])
            timed.assert_called_with(["brokkr", "run", "--debug", "straumr-fuzz", "--", "replay", "x", str(Path("file").resolve())],
                                     "x", fuzz.ROOT / "devtools/fuzz", "replay")
            fuzz.main(["ws", "minimise", "x"])
            timed.assert_called_with(["brokkr", "run", "straumr-ws-fuzz", "--", "minimise", "x"], "x", folder, "minimise")
            timed.return_value = fuzz.Result.NONE, "missing record"
            self.assertEqual(fuzz.main(["ws", "replay", "x", "file"]), 1)
            self.assertEqual(fuzz.main(["ws", "minimise", "x"]), 1)
            launch.assert_not_called()

    def test_fuzz_uncertain_failure_blocks_reuse(self):
        from dataclasses import replace
        passed = fuzz.Row("now", "p", "x", 60, "a", fuzz.Uncommitted.NO, fuzz.Result.PASSED, "")
        for result in ("failed", "no result"):
            failed = replace(passed, uncommitted=fuzz.Uncommitted.UNKNOWN, result=fuzz.Result(result), seconds=1)
            with patch.object(fuzz, "same", return_value=True):
                def eligible(history):
                    return fuzz.reuse(10, [], ("a", False), history)[0]
                self.assertFalse(eligible([failed, passed]))
                self.assertTrue(eligible([passed, failed, passed]))
                self.assertFalse(eligible([replace(passed, seconds=1), failed, passed]))

            with patch.object(fuzz, "same", side_effect=[None, True]):
                skip, reason = fuzz.reuse(10, [], ("a", False), [replace(failed, uncommitted=fuzz.Uncommitted.NO), passed])
                self.assertFalse(skip)
                self.assertIn("uncertain sources", reason)

    def test_fuzz_inventory_rejects_drift(self):
        self.assertEqual(fuzz.inventory("app", "max-seconds:119\ntarget:replay\ntarget:run"), (["replay", "run"], 119))
        for output in ["target:x", "max-seconds:0\ntarget:x", "max-seconds:120\nmax-seconds:119\ntarget:x",
                       "max-seconds:120\ntarget:x\ntarget:x", "max-seconds:120\ntarget:../x", "max-seconds:120"]:
            with self.assertRaises(SystemExit):
                fuzz.inventory("app", output)

    def test_fuzz_sources(self):
        for directory, inside, outside in [
            ("devtools/fuzz", {"crates/straumr-tls", "crates/straumr-pki", "crates/straumr-base", "crates/straumr-http-core", "devtools/fuzz-engine",
                               "crates/straumr-test-http1", "crates/straumr-test-crypto", "crates/straumr-test-support",
                               "crates/straumr-crypto", "crates/straumr-sftp"},
             {"crates/straumr-ws", "devtools/fuzz-ws", "crates/straumr-test-ws"}),
            ("devtools/fuzz-ws", {"crates/straumr-ws", "crates/straumr-http", "devtools/fuzz-engine",
                                  "crates/straumr-test-ws"},
             {"crates/straumr-sftp", "devtools/fuzz", "crates/straumr-test-http1"}),
        ]:
            paths = set(fuzz.sources(fuzz.ROOT / directory))
            with self.subTest(directory=directory):
                self.assertLessEqual(inside | {directory, "Cargo.toml", "Cargo.lock", fuzz.RULES_FILE}, paths)
                self.assertNotIn("devtools/fuzz-runner", paths)
                self.assertFalse(outside & paths)
                self.assertNotIn(fuzz.LOG, paths)

    def test_fuzz_rules_have_one_number(self):
        self.assertEqual((fuzz.ROOT / fuzz.RULES_FILE).read_text(encoding="utf-8"), f"{fuzz.RULES}\n")

    def test_what_fuzzers_take_by_path_is_among_their_sources(self):
        """Modules and data of other packages. Cargo knows none of these, so a run would not be known to be old."""
        site = re.compile(r"^\s*#\[path\s*=\s*([^\]]*)\]|\binclude(?:_str|_bytes)?!\(\s*((?:[^()]|\([^()]*\))*?)\s*\)", re.MULTILINE)
        for name in fuzz.packages(fuzz.ROOT).values():
            directory = f"devtools/{name}"
            paths = fuzz.sources(fuzz.ROOT / directory)
            tracked = set(fuzz.git("ls-files", "--cached", "--others", "--exclude-standard", "--", *paths).stdout.splitlines())
            if name == "fuzz":
                data = fuzz.ROOT / "crates/straumr-test-base/testdata"
                self.assertIn("crates/straumr-test-base", paths)
                for file in data.iterdir():
                    self.assertIn(file.relative_to(fuzz.ROOT).as_posix(), tracked)
            own = [path for path in paths if path.startswith(("devtools/", "crates/straumr-test-http1", "crates/straumr-test-ws"))]
            for path in own:
                for source in (fuzz.ROOT / path).glob("src/**/*.rs"):
                    for match in site.finditer(source.read_text(encoding="utf-8")):
                        argument = match[1] or match[2]
                        with self.subTest(source=source, argument=argument):
                            self.assertRegex(argument, r'^"[^"]+"$', "a form that this test does not know")
                            file = (source.parent / argument.strip('"')).resolve()
                            self.assertIn(file.relative_to(fuzz.ROOT).as_posix(), tracked)

    def test_historical_seconds_are_independent_of_the_engine(self):
        with tempfile.TemporaryDirectory(dir=scratch()) as folder, patch.object(fuzz, "ROOT", Path(folder)):
            log = fuzz.ROOT / fuzz.LOG
            log.parent.mkdir()
            log.write_text("| Ended | Package | Target | Seconds | Commit | Uncommitted | Result | Notes |\n"
                           "|---|---|---|---|---|---|---|---|\n", encoding="utf-8")
            row = fuzz.Row("2026-01-01 00:00:00", "app", "x", 3600, "abcdef123456",
                           fuzz.Uncommitted.NO, fuzz.Result.PASSED, "ok")
            fuzz.record(row)
            self.assertEqual(list(fuzz.entries()), [row])
            log.write_text(log.read_text(encoding="utf-8").replace("3600", "0"), encoding="utf-8")
            with self.assertRaises(SystemExit):
                list(fuzz.entries())

    def test_fuzz_log_reads_back(self):
        text = (fuzz.ROOT / fuzz.LOG).read_text(encoding="utf-8")
        # The script appends, so the table has to be last and end with a line of its own.
        self.assertTrue(text.endswith(" |\n"))
        table = text.partition(" | ".join(["| Ended", *(name.title() for name in fuzz.COLUMNS[1:])]) + " |\n")[2]
        entries = list(fuzz.entries())
        self.assertEqual(len(entries), len(table.splitlines()) - 1)
        for entry in entries:
            with self.subTest(entry=entry):
                self.assertIn(entry.uncommitted, ("yes", "no", "unknown"))
                self.assertIn(entry.result, ("passed", "failed", "no result"))
                self.assertRegex(entry.ended, r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
                self.assertRegex(entry.commit, r"^[0-9a-f]{12,}$")

    def test_fuzz_runs_are_logged_and_skipped(self):
        """With a repository of its own, and with a program in the place of brokkr."""
        with tempfile.TemporaryDirectory(dir=scratch()) as name, patch.object(fuzz, "ROOT", Path(name)), \
                patch.dict(fuzz.os.environ, GIT_CONFIG_GLOBAL=fuzz.os.devnull, GIT_CONFIG_NOSYSTEM="1"), \
                redirect_stdout(StringIO()) as printed:
            root = Path(name)
            fuzz.os.environ.pop("STRAUMR_TEST_CPU", None)
            files = {
                "devtools/fuzz/milestones.txt": "",
                "Cargo.toml": '[workspace.dependencies]\nparser = { package = "original", path = "parser" }\nlate = { path = "late" }\n',
                "devtools/fuzz/Cargo.toml": "[package]\nname = 'app'\n[dependencies]\nparser.workspace = true\n",
                "parser/Cargo.toml": "", "parser/lib.rs": "one", "other.rs": "one",
                "late/Cargo.toml": "", "late/lib.rs": "one", fuzz.RULES_FILE: f"{fuzz.RULES}\n",
                fuzz.LOG: "| Ended | Package | Target | Seconds | Commit | Uncommitted | Result | Notes |\n|---|---|---|---|---|---|---|---|\n", ".gitignore": "/devtools/fuzz/corpus\n",
            }
            for path, content in files.items():
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(content, encoding="utf-8")

            def commit():
                fuzz.git("add", ".")
                fuzz.git("-c", "user.name=test", "-c", "user.email=test@localhost", "commit", "--quiet",
                         "--allow-empty", "--message=test")

            def run(*args, says="@fuzz-v2\trun\tx\t7\tpassed\t5 runs", status=0, meanwhile=lambda: None):
                """The last entry if there is a new one."""
                before = len(list(fuzz.entries()))

                def spawn(command, **_):
                    self.assertEqual(command[:6], ["brokkr", "run", "app", "--", "run", "x"])
                    meanwhile()
                    return Mock(stdout=StringIO(says + "\n"), wait=Mock(return_value=status))
                popen = subprocess.Popen
                # git is started by the same class.
                with patch.object(fuzz, "targets", return_value=(["x"], 120)), patch.object(subprocess, "Popen", side_effect=lambda command, **options:
                                  (spawn if command[0] == "brokkr" else popen)(command, **options)):
                    code = fuzz.main(["general", "run", *args])
                new = list(fuzz.entries())
                if len(new) == before:
                    self.assertEqual(code, 0)
                    return None
                self.assertEqual((len(new), code), (before + 1, int(new[0].result != "passed")))
                return new[0].uncommitted, new[0].result, new[0].notes

            fuzz.git("init", "--quiet")
            commit()
            crash = f"@fuzz-v2\trun\tx\t7\tfailed\tafter 3 runs, the last a | b, input in {root}{fuzz.os.sep}artifacts"
            self.assertEqual(run("x", "--seconds", "10", says=crash, status=1),
                             ("no", "failed", "seed=7 failed after 3 runs, the last a / b, input in artifacts"))
            self.assertEqual(run("x", "--seconds", "10", says="error", status=101), ("no", "no result", "missing record, exit status 101"))
            # A pass that nothing says is none either.
            self.assertEqual(run("x", "--seconds", "10", says="x: passed", status=0), ("no", "no result", "missing record, exit status 0"))
            self.assertEqual(run("x", "--seconds", "10", says="@fuzz-v2\trun\tx\t7\tpassed\t5 runs", status=1),
                             ("no", "no result", "inconsistent passed record, exit status 1"))
            self.assertEqual(run("x", "--seconds", "10"), ("no", "passed", "seed=7 passed 5 runs"))
            self.assertIsNone(run("x", "--seconds", "10"))
            self.assertIsNone(run("x", "--seconds", "9", "--seed", "4"))
            with patch.object(fuzz, "targets", return_value=(["x"], 120)), patch.object(fuzz, "logged") as logged:
                self.assertEqual(fuzz.main(["general", "status", "--all"]), 0)
                self.assertEqual(fuzz.main(["general", "history", "x"]), 0)
                logged.assert_not_called()
                self.assertIn("latest: passed", printed.getvalue())
                self.assertIn("seed=7 failed", printed.getvalue())
            with patch.object(fuzz, "targets", return_value=(["x", "y", "z", "w"], 120)), \
                    patch.object(fuzz, "logged", side_effect=[("passed", ""), ("failed", ""), ("no result", "")]):
                self.assertEqual(fuzz.main(["general", "run", "--all"]), 1)
                self.assertIn("1 passed, 1 skipped, 1 failed, 1 no result", printed.getvalue())
            for args in [("x", "--seconds", n) for n in ("0", "-1", "121")] + [
                    ("x", "--seed", "bad"), ("x", "--seed", str(2**64)), ("x", "unknown")]:
                with self.assertRaises(SystemExit):
                    run(*args)
            for record, reason in [(crash, "failed"), ("", "missing record"),
                                   ("@fuzz-v2\trun\tx\t7\texpired\t0 left", "expired"),
                                   (crash + "\n" + crash, "repeated record")]:
                self.assertIn(reason, run("x", "--seconds", "1", "--again", says=record, status=1)[2])
                self.assertEqual(run("x", "--seconds", "10")[1], "passed")
                self.assertIsNone(run("x", "--seconds", "10"))
            self.assertIn("x: skip (equivalent sources, reusable pass: passed 10 s at ", printed.getvalue())
            self.assertEqual(run("x", "--seconds", "10", "--again")[1], "passed")
            self.assertEqual(run("x", "--seconds", "11")[1], "passed")

            # Neither the log, nor what is ignored, nor what the target does without.
            (root / "devtools/fuzz/corpus").write_text("input", encoding="utf-8")
            (root / "other.rs").write_text("two", encoding="utf-8")
            commit()
            self.assertIsNone(run("x", "--seconds", "11"))

            # A run of uncommitted code is logged, and no reason to skip before or after the commit.
            for path in ("parser/lib.rs", "parser/new.rs", "Cargo.lock"):
                (root / path).write_text("two", encoding="utf-8")
                with self.subTest(path=path):
                    self.assertEqual(run("x", "--seconds", "10")[0], "yes")
                    self.assertEqual(run("x", "--seconds", "10")[0], "yes")
                    commit()
                    self.assertEqual(run("x", "--seconds", "10")[0], "no")
                    self.assertIsNone(run("x", "--seconds", "10"))

            # What changes while a run waits for the lock may be in the build or not.
            def change():
                (root / "parser/lib.rs").write_text("three", encoding="utf-8")
            self.assertEqual(run("x", "--seconds", "20", meanwhile=change)[0], "unknown")
            self.assertEqual(run("x", "--seconds", "20", meanwhile=commit)[0], "unknown")

            def change_and_commit():
                (root / "parser/lib.rs").write_text("six", encoding="utf-8")
                commit()
            self.assertEqual(run("x", "--seconds", "20", meanwhile=change_and_commit)[0], "unknown")
            self.assertEqual(run("x", "--seconds", "20")[0], "no")
            self.assertIsNone(run("x", "--seconds", "20"))

            # A commit that this clone does not have proves nothing.
            log = root / fuzz.LOG
            last = fuzz.git("rev-parse", "--short=12", "HEAD").stdout.strip()
            log.write_text(log.read_text(encoding="utf-8").replace(last, "0123456789ab"), encoding="utf-8")
            self.assertEqual(run("x", "--seconds", "20")[1], "passed")

            # The number of the rules is a source like any other, committed or not.
            rules = root / fuzz.RULES_FILE
            before = len(list(fuzz.entries()))
            rules.write_text(f"{fuzz.RULES + 1}\n", encoding="utf-8")
            with patch.object(fuzz, "RULES", fuzz.RULES + 1):
                self.assertEqual(run("x", "--seconds", "20")[0], "yes")
                commit()
                self.assertEqual(run("x", "--seconds", "20")[0], "no")
                self.assertIsNone(run("x", "--seconds", "20"))
            # A runner that was loaded before neither skips by the pass of the new one nor adds one.
            with self.assertRaisesRegex(SystemExit, "start it again"):
                run("x", "--seconds", "20")
            self.assertEqual(len(list(fuzz.entries())), before + 2)
            rules.write_text(f"{fuzz.RULES}\n", encoding="utf-8")
            commit()

            def raise_rules():
                rules.write_text(f"{fuzz.RULES + 1}\n", encoding="utf-8")
                commit()
            self.assertEqual(run("x", "--seconds", "20", "--again", meanwhile=raise_rules)[0], "unknown")
            rules.write_text(f"{fuzz.RULES}\n", encoding="utf-8")
            commit()

            # A commit that brings a dependency while the sources are being listed.
            def sources(directory, list_them=fuzz.sources):
                found = list_them(directory)
                with (root / "devtools/fuzz/Cargo.toml").open("a", encoding="utf-8") as file:
                    file.write("late.workspace = true\n")
                commit()
                (root / "late/lib.rs").write_text("two", encoding="utf-8")
                patched.side_effect = list_them
                return found
            with patch.object(fuzz, "sources", side_effect=sources) as patched:
                self.assertEqual(run("x", "--seconds", "30")[0], "yes")

            with self.assertRaises(KeyboardInterrupt):
                run("x", "--seconds", "20", "--again", meanwhile=Mock(side_effect=KeyboardInterrupt))
            self.assertEqual(next(fuzz.entries()).notes, "stopped")
            with log.open("a", encoding="utf-8") as file:
                file.write("| incomplete |\n")
            with self.assertRaisesRegex(SystemExit, "malformed row"):
                run("x", "--seconds", "10", "--again")


class NotesEntries(unittest.TestCase):
    BUGS = (b"# Bugs\n\nRules.\n\n## BUG-001 - One\n\nSee CON-010, CON-0101.  \n\n"
            b"## BUG-002 - Two\n\n- ```\n  a\n  ```\n\n```md\n## CON-001 - Quoted\n```\n\r\n\n\n## Plain\n\nCON-001\n")
    CONS = b"# Cons\n\n## CON-001 - A\n\nBUG-002 \xff\n\n## CON-010 - B\n\nLast, with BUG-001."

    def setUp(self):
        # The script finds the notes beside its own directory, so a copy of it works on these.
        directory = tempfile.TemporaryDirectory(dir=scratch())
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "scripts").mkdir()
        self.notes = root / "notes"
        self.notes.mkdir()
        self.script = root / "scripts/notes_entries.py"
        self.script.write_bytes((release.ROOT / "scripts/notes_entries.py").read_bytes())
        self.write(self.BUGS, self.CONS)

    def write(self, bugs, cons):
        (self.notes / "bugs.md").write_bytes(bugs)
        (self.notes / "cons.md").write_bytes(cons)

    def contents(self):
        # Every file, so that one left behind shows too.
        return {path.name: path.read_bytes() for path in self.notes.iterdir()}

    def start(self, *args):
        return subprocess.Popen([sys.executable, "-IB", str(self.script), *args], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def run_ok(self, *args, body=b""):
        process = self.start(*args)
        out, err = process.communicate(body, timeout=60)
        self.assertEqual((process.returncode, err), (0, b""))
        return out

    def refused(self, message, *args, body=b"text"):
        before = self.contents()
        process = self.start(*args)
        out, err = process.communicate(body, timeout=60)
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(out, b"")
        self.assertIn(message, err.decode())
        self.assertEqual(self.contents(), before)

    def test_show(self):
        self.assertEqual(self.run_ok("show", "CON-001"), b"## CON-001 - A\n\nBUG-002 \xff\n\n")
        two = self.run_ok("show", "BUG-002")
        self.assertTrue(two.startswith(b"## BUG-002 - Two\n") and two.endswith(b"```\n\r\n\n\n"))
        self.assertEqual(self.contents(), {"bugs.md": self.BUGS, "cons.md": self.CONS})

    def test_drop_keeps_every_other_byte_and_names_references(self):
        (self.notes / "bugs.md").chmod(0o640)
        out = self.run_ok("drop", "CON-010", "BUG-002", "CON-010").decode()
        start, end = self.BUGS.index(b"## BUG-002"), self.BUGS.index(b"## Plain")
        self.assertEqual(self.contents(), {"bugs.md": self.BUGS[:start] + self.BUGS[end:],
                                           "cons.md": self.CONS[:self.CONS.index(b"## CON-010")]})
        self.assertEqual((self.notes / "bugs.md").stat().st_mode & 0o777, 0o640)
        self.assertEqual(out, "bugs.md: dropped BUG-002\ncons.md: dropped CON-010\n"
                              "still refer to CON-010:\n  bugs.md: BUG-001\n"
                              "still refer to BUG-002:\n  cons.md: CON-001\n")
        self.assertIn("  bugs.md: ## Plain\n", self.run_ok("drop", "CON-001").decode())
        self.assertIn("nothing refers to BUG-001", self.run_ok("drop", "BUG-001").decode())

    def test_rewrite(self):
        self.run_ok("rewrite", "BUG-002", body=b"\n\n  New.\n\n```\n## CON-009 - Quoted\n```\n\n")
        start, end = self.BUGS.index(b"## BUG-002"), self.BUGS.index(b"\n\r\n\n\n## Plain")
        new = b"## BUG-002 - Two\n\n  New.\n\n```\n## CON-009 - Quoted\n```"
        self.assertEqual(self.contents()["bugs.md"], self.BUGS[:start] + new + self.BUGS[end:])
        self.run_ok("rewrite", "CON-010", "--title", "C \\1", body=b"End.\n")
        self.assertEqual(self.contents()["cons.md"],
                         self.CONS[:self.CONS.index(b"## CON-010")] + b"## CON-010 - C \\1\n\nEnd.")

    def test_refusals_change_nothing(self):
        self.refused("BUG-009: no such entry", "drop", "CON-001", "BUG-009")
        self.refused("not an ID", "drop", "CON-001", "bug")
        self.refused("no such entry", "rewrite", "BUG-009")
        self.refused("empty", "rewrite", "BUG-001", body=b" \n")
        self.refused("heading", "rewrite", "BUG-001", body=b"## BUG-001 - One\n\ntext")
        self.refused("never closed", "rewrite", "BUG-001", body=b"```\ntext")
        self.refused("title", "rewrite", "BUG-001", "--title", "a\nb")
        self.write(self.BUGS, self.CONS + b"\n\n## BUG-001 - Again\n")
        for command in ("show", "drop", "rewrite"):
            self.refused("BUG-001: occurs 2 times, in bugs.md, cons.md", command, "BUG-001")
        self.write(self.BUGS + b"```\n", self.CONS)
        self.refused("never closed", "drop", "CON-001", "BUG-001")

    def test_an_edit_by_hand_is_not_lost(self):
        path = self.notes / "bugs.md"
        with patch.object(notes, "NOTES", self.notes):
            documents = notes.load(["BUG-001"])
            path.write_bytes(self.BUGS + b"by hand\n")
            with self.assertRaisesRegex(SystemExit, "edited while this ran"):
                notes.replace(documents, {path: b"lost"})
        self.assertEqual(self.contents(), {"bugs.md": self.BUGS + b"by hand\n", "cons.md": self.CONS})

    def test_concurrent_runs_all_take_effect(self):
        def entry(number, body):
            return f"## BUG-{number:03} - T\n\n{body}\n\n".encode()
        filler = "x" * 20_000
        self.write(b"# Bugs\n\n" + b"".join(entry(number, filler) for number in range(40)), self.CONS)
        started = [self.start("drop", f"BUG-{number:03}") if number % 2
                   else self.start("rewrite", f"BUG-{number:03}") for number in range(40)]
        # All of them run before the first is given its body.
        for number, process in enumerate(started):
            process.stdin.write(f"new {number}".encode())
            process.stdin.close()
            process.stdin = None
        for process in started:
            err = process.communicate(timeout=60)[1]
            self.assertEqual((process.returncode, err), (0, b""))
        self.assertEqual(self.contents(), {
            "bugs.md": b"# Bugs\n\n" + b"".join(entry(number, f"new {number}") for number in range(0, 40, 2)),
            "cons.md": self.CONS})


if __name__ == "__main__":
    if not unittest.main(exit=False).result.wasSuccessful():
        sys.exit(1)
    print("script tests ok")
