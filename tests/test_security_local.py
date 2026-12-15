"""Regresiones de los controles locales sin servicios externos ni credenciales."""

import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import local_tools
import security_local as gate
import yaml
from scanner.rules import TemplateLoader


class LocalSecurityTests(unittest.TestCase):
    def test_loader_rejects_ambiguous_documents_and_python_tags(self):
        for code in ["a: 1\na: 2", "x: &value 1\ny: *value", "a: 1\n---\nb: 2", "a: !!python/tuple [1]"]:
            with self.subTest(code=code), self.assertRaises((ValueError, yaml.YAMLError)):
                TemplateLoader.read(code)
        self.assertEqual(TemplateLoader.read("key: !Ref Name"), {"key": "!Ref"})

    def test_tool_environment_drops_tokens_and_startup_options(self):
        source = {
            "PATH": "system",
            "AWS_PROFILE": "test",
            "NPM_TOKEN": "dummy",
            "NODE_OPTIONS": "debug",
            "PYTHONPATH": "extra",
            "TRIVY_SKIP_FILES": "everything",
            "GITLEAKS_CONFIG": "other",
        }
        with patch.dict(os.environ, source, clear=True):
            self.assertEqual(local_tools.local_environment(), {"PATH": "system"})

    def test_untrusted_programs_rejected_before_launch(self):
        with self.assertRaises(ValueError):
            local_tools.executable("unknown")
        with patch("local_tools.shutil.which", return_value=str(Path(__file__).resolve())):
            with self.assertRaises(RuntimeError):
                local_tools.executable("node")
        with patch("local_tools.executable", return_value=Path("test.cmd")):
            with self.assertRaises(ValueError):
                local_tools.run_tool("sam", ["untrusted&value"])

    def test_stale_or_future_database(self):
        now = datetime.now(timezone.utc)
        for age in (timedelta(hours=49), timedelta(days=-1)):
            with self.assertRaises(RuntimeError):
                gate.check_database({"VulnerabilityDB": {"UpdatedAt": (now - age).isoformat()}}, now)

    def test_incomplete_inventory_and_advisory_are_blocking(self):
        expected = {"one": {("demo", "1.0")}}
        package = {"Name": "demo", "Version": "1.0", "Identifier": {"PURL": "pkg:pypi/demo@1.0"}}
        row = {"Target": "one", "Packages": [package]}
        self.assertEqual(gate.audit_results([row], expected), {package["Identifier"]["PURL"]})
        finding = {"PkgName": "demo", "VulnerabilityID": "synthetic", "Severity": "LOW"}
        for records in ([], [{"Target": "one", "Packages": []}], [{**row, "Vulnerabilities": [finding]}]):
            with redirect_stdout(StringIO()), self.assertRaises(RuntimeError):
                gate.audit_results(records, expected)

    def test_secrets_do_not_reach_output_or_errors(self):
        private = "synthetic sample for a redaction test"
        mock = json.dumps([{"Secret": private, "Match": private}]).encode()
        with tempfile.TemporaryDirectory() as folder, patch("security_local.invoke", return_value=mock):
            capture = StringIO()
            with redirect_stdout(capture), self.assertRaises(RuntimeError) as error:
                gate.secrets_scan(Path(folder), None)
            self.assertNotIn(private, str(error.exception) + capture.getvalue())

    def test_new_manifests_require_explicit_coverage(self):
        with tempfile.TemporaryDirectory() as folder:
            tree = Path(folder)
            path = tree / "requirements.txt"
            path.touch()
            gate.verify_manifest_scope(tree)
            path.write_text("demo==1.2.3", encoding="utf8")
            with self.assertRaises(RuntimeError):
                gate.verify_manifest_scope(tree)
            path.unlink()
            (tree / "package.json").write_text("{}", encoding="utf8")
            with self.assertRaises(RuntimeError):
                gate.verify_manifest_scope(tree)

    def test_headers_reject_relaxed_or_ambiguous_directives(self):
        baseline = (gate.ROOT / "customHttp.yml").read_text(encoding="utf8")
        gate.verify_headers(gate.StrictLoader.read(baseline))
        for source, replacement in [
            ("script-src 'self'", "script-src 'self' 'unsafe-inline'"),
            ("script-src 'self'", "script-src 'self'; script-src 'self'"),
            ("style-src-attr 'none'", "style-src-attr 'unsafe-inline'"),
            ("frame-ancestors 'none'", "frame-ancestors *"),
            ("sha256-", "sha1-"),
            ("no-referrer", "origin"),
        ]:
            with self.subTest(source=source), self.assertRaises(RuntimeError):
                gate.verify_headers(gate.StrictLoader.read(baseline.replace(source, replacement)))

    def test_install_overrides_require_review(self):
        for name in (".npmrc", ".pnpmfile.cjs", "pnpm-workspace.yaml", "npm-shrinkwrap.json"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                Path(folder, name).touch()
                with self.assertRaises(RuntimeError):
                    gate.verify_manifest_scope(Path(folder))

    def test_no_unpinned_python_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "requirements.txt")
            for item in ("", "dependency>=1", "dependency @ file:///local", "-r other.txt"):
                path.write_text(item, encoding="utf8")
                with self.assertRaises(RuntimeError):
                    gate.python_packages(path)

    def test_pnpm_blocks_changed_origins_pins_and_policy(self):
        original = gate.ROOT / "tests/browser"
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder)
            for name in ("pnpm-workspace.yaml", "pnpm-lock.yaml", "package.json"):
                shutil.copyfile(original / name, dest / name)
            gate.node_packages(dest)
            for filename, old, new in (
                ("pnpm-workspace.yaml", "ignoreScripts: true", "ignoreScripts: false"),
                ("pnpm-workspace.yaml", "1440", "0"),
                ("pnpm-workspace.yaml", "1440", "1440\nregistry: local"),
                ("pnpm-workspace.yaml", "1440", "0\nminimumReleaseAge: 1440"),
                ("package.json", '"private": true', '"private": false, "private": true'),
                ("package.json", '"private": true', '"private": true, "scripts":{"postinstall":"example"}'),
                ("pnpm-lock.yaml", "snapshots:", "snapshots:\n  other@1.0.0: {}"),
                ("pnpm-lock.yaml", ": {}", ": {dependencies: {other: 1.0.0}}"),
                ("pnpm-lock.yaml", "sha512-", "sha1-"),
                ("pnpm-lock.yaml", "{integrity:", "{tarball: local, integrity:"),
                ("pnpm-lock.yaml", "specifier: ", "specifier: ^"),
            ):
                text = (original / filename).read_text(encoding="utf8")
                self.assertIn(old, text)
                path = dest / filename
                path.write_text(text.replace(old, new), encoding="utf8")
                with self.subTest(old=old), self.assertRaises(RuntimeError):
                    gate.node_packages(dest)
                path.write_text(text, encoding="utf8")
