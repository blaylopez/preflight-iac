"""Regresiones del control integral con evidencias y procesos simulados."""

import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import security_local as security
import validate_local as qa


class ValidationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.temp = Path(folder.name).resolve()
        self.enterContext(patch.object(security, "OUTPUT", self.temp))

    def test_isolation_drops_provider_and_bootstrap_config(self):
        with patch.dict(
            os.environ,
            AWS_PROFILE="mock",
            AWS_ACCESS_KEY_ID="mock",
            ENABLE_BEDROCK="true",
            PREFLIGHT_STACK="mock",
            NODE_OPTIONS="mock",
            PYTHONPATH="mock",
            PIP_INDEX_URL="mock",
        ):
            env = qa.environment(self.temp)
        self.assertNotIn("mock", env.values())
        self.assertEqual(env["ENABLE_BEDROCK"], "false")
        self.assertEqual(env["COREPACK_ENABLE_NETWORK"], "0")
        self.assertEqual(env["SAM_CLI_TELEMETRY"], "0")
        for name in ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"):
            path = Path(env[name])
            self.assertEqual(path.parent, self.temp)
            self.assertFalse(path.exists())

    def test_frontend_requires_one_complete_passing_suite(self):
        lines = ["# tests 2", "# pass 2", "# fail 0", "# skipped 0", "# todo 0", "# cancelled 0"]
        self.assertEqual(qa.tap_count(lines), 2)
        for invalid in (
            [],
            lines[:-1],
            lines * 2,
            ["# tests 0", "# pass 0", *lines[2:]],
            ["# tests 3", *lines[1:]],
            [*lines[:3], "# skipped 1", *lines[4:]],
        ):
            with self.subTest(lines=invalid), self.assertRaises(RuntimeError):
                qa.tap_count(invalid)

    def test_pending_checks_block_even_with_success_marker(self):
        result = subprocess.CompletedProcess([], 2, b"PREFLIGHT_BROWSER_OK")
        with patch.object(qa, "run_tool", return_value=result), self.assertRaises(RuntimeError):
            qa.execute("node", [], {})

    def test_interrupted_or_incomplete_run_invalidates_prior_success(self):
        path = self.temp / qa.REPORT
        for failure in (subprocess.TimeoutExpired("private-data", 1), KeyboardInterrupt(), None):
            security.write_json(qa.REPORT, {"status": "passed"})

            def fail(temp, report, failure=failure):
                self.assertEqual(json.loads(path.read_bytes())["status"], "running")
                report["completed"].append("security")
                if failure:
                    raise failure

            messages = StringIO()
            with patch.object(qa, "validate", side_effect=fail), redirect_stderr(messages):
                self.assertNotEqual(qa.run(), 0)
            report = json.loads(path.read_bytes())
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["failed"], "python")
            self.assertNotIn("private-data", path.read_text() + messages.getvalue())

    def test_build_rejects_tampering_before_sam(self):
        folder = self.temp / "wheels"
        folder.mkdir()
        filename = (qa.ROOT / "tests/sam-wheels.sha256").read_text().splitlines()[0].split()[1]
        (folder / filename).write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "Paquete distinto"):
            qa.wheels(qa.ROOT, self.temp / "verified")
        self.assertEqual(list((self.temp / "verified").iterdir()), [])

    def test_verification_rejects_stale_partial_or_modified_evidence(self):
        sbom = self.temp / qa.SBOM
        sbom.write_bytes(b"inventory")
        source = {"dirty": False, "head": "a", "sha256": "original"}
        report = dict(
            scope="local",
            release_approved=False,
            status="passed",
            completed=list(qa.STEPS),
            sources=source,
            database="current",
            sbom_sha256=qa.digest(sbom),
            python=1,
            frontend=1,
            components=1,
            functions=len(qa.FUNCTIONS) + 2,
        )
        self.enterContext(patch.object(qa, "sources", return_value=source))
        self.enterContext(patch.object(security, "database_version", return_value="current"))
        qa.check_evidence(report, self.temp)
        for change in (
            dict(scope="remote"),
            dict(release_approved=True),
            dict(status="running"),
            dict(completed=list(qa.STEPS[:-1])),
            dict(functions=0),
            dict(python=0),
            dict(database="old"),
            dict(sources=dict(source, head="b")),
            dict(sources=dict(source, sha256="changed")),
        ):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                qa.check_evidence({**report, **change}, self.temp)
        source["dirty"] = True
        with self.assertRaises(RuntimeError):
            qa.check_evidence(report, self.temp)
        source["dirty"] = False
        sbom.write_bytes(b"changed")
        with self.assertRaises(RuntimeError):
            qa.check_evidence(report, self.temp)
