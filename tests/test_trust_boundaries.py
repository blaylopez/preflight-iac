"""Casos sintéticos en los límites de confianza. Sin credenciales ni servicios reales."""

import importlib.util
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

from privacy import MASK, reject_credentials
from test_audit import AUTH, ROOT, TF, advisor, api, model, request, scan, scanner
from test_history import example, reporter
from test_web import web_event

SYNTHETIC = (
    "Authorization: Bearer placeholder",
    '"Authorization": "Basic ZGVtbw=="',
    "https://example.invalid/?X-Amz-Signature=placeholder",
    "postgres://demo:placeholder@example.invalid",
    "eyJtest.payload.placeholder",
)


class TrustBoundaryTests(unittest.TestCase):
    @patch("api_trigger.app.history.recent")
    @patch("api_trigger.app.client")
    def test_malformed_identity_never_reaches_data_or_workflow(self, client, recent):
        mixed = {**AUTH["authorizer"], **web_event()["requestContext"]["authorizer"]}
        for auth in (
            "invalid",
            {"iam": []},
            {"jwt": {"claims": 123}},
            mixed,
            {"iam": {"userArn": "sample", "userId": ["one"]}},
            {"iam": {"userArn": "sample\nother", "userId": "one"}},
        ):
            for route in ("GET /health", "GET /audits", "POST /audit", "GET /web/audits", "POST /web/audit"):
                event = {"requestContext": {"authorizer": auth}, "routeKey": route}
                with self.subTest(route=route):
                    self.assertEqual(api.lambda_handler(event, None)["statusCode"], 403)
        for sub in (["one"], " ", "other\none", 1):
            self.assertIsNone(api._owner(web_event(sub=sub)))
        client.assert_not_called()
        recent.assert_not_called()

    @patch("api_trigger.app.client")
    def test_credentials_rejected_before_workflow_and_in_local_scan(self, client):
        for marker in SYNTHETIC:
            code = "# " + marker + "\n" + TF
            response = request({"code": code})
            self.assertEqual(response["statusCode"], 400)
            self.assertNotIn(marker, str(response))
            with self.assertLogs("scanner.app", level="WARNING") as records:
                self.assertEqual(scan(code), {"invalid_template": True})
            self.assertNotIn(marker, str(records.output))
        filename = "AKIA" + "X" * 16 + ".tf"
        self.assertEqual(request({"code": TF, "filename": filename})["statusCode"], 400)
        payload = {"filename": filename, "iac_type": "terraform", "code": TF}
        self.assertEqual(scanner.lambda_handler(payload, None), {"invalid_template": True})
        client.assert_not_called()

    @patch.dict(os.environ, STATE_MACHINE_ARN="offline")
    @patch("api_trigger.app.client")
    def test_ambiguous_input_and_unexpected_workflow_fields_stop_at_api(self, client):
        event = {"routeKey": "POST /audit", "requestContext": AUTH, "body": '{"code":"one","code":"two"}'}
        self.assertEqual(api.lambda_handler(event, None)["statusCode"], 400)
        for code in ("ApiKey: sample#suffix", "password = <<EOF\nsample\nEOF", 'token = "sample'):
            self.assertEqual(request({"code": code})["statusCode"], 400)
        client.assert_not_called()
        complete = dict.fromkeys(api.RESPONSE_FIELDS, "sample")
        for data in (
            [],
            None,
            {"code": "PRIVATE_INPUT"},
            {**complete, "owner": "PRIVATE_INPUT"},
            {**complete, "audit_details": {"owner": "PRIVATE_INPUT"}},
        ):
            client.return_value.start_sync_execution.return_value = {
                "status": "SUCCEEDED",
                "output": json.dumps(data),
            }
            response = request({"code": TF})
            self.assertEqual(response["statusCode"], 502)
            self.assertNotIn("PRIVATE_INPUT", response["body"])

    def test_decoded_json_and_safe_references(self):
        code = r'{"Resources":{"Example":{"Type":"AWS::S3::Bucket","Properties":{"Tag":"Bearer\u0020placeholder"}}}}'
        self.assertEqual(scan(code, "cloudformation"), {"invalid_template": True})
        for text in (
            "$request.header.Authorization",
            "https://example.invalid",
            "!Ref ApiKey",
            "var.password",
        ):
            reject_credentials(text)

    def test_model_fields_are_checked_separately(self):
        event = scan(TF)
        fallback = advisor.static_result(event["static_findings"])
        for marker in SYNTHETIC:
            with self.assertRaises(ValueError):
                advisor.normalize(model(ai_summary=marker), event, fallback)
            self.assertEqual(advisor.diagram("graph TD\nA --> B[" + marker + "]"), "")
        self.assertEqual(advisor.diagram("graph TD\nA --> B[Informe]"), "graph TD\nA --> B[Informe]")

    @patch("reporter.app.history.save")
    @patch("reporter.app.storage")
    def test_recheck_report_before_signing_or_persistence(self, storage, save):
        for marker in SYNTHETIC:
            event = {**example(), "ai_summary": marker}
            with self.assertLogs("reporter.app", level="ERROR") as records, self.assertRaises(RuntimeError):
                reporter.lambda_handler(event, None)
            self.assertNotIn(marker, str(records.output))
        storage.assert_not_called()
        save.assert_not_called()

    def test_signed_bridge_sanitizes_before_signing(self):
        spec = importlib.util.spec_from_file_location("audit_bridge", ROOT / "frontend/dev/audit.py")
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        with (
            patch.object(bridge, "signed", return_value=(200, {})) as signed,
            patch.object(sys, "argv", ["audit.py", "preflight-iac-demo"]),
            patch.object(sys, "path", list(sys.path)),
            patch.dict(os.environ, {}, clear=True),
        ):
            payload = {"iac_type": "terraform", "filename": "sample.tf", "code": TF}
            with patch.object(sys, "stdin", io.StringIO(json.dumps(payload))):
                self.assertEqual(bridge.main()[0], 200)
            code = signed.call_args.args[0]["code"]
            self.assertIn(MASK, code)
            self.assertNotIn("EXAMPLE_ONLY", code)
            payload["code"] = SYNTHETIC[0]
            with patch.object(sys, "stdin", io.StringIO(json.dumps(payload))):
                self.assertEqual(bridge.main()[0], 400)
            signed.assert_called_once()
