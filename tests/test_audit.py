"""Pruebas locales sin AWS ni credenciales."""

import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from advisor import app as advisor
from api_trigger import app as api
from botocore.exceptions import ReadTimeoutError
from privacy import MASK, redact
from reporter import app as reporter
from scanner import app as scanner
from scanner.rules import RULES, run_static_scan

ROOT = Path(__file__).resolve().parents[1]
TF = (ROOT / "samples/01-vulnerable-vpc.tf").read_text(encoding="utf8")
SAM = (ROOT / "samples/02-expensive-sam.yaml").read_text(encoding="utf8")
SELF = (ROOT / "template.yaml").read_text(encoding="utf8")


def scan(code, kind="terraform"):
    return scanner.lambda_handler({"code": code, "iac_type": kind, "filename": "demo"}, None)


AUTH = {"authorizer": {"iam": {"userArn": "arn:aws:iam::123456789012:user/demo", "userId": "demo"}}}


def request(payload):
    return api.lambda_handler(
        {"routeKey": "POST /audit", "requestContext": AUTH, "body": json.dumps(payload)}, None
    )


def model(**changes):
    obj = {
        "overall_score": 90,
        "risk_level": "LOW",
        "pillar_scores": dict.fromkeys(advisor.PILLARS, 80),
        "estimated_monthly_cost_usd": {"current": 50.25, "optimized": 30},
        "ai_summary": "Estimación para tráfico bajo.",
        "mermaid_diagram": "graph TD\nA[Usuario] --> B[AWS]",
        "remediated_code": "",
        **changes,
    }
    return {"stopReason": "end_turn", "output": {"message": {"content": [{"text": json.dumps(obj)}]}}}


class AuditTests(unittest.TestCase):
    def test_inventory_counts_without_names_or_properties(self):
        for code, kind in [(TF, "terraform"), (SAM, "sam"), (SELF, "sam")]:
            text = advisor.inventory(scan(code, kind))
            self.assertTrue(text.startswith("graph TD\nInventory[Recursos declarados]"))
            self.assertEqual(advisor.diagram(text), text)
            self.assertLessEqual(len(text.splitlines()), 10)
            self.assertNotIn("EXAMPLE_ONLY", text)
            self.assertNotIn("legacy_db", text)
            self.assertNotIn("WebClientId", text)

    def test_samples(self):
        tf = {f["rule_id"] for f in scan(TF)["static_findings"]}
        sam = {f["rule_id"] for f in scan(SAM, "sam")["static_findings"]}
        self.assertEqual((len(tf), len(sam)), (9, 4))
        self.assertEqual(tf | sam, set(RULES))
        self.assertEqual(scan(SELF, "sam")["static_findings"], [])

    def test_per_resource(self):
        code = """Resources:
  A: {Type: 'AWS::Logs::LogGroup', Properties: {RetentionInDays: 7}}
  B: {Type: 'AWS::Logs::LogGroup'}
"""
        self.assertEqual(run_static_scan(code, "cloudformation")[0]["evidence"], "AWS::Logs::LogGroup · B")

    def test_policy_and_egress(self):
        code = """Resources:
  Role:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyDocument:
            Statement:
              - {Effect: Deny, Action: '*'}
  Group:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupEgress: [{CidrIp: 0.0.0.0/0}]
"""
        self.assertEqual(run_static_scan(code, "sam"), [])
        self.assertEqual(run_static_scan(code.replace("Deny", "Allow"), "sam")[0]["rule_id"], "SEC-001")

    def test_reject_syntax_and_aliases(self):
        for text, kind in [
            ('resource "', "terraform"),
            ("Resources: []", "sam"),
            ("Resources: &a [*a]", "sam"),
            ("Resources: {}\nResources: {}", "sam"),
        ]:
            self.assertEqual(scan(text, kind), {"invalid_template": True})

    def test_privacy(self):
        for code in [
            'password="FAKE_VALUE"',
            "MasterUserPassword: FAKE_VALUE",
            '{"ApiKey":"FAKE_VALUE"}',
            "secret_key = 'FAKE_VALUE'",
            'settings={token="FAKE_VALUE"}',
        ]:
            self.assertNotIn("FAKE_VALUE", redact(code))
            self.assertIn(MASK, redact(code))
        self.assertIn("var.password", redact("password = var.password"))
        with self.assertRaises(ValueError):
            redact("password: |\n  multiline")
        with self.assertRaises(ValueError):
            redact("-----BEGIN PRIVATE KEY-----")

    @patch("api_trigger.app.client")
    def test_validation(self, client):
        for value in [
            None,
            [],
            {"code": 1},
            {"code": " "},
            {"code": "x", "iac_type": 123},
            {"code": "x", "iac_type": "other"},
            {"code": "x", "filename": "../x"},
            {"code": "x", "static_findings": []},
        ]:
            self.assertEqual(request(value)["statusCode"], 400)
        self.assertEqual(request({"code": "a" * 25001})["statusCode"], 413)
        client.assert_not_called()

    @patch.dict(os.environ, STATE_MACHINE_ARN="offline")
    @patch("api_trigger.app.client")
    def test_workflow(self, client):
        call = client.return_value.start_sync_execution
        call.return_value = {"status": "FAILED", "cause": "private"}
        response = request({"code": TF})
        self.assertEqual(response["statusCode"], 502)
        self.assertNotIn("private", response["body"])
        self.assertNotIn("EXAMPLE_ONLY_CHANGE_ME", call.call_args.kwargs["input"])
        call.return_value = {"status": "SUCCEEDED", "output": '{"invalid_template":true}'}
        self.assertEqual(request({"code": "a" * 25000})["statusCode"], 422)

    @patch.dict(os.environ, ENABLE_BEDROCK="false")
    @patch("advisor.app.runtime")
    @patch("reporter.app.persist", return_value="https://example.invalid/report")
    def test_static_mode(self, persist, runtime):
        result = reporter.lambda_handler(advisor.lambda_handler({**scan(TF), "owner": "a" * 64}, None), None)
        runtime.assert_not_called()
        self.assertNotIn("code", result)
        self.assertNotIn("EXAMPLE_ONLY_CHANGE_ME", str(result))
        self.assertEqual(result["risk_level"], "CRITICAL")
        self.assertIn("manage_master_user_password = true", result["remediated_code"])
        self.assertTrue(result["ai_summary"].startswith("Solo análisis estático"))
        self.assertIn("Secrets Manager", result["ai_summary"])

    @patch.dict(os.environ, ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock")
    @patch("advisor.app.runtime")
    def test_usage_log_is_numeric_and_excludes_content(self, runtime):
        call = runtime.return_value.converse
        call.return_value = {**model(), "usage": {"inputTokens": 345, "outputTokens": 98, "other": "private"}}
        with self.assertLogs(advisor.logger, level="INFO") as logs:
            advisor.lambda_handler(scan(TF), None)
        record = logs.records[0]
        self.assertEqual((record.input_tokens, record.output_tokens), (345, 98))
        self.assertNotIn("private", str(record.__dict__))
        self.assertNotIn("customer_exports", str(record.__dict__))
        call.return_value["usage"]["inputTokens"] = "private"
        with self.assertLogs(advisor.logger, level="INFO") as logs:
            advisor.lambda_handler(scan(TF), None)
        self.assertFalse(any(hasattr(r, "input_tokens") for r in logs.records))

    @patch.dict(os.environ, ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock")
    @patch("advisor.app.runtime")
    def test_converse(self, runtime):
        call = runtime.return_value.converse
        call.return_value = model()
        result = advisor.lambda_handler(scan(TF), None)
        self.assertNotIn("EXAMPLE_ONLY_CHANGE_ME", str(call.call_args))
        self.assertEqual(result["risk_level"], "CRITICAL")
        self.assertTrue(result["mermaid_diagram"])
        self.assertEqual(result["estimated_monthly_cost_usd"]["potential_savings"], 20.25)
        self.assertEqual(call.call_count, 1)

    @patch.dict(os.environ, ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock")
    @patch("advisor.app.runtime")
    def test_fallback(self, runtime):
        call = runtime.return_value.converse
        call.side_effect = [
            ReadTimeoutError(endpoint_url="mock"),
            model(overall_score=float("nan")),
            {"stopReason": "max_tokens"},
            {},
            model(pillar_scores=[]),
        ]
        for _ in range(5):
            result = advisor.lambda_handler(scan(SAM, "sam"), None)
            self.assertTrue(result["ai_summary"].startswith("Solo análisis estático"))
            self.assertIn("reglas locales", result["ai_summary"])
            self.assertIn("PAY_PER_REQUEST", result["remediated_code"])
            self.assertEqual(run_static_scan(result["remediated_code"], "sam"), [])
        advisor.lambda_handler(scan(SAM + "\n#" + "x" * 12500, "sam"), None)
        self.assertEqual(call.call_count, 5)

    def test_untrusted_output(self):
        self.assertEqual(advisor.diagram("graph TD\nA --> B\nclick A evil"), "")
        event = scan(SAM, "sam")
        fixed = SAM.replace("AdministratorAccess", "AWSLambdaBasicExecutionRole")
        self.assertEqual(advisor.checked_code(fixed, event), fixed)
        for bad in (SELF, "invalid", SAM, fixed + "\npassword: secret", fixed + "\nResources: {}"):
            self.assertEqual(advisor.checked_code(bad, event), "")

    def test_invalid_json_and_routes(self):
        result = api.lambda_handler({"routeKey": "POST /audit", "requestContext": AUTH, "body": "{"}, None)
        self.assertEqual(result["statusCode"], 400)
        self.assertEqual(api.lambda_handler({"routeKey": "GET /health"}, None)["statusCode"], 403)
        health = {"routeKey": "GET /health", "requestContext": AUTH}
        self.assertEqual(api.lambda_handler(health, None)["statusCode"], 200)
        self.assertEqual(api.lambda_handler({"routeKey": "GET /audits"}, None)["statusCode"], 403)

    def test_cloudformation_json(self):
        doc = {"Resources": {"Function": {"Type": "AWS::Lambda::Function", "Properties": {}}}}
        findings = scan(json.dumps(doc), "cloudformation")["static_findings"]
        self.assertEqual([f["rule_id"] for f in findings], ["PERF-001"])

    def test_tf_encryption_reference(self):
        code = """
resource "aws_s3_bucket" "private" {}
resource "aws_s3_bucket_server_side_encryption_configuration" "sse" {
  bucket = aws_s3_bucket.private.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}
"""
        self.assertEqual(run_static_scan(code), [])

    @patch.dict(os.environ, STATE_MACHINE_ARN="test", ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock")
    @patch("api_trigger.app.client")
    @patch("advisor.app.runtime")
    @patch("reporter.app.persist", return_value="https://example.invalid/report")
    def test_end_to_end_without_aws(self, persist, bedrock, workflow):
        def invoke(**kwargs):
            event = json.loads(kwargs["input"])
            findings = scanner.lambda_handler(event, None)
            result = advisor.lambda_handler(findings, None)
            output = reporter.lambda_handler(result, None)
            return {"status": "SUCCEEDED", "output": json.dumps(output)}

        workflow.return_value.start_sync_execution.side_effect = invoke
        bedrock.return_value.converse.return_value = model()
        result = request({"code": TF, "iac_type": "terraform", "filename": "demo.tf"})
        self.assertEqual(result["statusCode"], 200)
        self.assertNotIn("EXAMPLE_ONLY_CHANGE_ME", str(result))
        fields = "audit_id timestamp iac_type filename overall_score risk_level pillar_scores estimated_monthly_cost_usd static_findings ai_summary remediated_code mermaid_diagram report_download_url audit_details"
        body = json.loads(result["body"])
        self.assertEqual(set(body), set(fields.split()))
        self.assertEqual(body["audit_details"]["analysis"], "nova")
        self.assertEqual(body["audit_details"]["proposal"]["origin"], "rules")
        self.assertEqual(bedrock.return_value.converse.call_count, 1)

    def test_local_password_proposal(self):
        event = scan(TF)
        result = advisor.finish(
            event,
            advisor.normalize(
                model(remediated_code="incomplete"), event, advisor.static_result(event["static_findings"])
            ),
        )
        proposal = result["remediated_code"]
        self.assertIn("manage_master_user_password = true", proposal)
        self.assertNotIn(MASK, proposal)
        self.assertIn("Secrets Manager", result["ai_summary"])
        self.assertEqual(len(run_static_scan(proposal)), 8)
        self.assertFalse(advisor.managed_password(scan(TF.replace('"postgres"', '"unsupported"'))))

    def test_ia_limits_for_self_audit(self):
        event = scan(SELF, "sam")
        self.assertIn('"remediated_code": ""', advisor.instructions(event))
        self.assertEqual(advisor.checked_code(SELF, event), "")
