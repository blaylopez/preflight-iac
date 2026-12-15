"""Comprobación local de permisos lógicos, persistencia y fallos parciales."""

import json
import os
import time
import unittest
from datetime import datetime
from decimal import Decimal
from unittest.mock import patch

import history
from api_trigger import app as api
from boto3.dynamodb.conditions import ConditionExpressionBuilder
from botocore.exceptions import ClientError, ReadTimeoutError
from reporter import app as reporter


def request(user):
    iam = {"userArn": f"arn:aws:iam::123456789012:user/{user}", "userId": user}
    return {"routeKey": "GET /audits", "requestContext": {"authorizer": {"iam": iam}}}


def example():
    return {
        "code": "PRIVATE_INPUT",
        "owner": api._owner(request("a")),
        "filename": "demo.tf",
        "iac_type": "terraform",
        "risk_level": "HIGH",
        "overall_score": 58,
        "pillar_scores": dict.fromkeys(reporter.PILLARS, 60),
        "estimated_monthly_cost_usd": {"current": 20.95, "optimized": 12.05, "potential_savings": 8.90},
        "ai_summary": "Revisar la red.",
        "static_findings": [
            {
                "rule_id": "SEC-003",
                "severity": "HIGH",
                "pillar": "security",
                "title": "Ingreso abierto",
                "recommendation": "Restringir.",
                "evidence": "Group",
            }
        ],
        "_analysis": "nova",
        "_proposal": {"origin": "rules", "remaining": []},
        "remediated_code": "# example",
        "mermaid_diagram": "graph TD\nA --> B",
    }


def denied(action):
    return ClientError(
        {
            "Error": {"Code": "AccessDenied", "Message": "PRIVATE_DETAILS"},
            "ResponseMetadata": {"HTTPStatusCode": 400},
        },
        action,
    )


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.db = self.enterContext(patch("history.table")).return_value
        self.s3 = self.enterContext(patch("reporter.app.storage")).return_value
        self.enterContext(patch.dict(os.environ, REPORTS_BUCKET="test-bucket"))
        self.s3.generate_presigned_url.return_value = "https://example.invalid/temporary"

    def persist(self):
        result = reporter.lambda_handler(example(), None)
        return result, self.db.put_item.call_args.kwargs["Item"]

    def test_signed_report_and_summary(self):
        result, row = self.persist()
        self.assertNotIn("owner", result)
        self.assertNotIn("code", result)
        self.assertNotIn("PRIVATE_INPUT", str(result))
        self.assertEqual(row["findings_count"], 1)
        self.assertEqual(row["estimated_monthly_cost_usd"]["current"], Decimal("20.95"))
        self.assertEqual(row["ttl"], int(datetime.fromisoformat(result["timestamp"]).timestamp()) + 604800)
        self.assertEqual(row["created"], row["timestamp"] + "#" + result["audit_id"])
        self.assertEqual(set(row), set(history.HISTORY_FIELDS) | {"owner", "created", "ttl"})
        upload = self.s3.put_object.call_args.kwargs
        self.assertEqual(upload["Key"], f"reports/{row['owner']}/{result['audit_id']}.md")
        self.assertEqual(upload["ServerSideEncryption"], "AES256")
        self.assertIn("attachment", upload["ContentDisposition"])
        self.s3.generate_presigned_url.assert_called_once_with(
            "get_object", Params={"Bucket": "test-bucket", "Key": upload["Key"]}, ExpiresIn=3600
        )
        report = upload["Body"].decode()
        for expected in ("SEC-003", "8.90", "mermaid", "# example", result["audit_id"]):
            self.assertIn(expected, report)
        self.assertNotIn("PRIVATE_INPUT", report)
        self.assertNotIn("temporary", report)
        self.assertIn("Análisis estático y evaluación de Nova.", report)
        self.assertIn("Cambio parcial propuesto por reglas locales.", report)

    def test_nova_proposal_is_identified_separately_from_local_rules(self):
        event = example()
        event["_proposal"] = {"origin": "nova", "remaining": []}
        reporter.lambda_handler(event, None)
        body = self.s3.put_object.call_args.kwargs["Body"].decode()
        self.assertIn("Cambio parcial propuesto por Nova. Controles activos de 1 a 0.", body)
        self.assertNotIn("propuesto por reglas locales", body)

    def test_no_inference(self):
        event = example()
        event.update(
            ai_summary="Solo análisis estático.",
            remediated_code="",
            mermaid_diagram="",
            _analysis="static",
            _proposal=None,
        )
        reporter.lambda_handler(event, None)
        body = self.s3.put_object.call_args.kwargs["Body"].decode()
        self.assertIn("Sin estimación", body)
        cost_section = body.split("## Estimación mensual en USD", 1)[1].split(
            "## Referencia parcial de AWS Price List", 1
        )[0]
        self.assertEqual(cost_section.strip(), "Sin estimación de costos.")
        self.assertIn("El costo se desconoce.", body)
        self.assertNotIn("## Propuesta de corrección", body)
        self.assertNotIn("mermaid", body)

    def test_fences(self):
        value = reporter.block("foo\n```\n![text](https://example.invalid)")
        self.assertTrue(value.startswith("````text"))
        self.assertTrue(value.endswith("````"))

    def test_tenant_query_and_expiry(self):
        result, row = self.persist()
        event = request("a")
        other = api._owner(request("b"))
        self.assertNotEqual(row["owner"], other)
        event.update(queryStringParameters={"owner": other}, headers={"owner": other})
        self.db.query.return_value = {
            "Items": [
                row,
                {**row, "ttl": int(time.time())},
                {**row, "owner": other},
            ]
        }
        response = api.lambda_handler(event, None)
        self.assertEqual(response["statusCode"], 200)
        body = json.loads(response["body"])
        self.assertEqual(body["count"], 1)
        self.assertEqual(body["audits"][0]["audit_id"], result["audit_id"])
        self.assertEqual(body["audits"][0]["estimated_monthly_cost_usd"]["optimized"], 12.05)
        self.assertEqual(set(body["audits"][0]), set(history.HISTORY_FIELDS))
        kwargs = self.db.query.call_args.kwargs
        self.assertEqual(kwargs["Limit"], 15)
        self.assertFalse(kwargs["ScanIndexForward"])
        self.assertTrue(kwargs["ConsistentRead"])
        expression = ConditionExpressionBuilder().build_expression(
            kwargs["KeyConditionExpression"], is_key_condition=True
        )
        self.assertIn(row["owner"], expression.attribute_value_placeholders.values())
        self.assertNotIn(other, expression.attribute_value_placeholders.values())
        self.assertIn("created", expression.attribute_name_placeholders.values())
        self.db.scan.assert_not_called()

    def test_missing_identity_and_spoofing(self):
        for route in ("POST /audit", "GET /audits"):
            self.assertEqual(api.lambda_handler({"routeKey": route}, None)["statusCode"], 403)
        event = {**request("a"), "routeKey": "POST /audit", "body": '{"owner":"b","code":"demo"}'}
        self.assertEqual(api.lambda_handler(event, None)["statusCode"], 400)
        self.db.query.assert_not_called()

    def test_empty_and_failed_read(self):
        self.db.query.return_value = {}
        self.assertEqual(
            json.loads(api.lambda_handler(request("a"), None)["body"]), {"audits": [], "count": 0}
        )
        self.db.query.side_effect = denied("Query")
        response = api.lambda_handler(request("a"), None)
        self.assertEqual(response["statusCode"], 502)
        self.assertNotIn("PRIVATE_DETAILS", response["body"])

    def test_failed_upload(self):
        self.s3.put_object.side_effect = denied("PutObject")
        with self.assertRaisesRegex(RuntimeError, "No se pudo guardar"):
            reporter.lambda_handler(example(), None)
        self.db.put_item.assert_not_called()

    def test_failed_write_removes_only_its_object(self):
        self.db.put_item.side_effect = denied("PutItem")
        with self.assertRaises(RuntimeError):
            reporter.lambda_handler(example(), None)
        self.s3.delete_object.assert_called_once_with(
            Bucket="test-bucket", Key=self.s3.put_object.call_args.kwargs["Key"]
        )

    def test_unknown_write_result_keeps_object_until_expiry(self):
        self.db.put_item.side_effect = ReadTimeoutError(endpoint_url="mock")
        with self.assertRaises(RuntimeError):
            reporter.lambda_handler(example(), None)
        self.s3.delete_object.assert_not_called()

    def test_bad_owner_cannot_choose_s3_key(self):
        with self.assertRaises(RuntimeError):
            reporter.lambda_handler({**example(), "owner": "../x"}, None)
        self.s3.put_object.assert_not_called()
