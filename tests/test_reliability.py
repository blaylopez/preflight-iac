"""Pruebas sin esperas reales, perfiles, llamadas a AWS ni inferencias."""

import json
import os
import unittest
from unittest.mock import Mock, patch

import history
import timing
from advisor import app as advisor
from api_trigger import app as api
from botocore.exceptions import ReadTimeoutError
from local_tools import ROOT
from release_qa import confirmed_inferences
from reporter import app as reporter
from security_policy import TaggedLoader
from test_audit import AUTH, SELF, model, scan
from test_history import example


def context(ms):
    ctx = Mock()
    ctx.get_remaining_time_in_millis.return_value = ms
    return ctx


class TimingTests(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(timing, "now_ms", return_value=100000))
        self.enterContext(
            patch.dict(
                os.environ,
                STATE_MACHINE_ARN="mock",
                REPORTS_BUCKET="fixture",
                ENABLE_BEDROCK="true",
                BEDROCK_MODEL_ID="fixture",
            )
        )

    def test_declared_budgets_and_no_retry(self):
        sam = TaggedLoader.read((ROOT / "template.yaml").read_bytes())
        flow = json.loads((ROOT / "statemachine/audit_workflow.asl.json").read_bytes())
        limits = {
            k: v["Properties"]["Timeout"]
            for k, v in sam["Resources"].items()
            if v["Type"] == "AWS::Serverless::Function"
        }
        trigger = limits.pop("ApiTriggerFunction")
        self.assertEqual(flow["TimeoutSeconds"], timing.FLOW_SECONDS)
        self.assertEqual(sum(limits.values()) * 1000, timing.WINDOW_MS)
        self.assertLess(timing.WINDOW_MS, flow["TimeoutSeconds"] * 1000)
        self.assertLess(
            limits["ScannerFunction"] * 1000 + timing.NOVA_MS + timing.REPORT_MS, timing.WINDOW_MS
        )
        self.assertLess(timing.NOVA_MS, limits["AdvisorFunction"] * 1000)
        self.assertEqual(timing.REPORT_MS, limits["ReporterFunction"] * 1000)
        self.assertLess(2 * timing.STORE_MS + timing.FINISH_MS, timing.REPORT_MS)
        self.assertTrue(all("Retry" not in state for state in flow["States"].values()))
        with patch("boto3.client") as create:
            api.client.__wrapped__()
            workflow = create.call_args.kwargs["config"]
            advisor.runtime.__wrapped__()
            nova = create.call_args.kwargs["config"]
            reporter.storage.__wrapped__()
            s3 = create.call_args.kwargs["config"]
        self.assertGreaterEqual(workflow.read_timeout, flow["TimeoutSeconds"] + 2)
        self.assertLess(workflow.connect_timeout + workflow.read_timeout, trigger)
        self.assertLess((nova.connect_timeout + nova.read_timeout) * 1000, timing.NOVA_MS)
        for conf in (workflow, nova, s3, history.STORAGE_CONFIG):
            self.assertEqual(conf.retries["total_max_attempts"], 1)

    @patch("api_trigger.app.client")
    def test_server_deadline_rejects_spoofing_and_uncertain_results(self, client):
        call = client.return_value.start_sync_execution
        event = {
            "routeKey": "POST /audit",
            "requestContext": AUTH,
            "body": json.dumps({"code": "fixture", "_deadline_ms": 999999}),
        }
        self.assertEqual(api.lambda_handler(event, context(29000))["statusCode"], 400)
        event["body"] = json.dumps({"code": "fixture"})
        self.assertEqual(api.lambda_handler(event, context(27000))["statusCode"], 503)
        call.assert_not_called()
        call.side_effect = [
            {"status": "TIMED_OUT", "cause": "private"},
            ReadTimeoutError(endpoint_url="private"),
        ]
        for i in (1, 2):
            response = api.lambda_handler(event, context(29000))
            self.assertEqual(response["statusCode"], 504)
            self.assertNotIn("private", response["body"])
            self.assertEqual(call.call_count, i)
            self.assertEqual(
                json.loads(call.call_args.kwargs["input"])["_deadline_ms"], 100000 + timing.WINDOW_MS
            )

    @patch("advisor.app.runtime")
    def test_invalid_or_insufficient_time_never_starts_inference(self, runtime):
        event = scan(SELF, "sam")
        for end in [None, False, "123000", 99999, 115999, 123001]:
            result = advisor.lambda_handler({**event, "_deadline_ms": end}, context(11000))
            self.assertEqual(result["_analysis"], "static")
        event["_deadline_ms"] = 123000
        self.assertEqual(advisor.lambda_handler(event, context(9999))["_analysis"], "static")
        runtime.assert_not_called()
        ctx = context(11000)
        ctx.get_remaining_time_in_millis.side_effect = [11000, 9900]
        self.assertEqual(advisor.lambda_handler(event, ctx)["_analysis"], "static")
        runtime.return_value.converse.assert_not_called()

    @patch("advisor.app.runtime")
    def test_nova_once_at_boundary_no_internal_fields_or_regrading(self, runtime):
        event = {**scan(SELF, "sam"), "_deadline_ms": 116000}
        call = runtime.return_value.converse
        call.return_value = model(overall_score=75, risk_level="MEDIUM")
        result = advisor.lambda_handler(event, context(10000))
        self.assertEqual((result["_analysis"], result["overall_score"]), ("nova", 75))
        self.assertNotIn("_deadline_ms", str(call.call_args))
        call.assert_called_once()
        call.side_effect = ReadTimeoutError(endpoint_url="private")
        with self.assertLogs(advisor.logger, level="WARNING") as logs:
            result = advisor.lambda_handler(event, context(10000))
        self.assertEqual(result["_analysis"], "static")
        self.assertNotIn("private", str(logs.output))
        self.assertEqual(call.call_count, 2)

    @patch("reporter.app.storage")
    @patch("history.table")
    def test_expired_or_delayed_work_never_starts_upload(self, table, storage):
        for deadline in [None, 100000, 104499, 150000]:
            with self.assertRaises(RuntimeError):
                reporter.lambda_handler({**example(), "_deadline_ms": deadline}, context(6000))
        storage.assert_not_called()
        table.assert_not_called()
        ctx = context(6000)
        ctx.get_remaining_time_in_millis.side_effect = [6000, 4400]
        with self.assertRaises(RuntimeError):
            reporter.lambda_handler({**example(), "_deadline_ms": 106000}, ctx)
        storage.return_value.put_object.assert_not_called()

    @patch("reporter.app.storage")
    @patch("history.table")
    def test_slow_upload_prevents_late_write_and_bounds_compensation(self, table, storage):
        s3 = storage.return_value
        for left in (2400, 1900):
            self.clock.return_value = 100000
            s3.reset_mock()
            s3.put_object.side_effect = lambda left=left, **kwargs: setattr(
                self.clock, "return_value", 106000 - left
            )
            with self.assertRaises(RuntimeError):
                reporter.lambda_handler({**example(), "_deadline_ms": 106000}, context(6000))
            s3.put_object.assert_called_once()
            table.return_value.put_item.assert_not_called()
            if left == 2400:
                s3.delete_object.assert_called_once_with(
                    Bucket="fixture", Key=s3.put_object.call_args.kwargs["Key"]
                )
            else:
                s3.delete_object.assert_not_called()

    @patch("reporter.app.storage")
    @patch("history.table")
    def test_unknown_commit_keeps_file_and_does_not_repeat(self, table, storage):
        db = table.return_value
        db.put_item.side_effect = ReadTimeoutError(endpoint_url="private")
        with self.assertRaises(RuntimeError):
            reporter.lambda_handler({**example(), "_deadline_ms": 106000}, context(6000))
        db.put_item.assert_called_once()
        self.assertNotIn("_deadline_ms", db.put_item.call_args.kwargs["Item"])
        storage.return_value.delete_object.assert_not_called()

    @patch("api_trigger.app.client")
    @patch("advisor.app.runtime")
    @patch("reporter.app.storage")
    @patch("history.table")
    def test_late_scan_preserves_static_report_under_real_contract(self, table, storage, runtime, client):
        from scanner import app as scanner

        storage.return_value.generate_presigned_url.return_value = "https://example.invalid/report"

        def execute(**kwargs):
            event = json.loads(kwargs["input"])
            findings = scanner.lambda_handler(event, context(6000))
            # El tiempo transcurrido incluye arranque y transiciones entre funciones.
            self.clock.return_value += 7100
            review = advisor.lambda_handler(findings, context(11000))
            report = reporter.lambda_handler(review, context(6000))
            return {"status": "SUCCEEDED", "output": json.dumps(report)}

        client.return_value.start_sync_execution.side_effect = execute
        event = {
            "routeKey": "POST /audit",
            "requestContext": AUTH,
            "body": json.dumps({"code": SELF, "iac_type": "sam"}),
        }
        response = api.lambda_handler(event, context(29000))
        self.assertEqual(response["statusCode"], 200)
        self.assertEqual(json.loads(response["body"])["audit_details"]["analysis"], "static")
        self.assertNotIn("_deadline_ms", response["body"])
        runtime.assert_not_called()
        storage.return_value.put_object.assert_called_once()
        table.return_value.put_item.assert_called_once()

    def test_consumption_and_acceptance_must_match_exactly_once(self):
        usage = [{"requestId": i, "input_tokens": 2, "output_tokens": 1} for i in "abc"]
        accepted = [{"requestId": i, "message": "Análisis IA completado"} for i in "cba"]
        self.assertTrue(confirmed_inferences(usage + accepted))
        for invalid in (
            usage[:-1],
            usage + [usage[0]],
            usage[:2] + [usage[0]],
            [*usage[:2], dict(usage[2], requestId="other")],
            [*usage[:2], dict(usage[2], output_tokens=0)],
        ):
            self.assertFalse(confirmed_inferences(invalid + accepted))
        self.assertFalse(confirmed_inferences(usage + accepted[:2]))
