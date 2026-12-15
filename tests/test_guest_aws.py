"""Ensayo sin red. Las llamadas a los SDK se sustituyen antes de cargar una plantilla."""

import io
import json
import os
import sys
import unittest
from copy import deepcopy
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError
from local_tools import ROOT
from security_policy import TaggedLoader
from guest_policy import verify_guest

sys.path.insert(0, str(ROOT))
from guest_aws.admission import gate
from guest_aws.worker import engine

SELF = (ROOT / "template.yaml").read_text("utf8")


class Ledger:
    """Doble del registro único. Los datos se copian para simular lectores independientes."""

    def __init__(self):
        self.item = None

    def get_item(self, **args):
        if not args["ConsistentRead"]:
            raise RuntimeError
        return {"Item": deepcopy(self.item)}

    def put_item(self, **args):
        values = args.get("ExpressionAttributeValues", {})
        if self.item is None:
            ok = args["ConditionExpression"] == "attribute_not_exists(#id)"
        else:
            ok = (
                args["ConditionExpression"] == "#used = :prior AND #lease <= :now AND #end = :end"
                and values.get(":prior") == self.item["used"]
                and values.get(":end") == self.item["expires"]
                and float(self.item["lease"]["N"]) <= float(values[":now"]["N"])
            )
        if not ok:
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "PutItem")
        self.item = deepcopy(args["Item"])

    def update_item(self, **args):
        values = args["ExpressionAttributeValues"]
        if args["ConditionExpression"] != "#used = :ticket" or values[":ticket"] != self.item["used"]:
            raise RuntimeError
        self.item["lease"] = values[":zero"]


class GuestTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(
                os.environ,
                ARMED="true",
                END_UTC="2030-01-01T00:30:00",
                API_ID="demo",
                TABLE="quota",
                WORKER="worker",
                ENABLE_BEDROCK="false",
            )
        )
        self.end = gate.deadline()
        self.clock = self.enterContext(patch("time.time", return_value=self.end - 1800))
        self.db = Ledger()
        self.worker = Mock()
        self.worker.invoke.return_value = {"StatusCode": 200, "Payload": io.BytesIO(b"[422,{}]")}
        self.clients = self.enterContext(
            patch.object(gate, "client", side_effect={"dynamodb": self.db, "lambda": self.worker}.__getitem__)
        )
        self.event = {
            "version": "2.0",
            "requestContext": {
                "apiId": "demo",
                "stage": "demo",
                "routeKey": "POST /guest/audit",
                "authorizer": {"iam": {"userArn": "signed"}},
                "http": {"method": "POST", "sourceIp": "192.0.2.1"},
            },
            "headers": {"content-type": "application/json"},
            "isBase64Encoded": False,
            "body": json.dumps({"iac_type": "sam", "code": SELF}),
        }

    def status(self):
        return gate.handler(self.event, None)["statusCode"]

    def test_real_engine_only_receives_body_and_never_calls_sdk(self):
        def invoke(**args):
            self.assertEqual(args["InvocationType"], "RequestResponse")
            self.assertEqual(args["FunctionName"], "worker")
            raw = json.loads(args["Payload"])
            self.assertEqual(raw, self.event["body"])
            with patch.object(engine, "Path", return_value=ROOT / "backend") as layer:
                response = engine.handler(raw, None)
                layer.assert_called_once_with("/opt/python")
            return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(response).encode())}

        self.worker.invoke.side_effect = invoke
        with patch("boto3.client", side_effect=RuntimeError) as sdk:
            response = gate.handler(self.event, None)
            sdk.assert_not_called()
        self.assertEqual(response["statusCode"], 200)
        report = json.loads(response["body"])
        self.assertEqual(report["audit_details"]["analysis"], "static")
        self.assertEqual(report["report_download_url"], "")
        self.assertEqual(response["headers"]["cache-control"], "no-store")
        self.assertEqual(set(self.db.item), {"id", "expires", "lease", "salt", "used", "recent"})
        self.assertNotIn("192.0.2.1", json.dumps(self.db.item))
        self.assertNotIn("Resources", json.dumps(self.db.item))

    def test_fails_closed_before_and_after_window_and_when_disabled(self):
        for t in [self.end - 1801, self.end - 8, self.end, self.end + 1]:
            self.clock.return_value = t
            self.assertEqual(self.status(), 403)
            self.assertEqual(engine.handler(self.event["body"], None), (403, {}))
        self.clock.return_value = self.end - 1800
        with patch.dict(os.environ, ARMED="false"):
            self.assertEqual(self.status(), 403)
            self.assertEqual(engine.handler(self.event["body"], None), (403, {}))
        with patch.dict(os.environ, ENABLE_BEDROCK="true"):
            self.assertEqual(engine.handler(self.event["body"], None), (403, {}))
        self.clients.assert_not_called()

    def test_wrong_gateway_identity_route_and_headers(self):
        context = self.event["requestContext"]
        for update in (
            {"apiId": "another"},
            {"authorizer": {}},
            {"routeKey": "GET /audits"},
            {"stage": "prod"},
        ):
            with patch.dict(context, update):
                self.assertEqual(self.status(), 403)
        for update in ({"cookies": ["session"]}, {"rawQueryString": "test"}, {"isBase64Encoded": True}):
            with patch.dict(self.event, update):
                self.assertEqual(self.status(), 403)
        self.clients.assert_not_called()

    def test_live_sliding_window_cannot_be_bypassed_with_forwarded_headers(self):
        self.event["body"] = "x" * (gate.MAX_BYTES + 1)
        for i in range(6):
            self.event["headers"]["x-forwarded-for"] = f"192.0.2.{i}"
            self.assertEqual(self.status(), 413)
        self.event["requestContext"]["http"]["sourceIp"] = "::ffff:192.0.2.1"
        self.clock.return_value += 59.9
        self.assertEqual(self.status(), 429)
        self.clock.return_value += 0.1
        self.assertEqual(self.status(), 413)
        self.worker.invoke.assert_not_called()

    def test_total_includes_invalid_inputs_across_origins(self):
        self.event["body"] = ""
        for i in range(99):
            self.event["requestContext"]["http"]["sourceIp"] = f"192.0.2.{i + 1}"
            self.assertEqual(self.status(), 400)
        stale = self.db.get_item(ConsistentRead=True)
        self.assertEqual(self.status(), 400)
        with patch.object(self.db, "get_item", return_value=stale):
            self.assertEqual(self.status(), 429)
        self.clock.return_value += 61
        self.assertEqual(self.status(), 429)
        self.assertEqual(self.db.item["used"]["N"], "100")
        self.worker.invoke.assert_not_called()

    def test_stale_reads_lose_concurrent_reservation(self):
        stale = self.db.get_item(ConsistentRead=True)
        for i in (1, 2):
            self.event["body"] = ""
            self.assertEqual(self.status(), 400)
            with patch.object(self.db, "get_item", return_value=stale):
                self.assertEqual(self.status(), 429)
            self.assertEqual(self.db.item["used"]["N"], str(i))
            stale = self.db.get_item(ConsistentRead=True)

    def test_timeout_keeps_lease_and_never_retries_or_exposes_error(self):
        self.worker.invoke.side_effect = TimeoutError("internal detail")
        response = gate.handler(self.event, None)
        self.assertEqual((response["statusCode"], response["body"]), (503, "{}"))
        self.assertEqual(self.status(), 429)
        self.worker.invoke.assert_called_once()
        self.clock.return_value += 36
        self.assertEqual(self.status(), 503)
        self.assertEqual(self.db.item["used"]["N"], "2")

    def test_no_compute_on_storage_failure(self):
        for op in ("get_item", "put_item"):
            with patch.object(self.db, op, side_effect=RuntimeError):
                self.assertEqual(self.status(), 503)
        self.worker.invoke.assert_not_called()

    def test_mutations_exposing_api_network_role_or_schedule_are_blocked(self):
        data = TaggedLoader.read((ROOT / "guest_aws/template.yaml").read_bytes())
        verify_guest(data)
        for resource, field, value in [
            ("Route", "AuthorizationType", "NONE"),
            ("Stage", "AutoDeploy", False),
            ("Network", "EnableDnsSupport", True),
            ("Subnet", "AvailabilityZone", "unreviewed"),
            ("WorkerRole", "ManagedPolicyArns", ["extra"]),
            ("Worker", "Environment", {}),
            ("Gate", "Events", {}),
            ("Stop", "Target", {}),
            ("StopRole", "Policies", []),
            ("Quota", "TimeToLiveSpecification", {}),
            ("Closed", "SecurityGroupEgress", []),
            ("GateRole", "Policies", []),
        ]:
            with self.subTest(resource=resource):
                changed = deepcopy(data)
                changed["Resources"][resource]["Properties"][field] = value
                with self.assertRaises(RuntimeError):
                    verify_guest(changed)
