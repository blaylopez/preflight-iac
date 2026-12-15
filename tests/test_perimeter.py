"""Ensayo sin red del adaptador de invitados, el contador compartido y el motor real."""

import hashlib
import io
import json
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from unittest.mock import Mock, patch

from botocore.exceptions import ClientError
from guest_policy import verify_foundation
from local_tools import ROOT
from security_policy import TaggedLoader

sys.path.insert(0, str(ROOT))
from guest_aws.admission import gate
from guest_aws.perimeter import entry, quota
from guest_aws.worker import engine


class SharedTable:
    """Simular dos lecturas simultáneas y una condición atómica por escritura."""

    def __init__(self):
        self.item = quota.initial_state()
        self.item["enabled"] = {"BOOL": True}
        self.lock = threading.Lock()
        self.readers = None

    def get_item(self, *, TableName, Key, ConsistentRead):
        if (TableName, Key, ConsistentRead) != ("daily-fixture", quota.KEY, True):
            raise RuntimeError
        with self.lock:
            result = deepcopy(self.item)
        if self.readers:
            self.readers.wait(timeout=5)
        return {"Item": result}

    def update_item(
        self,
        *,
        TableName,
        Key,
        UpdateExpression,
        ConditionExpression,
        ExpressionAttributeNames,
        ExpressionAttributeValues,
    ):
        if (TableName, Key) != ("daily-fixture", quota.KEY):
            raise RuntimeError
        v = ExpressionAttributeValues
        with self.lock:
            if ConditionExpression == "#rev = :ticket" and self.item["revision"] == v[":ticket"]:
                self.item["lease"] = v[":zero"]
                return
            if (
                ConditionExpression == "#enabled = :on AND #rev = :prior AND #lease <= :now"
                and self.item["enabled"] == v[":on"]
                and self.item["revision"] == v[":prior"]
                and int(self.item["lease"]["N"]) <= int(v[":now"]["N"])
            ):
                self.item.update(
                    record=v[":record"], revision=v[":ticket"], lease=v[":until"], expires=v[":expires"]
                )
                return
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")


class PerimeterTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "ARMED": "true",
                    "END_UTC": "2030-01-01T00:15:00",
                    "ENABLE_BEDROCK": "false",
                    "OAC_PRINCIPAL_ARN": "arn:aws:fixture:origin",
                    "DISTRIBUTION_ID": "D123",
                    "DAILY_TABLE": "daily-fixture",
                    "WORKER": "worker-fixture",
                },
                clear=True,
            )
        )
        self.now = gate.deadline() - 910
        self.clock = self.enterContext(patch("time.time", return_value=self.now))
        self.table = SharedTable()
        self.worker = Mock()
        self.worker.invoke.side_effect = lambda **args: {
            "StatusCode": 200,
            "Payload": io.BytesIO(b"[422,{}]"),
        }
        self.clients = self.enterContext(
            patch.object(
                gate,
                "client",
                side_effect={"dynamodb": self.table, "lambda": self.worker}.__getitem__,
            )
        )
        body = json.dumps({"iac_type": "sam", "code": "Resources:\n  File:\n    Type: AWS::S3::Bucket\n"})
        self.event = {
            "version": "2.0",
            "rawPath": "/guest/audit",
            "rawQueryString": "",
            "requestContext": {
                "http": {"method": "POST", "sourceIp": "192.0.2.40"},
                "authorizer": {"iam": {"userArn": os.environ["OAC_PRINCIPAL_ARN"]}},
            },
            "headers": {
                "content-type": "application/json",
                "x-preflight": "audit",
                "x-preflight-viewer": "192.0.2.1",
                "x-preflight-distribution": "D123",
                "x-preflight-digest": hashlib.sha256(body.encode()).hexdigest(),
            },
            "body": body,
            "isBase64Encoded": False,
        }

    def send(self):
        return entry.handler(self.event, None)["statusCode"]

    def test_real_analysis_no_envelope_or_network_in_worker(self):
        def run(**args):
            self.assertEqual(args["FunctionName"], "worker-fixture")
            payload = json.loads(args["Payload"])
            self.assertEqual(payload, self.event["body"])
            with patch.object(engine, "Path", return_value=ROOT / "backend"):
                report = engine.handler(payload, None)
            return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(report).encode())}

        self.worker.invoke.side_effect = run
        response = entry.handler(self.event, None)
        self.assertEqual(response["statusCode"], 200)
        self.assertEqual(response["headers"]["cache-control"], "no-store")
        data = json.loads(response["body"])
        self.assertEqual(data["audit_details"]["analysis"], "static")
        self.assertEqual(data["report_download_url"], "")
        for text in ("192.0.2.", "Resources", "fixture", "S3::Bucket", "audit_id"):
            self.assertNotIn(text, json.dumps(self.table.item))

    def test_no_ledger_or_worker_without_trust_and_valid_body(self):
        for env in (
            {"ARMED": "false"},
            {"ENABLE_BEDROCK": "true"},
            {"DISTRIBUTION_ID": "OTHER"},
            {"OAC_PRINCIPAL_ARN": "arn:aws:fixture:other"},
        ):
            with patch.dict(os.environ, env):
                self.assertEqual(self.send(), 403)
        for change in (
            {"body": "{}"},
            {"isBase64Encoded": True},
            {"rawPath": "/web/audits"},
            {"rawQueryString": "probe"},
            {"requestContext": {}},
            {"cookies": ["x"]},
        ):
            with patch.dict(self.event, change):
                self.assertEqual(self.send(), 403)
        for ip in ("", "invalid", "192.0.2.1,192.0.2.2", "fe80::1%eth0"):
            with patch.dict(self.event["headers"], {"x-preflight-viewer": ip}):
                self.assertEqual(self.send(), 403)
        with patch.dict(self.event, body="x" * 131073):
            self.assertEqual(self.send(), 413)
        for offset in (-1801, -20, 0):
            self.clock.return_value = gate.deadline() + offset
            self.assertEqual(self.send(), 403)
        self.clients.assert_not_called()

    def test_pinned_oac_requires_exact_identity_and_one_configuration(self):
        principal = "arn:aws:sts::000000000000:assumed-role/fixture/one"
        iam = self.event["requestContext"]["authorizer"]["iam"]
        iam["userArn"] = principal
        os.environ["OAC_IDENTITY_SHA256"] = hashlib.sha256(
            (principal.rsplit("/", 1)[0] + "|").encode()
        ).hexdigest()
        self.assertEqual(self.send(), 403)
        del os.environ["OAC_PRINCIPAL_ARN"]
        for wrong in (
            "",
            principal.replace("fixture", "fixture0"),
            principal.replace("000000000000", "000000000001"),
            principal + "/extra",
            "cloudfront.amazonaws.com",
            "*",
        ):
            with patch.dict(iam, userArn=wrong):
                self.assertEqual(self.send(), 403)
        self.clients.assert_not_called()
        iam["userArn"] = principal.replace("one", "two")
        self.assertEqual(self.send(), 422)

    def test_two_networks_share_one_proxy_but_not_the_minute_limit(self):
        for i in range(6):
            self.clock.return_value += 2
            self.event["headers"]["x-forwarded-for"] = f"192.0.2.{i}"
            self.assertEqual(self.send(), 422)
        self.clock.return_value += 2
        self.event["headers"]["x-preflight-viewer"] = "::ffff:192.0.2.1"
        self.assertEqual(self.send(), 429)
        for i in range(7):
            self.event["headers"]["x-preflight-viewer"] = f"2001:db8:1::{i}"
            self.clock.return_value += 1
            self.assertEqual(self.send(), 422 if i < 6 else 429)
        self.clock.return_value = self.now + 62
        self.event["headers"]["x-preflight-viewer"] = "192.0.2.1"
        self.assertEqual(self.send(), 422)

    def test_redeployment_and_midnight_cannot_restore_daily_balance(self):
        for i in range(100):
            self.clock.return_value = self.now + 2 * i
            self.event["headers"]["x-preflight-viewer"] = f"192.0.2.{i + 1}"
            self.assertEqual(self.send(), 422)
        with patch.dict(os.environ, END_UTC="2030-01-01T00:20:00", WORKER="replacement"):
            self.assertEqual(self.send(), 429)
        with patch.dict(os.environ, END_UTC="2030-01-02T00:15:00"):
            self.clock.return_value = self.now + 86399
            self.assertEqual(self.send(), 429)
            self.clock.return_value += 1
            self.assertEqual(self.send(), 422)
            self.assertEqual(self.send(), 429)
        self.assertEqual(self.worker.invoke.call_count, 101)

    def test_concurrent_readers_only_one_wins(self):
        self.table.readers = threading.Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.send(), range(2)))
        self.assertEqual(sorted(results), [422, 429])
        self.worker.invoke.assert_called_once()

    def test_burst_timeout_and_stale_release(self):
        self.assertEqual([self.send() for _ in range(3)], [422, 422, 429])
        self.clock.return_value += 1
        self.worker.invoke.side_effect = TimeoutError()
        self.assertEqual(self.send(), 503)
        stale = self.table.item["revision"]
        self.clock.return_value += 34
        self.assertEqual(self.send(), 429)
        self.clock.return_value += 1
        self.assertEqual(self.send(), 503)
        with self.assertRaises(ClientError):
            quota.release(self.table, "daily-fixture", stale)
        self.assertEqual(self.send(), 429)
        self.assertEqual(self.worker.invoke.call_count, 4)

    def test_expired_ledger_fails_closed_even_before_ttl_cleanup(self):
        self.assertEqual(self.send(), 422)
        self.clock.return_value += 25 * 3600
        with patch.dict(os.environ, END_UTC="2030-01-02T01:15:00"):
            self.assertEqual(self.send(), 403)
        self.worker.invoke.assert_called_once()

    def test_foundation_cannot_publish_or_forward_session(self):
        doc = TaggedLoader.read((ROOT / "guest_aws/perimeter/foundation.yaml").read_bytes())
        verify_foundation(doc)
        items = doc["Resources"]
        policy = items["Forward"]["Properties"]["OriginRequestPolicyConfig"]
        for obj, change in (
            (items, {"URL": {"Type": "AWS::Lambda::Url"}}),
            (items["Signing"]["Properties"]["OriginAccessControlConfig"], {"SigningBehavior": "never"}),
            (policy, {"CookiesConfig": {"CookieBehavior": "all"}}),
            (policy, {"HeadersConfig": {"HeaderBehavior": "allViewer"}}),
            (items["Daily"]["Properties"], {"OnDemandThroughput": {}}),
        ):
            with patch.dict(obj, change), self.assertRaises(RuntimeError):
                verify_foundation(doc)

    def test_scheduled_removal_of_enabled_never_reinitializes_the_row(self):
        del self.table.item["enabled"]
        self.assertEqual(self.send(), 403)
        self.assertEqual(self.table.item["revision"], {"N": "0"})
        self.worker.invoke.assert_not_called()

    def test_missing_or_conflicting_internal_digest_is_rejected(self):
        headers = self.event["headers"]
        with patch.dict(headers, {"x-amz-content-sha256": "f" * 64}):
            self.assertEqual(self.send(), 403)
        del headers["x-preflight-digest"]
        self.assertEqual(self.send(), 403)
        self.clients.assert_not_called()

    def test_switch_off_between_read_and_reservation(self):
        update = self.table.update_item

        def stop(**args):
            self.table.item["enabled"] = {"BOOL": False}
            return update(**args)

        with patch.object(self.table, "update_item", side_effect=stop):
            self.assertEqual(self.send(), 429)
        self.assertEqual(self.send(), 403)
        self.assertEqual(self.table.item["revision"], {"N": "0"})
        self.worker.invoke.assert_not_called()

    def test_storage_and_operator_fail_closed(self):
        with patch.object(self.table, "get_item", return_value={}):
            self.assertEqual(self.send(), 403)
        with patch.object(self.table, "update_item", side_effect=TimeoutError):
            self.assertEqual(self.send(), 503)
        with patch.dict(self.table.item, record={"S": "{}"}):
            self.assertEqual(self.send(), 503)
        self.table.item["enabled"] = {"BOOL": False}
        self.assertEqual(self.send(), 403)
        self.worker.invoke.assert_not_called()
