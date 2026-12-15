"""Ensayo local del contrato de acceso temporal y del control de consumo."""

import hashlib
import json
import os
import sys
import unittest
from unittest.mock import Mock, patch

import restricted_aws as runner

from local_tools import ROOT
from restricted_stack import NO_CACHE, build

sys.path.insert(0, str(ROOT))
from guest_aws.perimeter import edge_stop, witness


class TrialTests(unittest.TestCase):
    def setUp(self):
        archives = {
            k: {"S3Bucket": "fixture", "S3Key": k + ".zip", "S3ObjectVersion": "v"}
            for k in ("Rules", "Admission", "Worker")
        }
        self.resources = build(ROOT, 1900000000, "1" * 64, "us-east-1a", archives)["Resources"]
        self.props = {k: v.get("Properties", {}) for k, v in self.resources.items()}

    def test_private_origins_and_viewer_everywhere(self):
        p = self.props
        config = p["Edge"]["DistributionConfig"]
        self.assertEqual(p["Endpoint"]["AuthType"], "AWS_IAM")
        self.assertTrue(all(p["Site"]["PublicAccessBlockConfiguration"].values()))
        self.assertNotIn("Logging", config)
        self.assertEqual(len(config["CacheBehaviors"]), 1)
        for path in [config["DefaultCacheBehavior"], *config["CacheBehaviors"]]:
            self.assertEqual(path["ViewerProtocolPolicy"], "https-only")
            self.assertEqual(path["CachePolicyId"], NO_CACHE)
            self.assertEqual(
                path["FunctionAssociations"],
                [{"EventType": "viewer-request", "FunctionARN": {"Fn::GetAtt": ["Viewer", "FunctionARN"]}}],
            )
        self.assertEqual(config["Origins"][1]["ConnectionAttempts"], 1)
        self.assertIn("connect-src 'self';", str(p["Headers"]))
        response = p["Headers"]["ResponseHeadersPolicyConfig"]
        self.assertEqual(
            {x["Header"] for x in response["CustomHeadersConfig"]["Items"]},
            {"Cache-Control", "Permissions-Policy", "Cross-Origin-Resource-Policy"},
        )
        self.assertEqual(response["SecurityHeadersConfig"]["FrameOptions"]["FrameOption"], "DENY")
        self.assertTrue(all(x["Override"] for x in response["SecurityHeadersConfig"].values()))
        self.assertIn("1" * 64, p["Viewer"]["FunctionCode"])
        self.assertNotIn("__CLOSE__", p["Viewer"]["FunctionCode"])
        self.assertNotIn("__END_EPOCH__", p["Viewer"]["FunctionCode"])
        for key in ("AccessUrl", "Access"):
            self.assertEqual(p[key]["Principal"], "cloudfront.amazonaws.com")
            self.assertTrue(p[key]["SourceArn"]["Fn::Sub"].endswith("distribution/${Edge}"))
        self.assertIs(p["Access"]["InvokedViaFunctionUrl"], True)
        self.assertEqual(p["AccessUrl"]["FunctionUrlAuthType"], "AWS_IAM")
        self.assertNotIn("x-preflight-trial", str(p["Forward"]).lower())

    def test_two_cuts_no_automatic_reopening(self):
        p = self.props
        self.assertEqual(p["Traffic"]["MetricName"], "Requests")
        self.assertEqual(p["Alarm"]["MetricName"], "Invocations")
        self.assertEqual(p["Traffic"]["AlarmActions"], [{"Fn::GetAtt": ["EdgeStop", "Arn"]}])
        for key in ("Traffic", "Alarm"):
            self.assertNotIn("OKActions", p[key])
        self.assertNotIn("Policies", p["ClientRole"])
        self.assertEqual(p["Admission"]["Environment"]["Variables"]["ARMED"], "false")
        self.assertEqual(p["Admission"]["Handler"], "guest_aws.perimeter.witness.handler")
        self.assertFalse(any("bedrock:" in str(r).lower() for r in self.resources.values()))

    def test_disable_only_matching_alarm_and_distribution(self):
        event = {"source": "aws.cloudwatch", "alarmArn": "alarm", "alarmData": {"state": {"value": "ALARM"}}}
        env = {"ALARM_ARN": "alarm", "EDGE": "E123", "EDGE_ARN": "edge", "STACK": "fixture"}
        with patch.dict(os.environ, env), patch.object(edge_stop.boto3, "client") as client:
            self.assertFalse(edge_stop.handler({**event, "alarmArn": "other"}, None))
            client.assert_not_called()
            cdn = client.return_value
            cfg = {"Enabled": True, "Comment": "fixture"}
            state = {"ARN": "other", "DistributionConfig": cfg}
            cdn.get_distribution.return_value = {"Distribution": state, "ETag": "rev"}
            self.assertFalse(edge_stop.handler(event, None))
            cdn.update_distribution.assert_not_called()
            state["ARN"] = "edge"
            self.assertTrue(edge_stop.handler(event, None))
            cfg["Enabled"] = False
            edge_stop.handler(event, None)
            cdn.update_distribution.assert_called_once_with(Id="E123", IfMatch="rev", DistributionConfig=cfg)

    def test_distinct_identity_from_remote_client_never_arms(self):
        session = Mock()
        origin = Mock(url="https://fixture.lambda-url.us-east-1.on.aws/")
        evidence = {
            "identity": "a" * 64,
            "distribution": "E123",
            "session": "c" * 64,
            "iam": True,
            "kind": "role",
            "digest": True,
        }
        replies = [(403, b"{}")] * 3 + [(200, json.dumps(evidence).encode())]
        with (
            patch.object(runner, "fetch", side_effect=replies),
            patch.object(runner, "client", return_value={**evidence, "identity": "b" * 64}),
            patch("builtins.print"),
            self.assertRaisesRegex(RuntimeError, "Identidad OAC"),
        ):
            runner.activate(session, {"Edge": "E123"}, origin, "fixture.cloudfront.net", "trial")
        session.client.return_value.update_function_configuration.assert_not_called()
        session.client.return_value.put_item.assert_not_called()

    def test_operator_requires_explicit_scope_before_aws(self):
        with (
            patch.object(runner.boto3, "Session") as sdk,
            patch.object(sys, "argv", ["probe", "--deploy"]),
            patch("sys.stderr"),
            self.assertRaises(SystemExit),
        ):
            runner.main()
        sdk.assert_not_called()

    def test_sts_session_rotation_does_not_trust_role_replacement(self):
        def key(role_id, session):
            arn = "arn:aws:sts::000000000000:assumed-role/fixture/" + session
            iam = {"userArn": arn, "userId": role_id + ":" + session}
            return witness.principal({"requestContext": {"authorizer": {"iam": iam}}})

        role = "AROA" + "A" * 17
        self.assertEqual(key(role, "one"), key(role, "two"))
        self.assertNotEqual(key(role, "one"), key(role + "B", "one"))
        with self.assertRaises(ValueError):
            key(role, "*")

    def test_witness_does_not_publish_identity_or_body(self):
        arn = "arn:aws:sts::000000000000:assumed-role/fixture/trial"
        event = {"requestContext": {"authorizer": {"iam": {"userArn": arn}}}, "body": "{}", "headers": {}}
        with patch.dict(os.environ, ARMED="false"):
            body = witness.handler(event, None)["body"]
            self.assertNotIn(arn, body)
            self.assertEqual(
                json.loads(body)["identity"],
                hashlib.sha256((arn.rsplit("/", 1)[0] + "|").encode()).hexdigest(),
            )
            self.assertEqual(witness.handler({**event, "body": "private"}, None)["statusCode"], 403)
        with patch.dict(os.environ, ARMED="true"):
            self.assertEqual(witness.handler(event, None)["statusCode"], 403)
