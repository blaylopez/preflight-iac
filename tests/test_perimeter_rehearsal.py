"""Regresiones locales del ensayo sin distribución y del corte económico."""

import io
import json
import os
import sys
import unittest
import zipfile
from copy import deepcopy
from unittest.mock import Mock, patch

from local_tools import ROOT
import perimeter_rehearsal as rehearsal
import perimeter_stack as stack
from perimeter_cost import estimate, website

sys.path.insert(0, str(ROOT))
from guest_aws.perimeter import circuit


class ExposureTests(unittest.TestCase):
    def test_rejections_are_not_free_or_counted_as_audits(self):
        before = estimate(edge=10000)
        throttled = estimate(throttled=10000)
        denied = estimate(denied=10000)
        self.assertEqual(sum(estimate().values()), 0)
        self.assertTrue(0 < sum(before.values()) < sum(throttled.values()) < sum(denied.values()))
        self.assertEqual(before["Motor"] + throttled["Motor"] + denied["Motor"], 0)
        self.assertEqual(throttled["Admisión"] + throttled["DynamoDB"], 0)
        self.assertGreater(denied["DynamoDB"], 0)
        self.assertGreater(estimate(admitted=1)["Motor"], 0)

    def test_static_assets_are_uploaded_once_and_read_per_visit(self):
        assets = [ROOT / "frontend/index.html"]
        upload, once, twice = [website(assets, count) for count in (0, 1, 2)]
        self.assertGreater(upload["Web S3"], 0)
        for key in once:
            self.assertGreater(once[key], upload[key])
            self.assertEqual(twice[key] - upload[key], (once[key] - upload[key]) * 2)
        for bad in (-1, True, 0.5):
            with self.assertRaises(ValueError):
                website(assets, bad)

    def test_scenario_bounds(self):
        for params in (
            {"admitted": 101},
            {"edge": -1},
            {"denied_ms": 0},
            {"payload_kib": 129},
            {"denied": True},
        ):
            with self.assertRaises(ValueError):
                estimate(**params)


class PrivateProbeTests(unittest.TestCase):
    def setUp(self):
        self.code = {"S3Bucket": "fixture", "S3Key": "code.zip", "S3ObjectVersion": "fixture"}
        self.doc = stack.template(ROOT, 1900000000, self.code)
        self.r = self.doc["Resources"]
        self.props = {k: v.get("Properties", {}) for k, v in self.r.items()}

    def test_never_publish_or_create_a_listener(self):
        self.assertEqual(
            {r["Type"] for r in self.r.values()},
            {
                "AWS::DynamoDB::Table",
                "AWS::CloudFront::OriginAccessControl",
                "AWS::CloudFront::OriginRequestPolicy",
                "AWS::CloudFront::Function",
                "AWS::IAM::Role",
                "AWS::Lambda::Function",
                "AWS::Lambda::Permission",
                "AWS::CloudWatch::Alarm",
                "AWS::Scheduler::ScheduleGroup",
                "AWS::Scheduler::Schedule",
            },
        )
        self.assertEqual(len(self.r), 15)
        self.assertIs(self.props["Viewer"]["AutoPublish"], False)
        self.assertNotIn("__END_EPOCH__", self.props["Viewer"]["FunctionCode"])
        self.assertEqual(self.props["Permit"]["Principal"], "lambda.alarms.cloudwatch.amazonaws.com")
        self.assertEqual(self.props["Permit"]["FunctionName"], stack.get("Breaker"))
        self.assertEqual(self.props["Permit"]["SourceAccount"], {"Ref": "AWS::AccountId"})
        self.assertNotIn("bedrock:", json.dumps(self.doc).lower())
        for key in ("Breaker", "Admission", "Sink"):
            self.assertEqual(self.props[key]["Environment"]["Variables"]["ENABLE_BEDROCK"], "false")
        self.assertEqual(self.props["Admission"]["Code"], self.code)
        self.assertNotIn("Policies", self.props["SinkRole"])
        self.assertFalse(any("ManagedPolicyArns" in p for p in self.props.values()))

    def test_package_is_deterministic_and_only_contains_the_adapter(self):
        data = stack.package(ROOT)
        self.assertEqual(data, stack.package(ROOT))
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            self.assertEqual(
                set(bundle.namelist()),
                {
                    "guest_aws/admission/gate.py",
                    "guest_aws/perimeter/entry.py",
                    "guest_aws/perimeter/quota.py",
                },
            )
            for path in bundle.namelist():
                self.assertNotIn(b"\r\n", bundle.read(path))
                self.assertEqual(bundle.read(path), (ROOT / path).read_text("utf8").encode("utf8"))

    def test_alarm_cannot_change_another_function(self):
        alarm = self.props["Alarm"]
        self.assertEqual(alarm["Dimensions"], [{"Name": "FunctionName", "Value": {"Ref": "Admission"}}])
        self.assertEqual(
            (alarm["Namespace"], alarm["MetricName"], alarm["Statistic"]),
            ("AWS/Lambda", "Invocations", "Sum"),
        )
        self.assertEqual((alarm["Period"], alarm["Threshold"], alarm["EvaluationPeriods"]), (300, 12, 1))
        self.assertEqual(alarm["AlarmActions"], [stack.get("Breaker")])
        self.assertNotIn("OKActions", alarm)
        grants = self.props["BreakerRole"]["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertEqual(
            grants,
            [
                {
                    "Action": "lambda:PutFunctionConcurrency",
                    "Effect": "Allow",
                    "Resource": stack.get("Admission"),
                }
            ],
        )
        self.assertEqual(
            self.props["Breaker"]["Environment"]["Variables"]["ALARM_ARN"], self.props["Permit"]["SourceArn"]
        )

    @patch("guest_aws.perimeter.circuit.boto3.client")
    def test_breaker_only_shuts_down_the_expected_target(self, sdk):
        event = {"alarmArn": "alarm", "source": "aws.cloudwatch", "alarmData": {"state": {"value": "ALARM"}}}
        with patch.dict(os.environ, ALARM_ARN="alarm", ADMISSION_ARN="target"):
            for delta in (
                {"source": "other"},
                {"alarmArn": "other"},
                {"alarmData": {"state": {"value": "OK"}}},
            ):
                self.assertFalse(circuit.handler({**event, **delta}, None))
            sdk.assert_not_called()
            self.assertTrue(circuit.handler({**event, "FunctionName": "other"}, None))
            sdk.return_value.put_function_concurrency.assert_called_once_with(
                FunctionName="target", ReservedConcurrentExecutions=0
            )

    def test_reject_additional_live_permissions(self):
        iam = Mock()
        roles = {k: k for k in ("SinkRole", "AdmissionRole", "BreakerRole", "StopRole")}
        iam.list_attached_role_policies.return_value = {"AttachedPolicies": []}
        iam.list_role_policies.side_effect = lambda RoleName: {
            "PolicyNames": [] if RoleName == "SinkRole" else ["GuestProbe"]
        }

        def read(RoleName, PolicyName):
            doc = deepcopy(self.props[RoleName]["Policies"][0]["PolicyDocument"])
            for item in doc["Statement"]:
                item["Resource"] = item["Resource"]["Fn::GetAtt"][0]
            return {"PolicyDocument": doc}

        iam.get_role_policy.side_effect = read
        functions = {"Sink": "Sink", "Admission": "Admission"}
        rehearsal.verify_roles(iam, roles, "Daily", functions)
        with self.assertRaises(RuntimeError):
            rehearsal.verify_roles(iam, roles, "Other", functions)
        iam.list_attached_role_policies.return_value = {"AttachedPolicies": [{"PolicyName": "extra"}]}
        with self.assertRaises(RuntimeError):
            rehearsal.verify_roles(iam, roles, "Daily", functions)

    def test_deadline_only_disables_the_exact_ledger(self):
        target = self.props["Stop"]["Target"]
        self.assertEqual(target["RoleArn"], stack.get("StopRole"))
        action = json.loads(target["Input"]["Fn::Sub"])
        self.assertEqual(action["TableName"], "${Daily}")
        self.assertEqual(action["Key"], {"id": {"S": "daily"}})
        self.assertEqual(action["UpdateExpression"], "REMOVE #on")
        self.assertEqual(action["ExpressionAttributeNames"], {"#on": "enabled"})
        grants = self.props["StopRole"]["Policies"][0]["PolicyDocument"]["Statement"]
        self.assertEqual(len(grants), 1)
        self.assertEqual(grants[0]["Action"], "dynamodb:UpdateItem")
        self.assertEqual(grants[0]["Resource"], stack.get("Daily"))
        self.assertEqual(
            grants[0]["Condition"], {"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["daily"]}}
        )

    @patch("perimeter_rehearsal.boto3.Session")
    def test_opt_in_and_budget_required(self, session):
        with patch.object(sys, "argv", ["probe"]), patch("sys.stderr"), self.assertRaises(SystemExit):
            rehearsal.main()
        with (
            patch.object(sys, "argv", ["probe", "--deploy"]),
            patch.dict(os.environ, clear=True),
            self.assertRaises(RuntimeError),
        ):
            rehearsal.main()
        session.assert_not_called()
