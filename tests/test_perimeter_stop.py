"""Simulación de retirada. Sin clientes de red ni credenciales."""

import json
import unittest
from copy import deepcopy

from perimeter_stop import GuestOrigin, next_step


class StopTests(unittest.TestCase):
    def setUp(self):
        self.origin = GuestOrigin(
            "arn:aws:cloudfront::000000000000:distribution/E123",
            "arn:aws:lambda:us-east-1:000000000000:function:preflight-iac-guest-fixture-Admission-test",
            "OAC123",
            "https://fixture.lambda-url.us-east-1.on.aws/",
        )
        self.config = {
            "Enabled": True,
            "Origins": {
                "Items": [
                    {
                        "DomainName": "fixture.lambda-url.us-east-1.on.aws",
                        "Id": "guest",
                        "OriginAccessControlId": "OAC123",
                    }
                ]
            },
            "CacheBehaviors": {"Items": [{"PathPattern": "/guest/audit", "TargetOriginId": "guest"}]},
        }
        self.dist = {
            "ETag": "edge-1",
            "Distribution": {
                "ARN": self.origin.distribution_arn,
                "Id": "E123",
                "Status": "Deployed",
                "DistributionConfig": self.config,
            },
        }
        self.url = {
            "AuthType": "AWS_IAM",
            "FunctionArn": self.origin.function_arn,
            "FunctionUrl": self.origin.url,
        }
        self.grants = [
            {
                "Sid": sid,
                "Effect": "Allow",
                "Principal": {"Service": "cloudfront.amazonaws.com"},
                "Action": "lambda:" + action,
                "Resource": self.origin.function_arn,
                "Condition": {"ArnLike": {"AWS:SourceArn": self.origin.distribution_arn}, **rule},
            }
            for sid, action, rule in (
                ("execute", "InvokeFunction", {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}}),
                ("url", "InvokeFunctionUrl", {"StringEquals": {"lambda:FunctionUrlAuthType": "AWS_IAM"}}),
            )
        ]

    def plan(self, concurrency=0, revision="policy-1"):
        policy = (
            {"RevisionId": revision, "Policy": json.dumps({"Statement": self.grants})}
            if self.grants
            else None
        )
        return next_step(
            self.origin, distribution=self.dist, url=self.url, policy=policy, concurrency=concurrency
        )

    def test_one_change_at_a_time_wait_for_observed_state(self):
        original = deepcopy(self.dist)
        self.assertEqual(
            self.plan(None),
            (
                "put_function_concurrency",
                {"FunctionName": self.origin.function_arn, "ReservedConcurrentExecutions": 0},
            ),
        )
        self.assertEqual(
            self.plan(),
            (
                "update_distribution",
                {"Id": "E123", "IfMatch": "edge-1", "DistributionConfig": {**self.config, "Enabled": False}},
            ),
        )
        self.assertEqual(original, self.dist)
        self.config["Enabled"] = False
        self.dist["Distribution"]["Status"] = "InProgress"
        for sid, revision in (("url", "policy-1"), ("execute", "policy-2")):
            self.assertEqual(
                self.plan(revision=revision),
                (
                    "remove_permission",
                    {"FunctionName": self.origin.function_arn, "StatementId": sid, "RevisionId": revision},
                ),
            )
            self.grants.pop()
        self.assertEqual(
            self.plan(), ("delete_function_url_config", {"FunctionName": self.origin.function_arn})
        )
        self.url = None
        self.assertEqual(self.plan(), ("wait_for_propagation", {}))
        self.dist["Distribution"]["Status"] = "Deployed"
        self.assertEqual(self.plan(), ("verify_inaccessible", {}))

    def test_never_propose_changes_against_unverified_targets(self):
        for obj, key, value in (
            (self.dist, "ETag", ""),
            (self.dist["Distribution"], "Id", "another"),
            (self.url, "FunctionArn", "private"),
            (self.url, "AuthType", "NONE"),
            (self.config["Origins"]["Items"][0], "OriginAccessControlId", "other"),
            (self.config["CacheBehaviors"]["Items"][0], "PathPattern", "/*"),
            (self.grants[0], "Principal", "*"),
            (self.grants[1]["Condition"]["ArnLike"], "AWS:SourceArn", "*"),
            (self.grants[0]["Condition"], "Bool", {}),
        ):
            prior = obj[key]
            obj[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                self.plan()
            obj[key] = prior
        with self.assertRaises(RuntimeError):
            self.plan(revision="")
