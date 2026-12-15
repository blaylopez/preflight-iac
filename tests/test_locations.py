"""Líneas del documento auditado, sin invocar servicios remotos."""

import json
import unittest

from test_audit import SAM, SELF, TF, advisor, reporter, scan


def positions(code, kind="terraform"):
    return [(f["rule_id"], f["line_number"]) for f in scan(code, kind)["static_findings"]]


class LocationTests(unittest.TestCase):
    def test_samples_and_redaction(self):
        expected = [
            ("SEC-001", 16),
            ("SEC-002", 42),
            ("SEC-003", 28),
            ("SEC-004", 7),
            ("SEC-005", 5),
            ("SEC-006", 43),
            ("FIN-001", 32),
            ("FIN-002", 40),
            ("REL-001", 45),
        ]
        self.assertEqual(positions(TF), expected)
        self.assertEqual(positions("\r\n" + TF.replace("\n", "\r\n")), [(key, n + 1) for key, n in expected])
        self.assertEqual(
            positions(SAM, "sam"),
            [
                ("SEC-001", 27),
                ("FIN-003", 9),
                ("FIN-004", 29),
                ("PERF-001", 20),
            ],
        )
        self.assertEqual(positions(SELF, "sam"), [])

    def test_grouped_rule_uses_first_matching_resource_block_and_list_item(self):
        code = """resource "aws_security_group" "first" {}
# cidr_blocks = ["0.0.0.0/0"]
resource "aws_security_group" "second" {
  ingress { cidr_blocks = ["10.0.0.0/8"] }
  ingress {
    cidr_blocks = [
      "10.0.0.0/8",
      "0.0.0.0/0"
    ]
  }
}
resource "aws_security_group" "third" {
  ingress { ipv6_cidr_blocks = ["::/0"] }
}"""
        self.assertEqual(positions(code), [("SEC-003", 8)])
        self.assertIn("second", scan(code)["static_findings"][0]["evidence"])
        dynamic = code.replace(
            '      "10.0.0.0/8",', "      var.private ? var.allowed : var.other, # expresión"
        )
        self.assertEqual(positions(dynamic), [("SEC-003", 8)])

    def test_nested_policy_and_globals(self):
        code = """Globals:
  Function:
    Architectures: [x86_64]
    Timeout: 10
Resources:
  Worker:
    Type: AWS::Serverless::Function
    Properties:
      Role: !Ref Role
      Policies:
        - Statement:
            - Effect: Deny
              Action: '*'
            - Effect: Allow
              Action:
                - s3:GetObject
                - 's3:*'
"""
        self.assertEqual(positions(code, "sam"), [("SEC-001", 17), ("PERF-001", 3)])
        override = code.replace("      Role:", "      Architectures: [arm64]\n      Role:")
        self.assertEqual(positions(override, "sam"), [("SEC-001", 18)])

    def test_json_shared_line_missing_property_and_nested_field(self):
        resource = {
            "Type": "AWS::S3::Bucket",
            "Properties": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": False}},
        }
        doc = {"Resources": {"Bucket": resource}}
        self.assertEqual(positions(json.dumps(doc), "cloudformation"), [("SEC-004", 1), ("SEC-005", 1)])
        self.assertEqual(
            positions(json.dumps(doc, indent=2), "cloudformation"), [("SEC-004", 7), ("SEC-005", 3)]
        )

    def test_report_references_original_without_copying_sensitive_line(self):
        event = scan(TF)
        data = {
            **event,
            **advisor.static_result(event["static_findings"]),
            "timestamp": "UTC",
            "audit_id": "sample",
        }
        details = reporter.audit_details({**data, "_analysis": "static", "_proposal": None})
        report = reporter.markdown(data, details)
        self.assertIn("Línea 42 de la entrada original.", report)
        self.assertNotIn("EXAMPLE_ONLY", report)
        for f in data["static_findings"]:
            f.pop("line_number")
        self.assertNotIn("de la entrada original.", reporter.markdown(data, details))
