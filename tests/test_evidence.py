"""Referencias auditables sin llamadas a AWS. La evidencia nunca determina la nota."""

import json
import os
import unittest
from unittest.mock import patch

from advisor import app
from advisor.evidence import MAX_ROWS, source_index
from reporter import app as reporter
from scanner.rules import RULES, run_static_scan
from test_audit import SAM, SELF, TF, model, scan


def index(code):
    return source_index({"code": code, "iac_type": "cloudformation"})


class EvidenceTests(unittest.TestCase):
    @patch.dict(os.environ, ENABLE_BEDROCK="false", AWS_REGION="us-east-1")
    def test_details_match_scanner_and_sanitized_index(self):
        for code, kind in ((TF, "terraform"), (SAM, "sam"), (SELF, "sam")):
            event = scan(code, kind)
            review = app.lambda_handler(event, None)
            review["_source_index"] = dict(sorted(review["_source_index"].items()))
            data = reporter.audit_details(review)
            self.assertEqual(data["analysis"], "static")
            self.assertEqual(data["controls"], {key: rule[2] for key, rule in RULES.items()})
            self.assertEqual(data["prices"], review["_price_reference"])
            self.assertTrue(all(row["servicio"] for row in data["prices"]["partidas"]))
            rows = {s["id"]: f"L{s['line']} {s['resource']} {s['detail']}" for s in data["sources"]}
            self.assertEqual(list(rows.items()), list(source_index(event).items()))
            self.assertFalse(any(s["cited"] for s in data["sources"]))
            self.assertNotIn("EXAMPLE_ONLY", json.dumps(data))
            if review["remediated_code"]:
                remaining = sorted(f["rule_id"] for f in run_static_scan(review["remediated_code"], kind))
                self.assertEqual(data["proposal"], {"origin": "rules", "remaining": remaining})
            else:
                self.assertIsNone(data["proposal"])

    @patch.dict(os.environ, ENABLE_BEDROCK="false", AWS_REGION="unsupported")
    def test_truncation_and_missing_prices_are_explicit(self):
        resources = {f"Log{i}": {"Type": "AWS::Logs::LogGroup"} for i in range(MAX_ROWS + 1)}
        event = scan(json.dumps({"Resources": resources}), "cloudformation")
        details = reporter.audit_details(app.lambda_handler(event, None))
        self.assertEqual(len(details["sources"]), MAX_ROWS)
        self.assertTrue(details["truncated"])
        self.assertIsNone(details["prices"])
        self.assertIn(f"Índice truncado a las primeras {MAX_ROWS} entradas.", reporter.source_notes(details))

    def test_unknown_citation_is_reported_even_when_index_is_empty(self):
        with patch.dict(os.environ, ENABLE_BEDROCK="false"):
            review = app.lambda_handler(scan(TF), None)
        details = reporter.audit_details({**review, "_analysis": "nova", "ai_summary": "Revisar E9."})
        self.assertEqual(details["sources"], [])
        self.assertIn("referencias fuera del índice", " ".join(reporter.source_notes(details)))

    @patch.dict(os.environ, ENABLE_BEDROCK="false", AWS_REGION="us-east-1")
    @patch("reporter.app.persist")
    def test_unexpected_price_field_never_reaches_storage(self, persist):
        event = app.lambda_handler(scan(SAM, "sam"), None)
        event["_price_reference"]["partidas"][0]["owner"] = "PRIVATE_INPUT"
        with self.assertRaises(RuntimeError):
            reporter.lambda_handler({**event, "owner": "demo"}, None)
        persist.assert_not_called()

    @patch.dict(os.environ, ENABLE_BEDROCK="false", AWS_REGION="us-east-1")
    def test_markdown_tracks_actual_proposal_and_prices(self):
        for code, kind, before, after in (
            (TF, "terraform", 9, 8),
            (SAM, "sam", 4, 0),
            (SELF, "sam", 0, None),
        ):
            review = app.lambda_handler(scan(code, kind), None)
            details = reporter.audit_details(review)
            report = reporter.markdown({**review, "audit_id": "test", "timestamp": "UTC"}, details)
            self.assertIn(f"Original · {before} de {len(RULES)} controles activados.", report)
            for key, title in details["controls"].items():
                self.assertEqual(report.count(f"| {key} | {title} |"), 1)
            for row in details["prices"]["partidas"]:
                self.assertIn(f"| {row['servicio']} | {row['concepto']} | {row['sku']} |", report)
            self.assertNotIn("EXAMPLE_ONLY", report)
            if after is None:
                self.assertNotIn("## Propuesta de corrección", report)
                self.assertNotIn(" Propuesta |", report)
                continue
            self.assertIn(f"reglas locales. Controles activos de {before} a {after}.", report)
            self.assertEqual(report.count("| Persiste |"), after)
            self.assertIn("La puntuación corresponde al original.", report)
            if after:
                self.assertIn("Persisten " + ", ".join(details["proposal"]["remaining"]), report)
            else:
                self.assertIn("Sin activaciones en el segundo escaneo.", report)

    @patch.dict(os.environ, ENABLE_BEDROCK="false")
    @patch("reporter.app.persist")
    def test_inconsistent_proposals_are_rejected_before_storage(self, persist):
        review = app.lambda_handler(scan(TF), None)
        old = [f["rule_id"] for f in review["static_findings"]]
        for invalid in (
            None,
            {"origin": "rules", "remaining": old},
            {"origin": "rules", "remaining": ["FIN-004"]},
        ):
            with self.assertRaises(RuntimeError):
                reporter.lambda_handler({**review, "owner": "test", "_proposal": invalid}, None)
        persist.assert_not_called()

    def test_line_numbers_follow_source_not_resource_names(self):
        for offset in ("", "# comentario\r\n\r\n"):
            code = offset + SELF.replace("ScannerLogGroup", "OtherLogGroup")
            rows = index(code)
            self.assertNotIn("...", rows)
            evidence = "\n".join(rows.values())
            self.assertIn("OtherLogGroup RetentionInDays=7", evidence)
            self.assertEqual(evidence.count("RetentionInDays=7"), 5)
            self.assertEqual(evidence.count("Deny logs:* NotResource"), 4)
            self.assertIn('Resource="*" + Condition', evidence)
            self.assertIn("lambda:InvokeFunction Resource(3)", evidence)
            for row in rows.values():
                line = int(row.split()[0][1:])
                actual = code.splitlines()[line - 1]
                if "RetentionInDays" in row:
                    self.assertIn("RetentionInDays: 7", actual)
                if "lambda:InvokeFunction" in row:
                    self.assertIn("InvokeAuditFunctions", actual)
            for private in ("arn:", "AWS::AccountId", "LogGroupName", "reports/", "AllowedOrigin"):
                self.assertNotIn(private, evidence)

    def test_condition_literals_are_not_interpreted_as_effective_permissions(self):
        entries = index(SELF)
        self.assertIn("Deny s3:* Resource(2) + Condition.Bool.aws:SecureTransport=false", entries["E3"])
        self.assertIn("Fn::If(Allow, Deny)", entries["E5"])
        changed = SELF.replace("!If [UseBedrock, Allow, Deny]", "{Fn::If: [Flag, Deny, !Ref Mode]}")
        changed = changed.replace('aws:SecureTransport: "false"', 'aws:SecureTransport: "true"')
        entries = index(changed)
        self.assertIn("SecureTransport=true", entries["E3"])
        self.assertIn("Fn::If(Deny, indeterminado)", entries["E5"])

    def test_missing_disabled_dynamic_and_conditional_values(self):
        code = """Resources:
  A: {Type: 'AWS::Logs::LogGroup'}
  B: {Type: 'AWS::Logs::LogGroup', Properties: {RetentionInDays: !Ref Days}}
  C: {Type: 'AWS::DynamoDB::Table', Properties: {TimeToLiveSpecification: {Enabled: false}}}
  D: {Type: 'AWS::DynamoDB::Table', Properties: {TimeToLiveSpecification: {Ref: Params}}}
  E:
    Type: AWS::S3::Bucket
    Properties:
      LifecycleConfiguration:
        Rules:
          - {Status: Disabled, ExpirationInDays: 7}
          - {Status: Enabled, ExpirationInDays: !If [HasDays, 7, 14]}
          - {Status: Enabled, ExpirationDate: 2030-01-01}
  F: {Type: 'AWS::Logs::LogGroup', Properties: !If [Create, {}, {}]}
"""
        values = "\n".join(index(code).values())
        self.assertIn("A RetentionInDays=ausente", values)
        self.assertIn("B RetentionInDays=indeterminado", values)
        self.assertIn("C TimeToLiveSpecification.Enabled=false", values)
        self.assertIn("D TimeToLiveSpecification.Enabled=indeterminado", values)
        self.assertIn("[0] Status=Disabled ExpirationInDays=7", values)
        self.assertIn("[1] Status=Enabled ExpirationInDays=indeterminado", values)
        self.assertIn("[2] Status=Enabled ExpirationInDays=ausente", values)
        self.assertNotIn("F RetentionInDays", values)

    def test_citations_observed_in_private_review_are_locators_only(self):
        entries = index(SELF)
        matches, unknown = reporter.cited_entries("(E3). (E12, E17-E20). (E5, E6).", entries)
        self.assertEqual(matches, ["E3", "E5", "E6", "E12", "E17", "E18", "E19", "E20"])
        self.assertFalse(unknown)
        for bad in ["E4-E2", "E1-E999", "E" + "9" * 1000]:
            self.assertEqual(reporter.cited_entries(bad, entries), ([], True))

    def test_untrusted_names_and_irrelevant_fields(self):
        statement = {"Action": "do not copy", "Resource": "hidden", "Effect": "Deny", "Sid": "arbitrary"}
        resource = {
            "Type": "AWS::IAM::RolePolicy",
            "Metadata": {"Statement": {"Action": "*", "Effect": "Allow"}},
            "Properties": {"PolicyDocument": {"Statement": statement}},
        }
        code = json.dumps({"Resources": {"[link](private)": resource}})
        self.assertEqual(
            index(code), {"E1": "L1 (identificador omitido) Statement Deny Action(1) Resource(1)"}
        )
        self.assertEqual(index("Resources: {broken"), {})
        self.assertEqual(source_index(scan(TF)), {})
        large = {"Resources": {f"Group{i}": {"Type": "AWS::Logs::LogGroup"} for i in range(MAX_ROWS + 1)}}
        rows = index(json.dumps(large))
        self.assertEqual(len(rows), MAX_ROWS + 1)
        self.assertEqual(rows["..."], "Índice truncado")

    @patch.dict(os.environ, ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock")
    @patch("advisor.app.runtime")
    @patch("reporter.app.storage")
    @patch("reporter.app.history.save")
    def test_untrusted_citations_never_change_grade_or_public_contract(self, save, storage, runtime):
        event = {**scan(SELF, "sam"), "owner": "a" * 64}
        storage.return_value.generate_presigned_url.return_value = "private"
        call = runtime.return_value.converse
        call.return_value = model(overall_score=75, risk_level="MEDIUM", ai_summary="Revisar [E1] y [E999].")
        review = app.lambda_handler(event, None)
        call.assert_called_once()
        data = json.loads(call.call_args.kwargs["messages"][0]["content"][0]["text"])
        self.assertEqual(data["indice_parcial"], review["_source_index"])
        self.assertEqual(data["plantilla"], SELF)
        self.assertNotIn("overall_score", data)
        self.assertNotIn("filename", data)
        with patch.dict(os.environ, REPORTS_BUCKET="test"):
            result = reporter.lambda_handler(review, None)
        self.assertEqual(result["overall_score"], 75)
        self.assertEqual(result["risk_level"], "MEDIUM")
        details = result["audit_details"]
        self.assertEqual(details["analysis"], "nova")
        self.assertEqual([s["id"] for s in details["sources"] if s["cited"]], ["E1"])
        self.assertTrue(details["unknown_citations"])
        self.assertNotIn("audit_details", save.call_args.args[2])
        self.assertNotIn("_source_index", result)
        self.assertNotIn("_source_index", save.call_args.args[2])
        report = storage.return_value.put_object.call_args.kwargs["Body"].decode()
        self.assertIn("presentes en el índice: E1.", report)
        self.assertIn("referencias fuera del índice", report)
        self.assertIn("Revisar [E1] y [E999].", report)
        self.assertNotIn("arn:", report)

    @patch.dict(os.environ, ENABLE_BEDROCK="false")
    @patch("advisor.app.runtime")
    def test_no_inference_and_no_citations(self, runtime):
        review = app.lambda_handler(scan(SAM, "sam"), None)
        runtime.assert_not_called()
        rows = review["_source_index"]
        self.assertEqual(rows, index(SAM))
        notes = "\n".join(reporter.source_notes(reporter.audit_details(review)))
        self.assertIn("RetentionInDays=ausente", notes)
        self.assertNotIn("Nova", notes)
        notes = "\n".join(
            reporter.source_notes(
                reporter.audit_details({**review, "_analysis": "nova", "ai_summary": "Revisar permisos."})
            )
        )
        self.assertIn("no cita entradas reconocidas", notes)
