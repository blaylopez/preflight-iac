"""Regresiones de 3-A.1. No requieren credenciales ni inferencias."""

import json
import os
import unittest
from unittest.mock import Mock, patch

import yaml
from advisor import app as advisor
from advisor import prompts, sam
from release_qa import verify_workflow_role
from scanner.rules import TemplateLoader, resources, run_static_scan
from test_audit import SAM, SELF, TF, model, scan


class ConsistencyTests(unittest.TestCase):
    def test_proposal_is_independent_of_model(self):
        event = scan(SAM, "sam")
        with patch.dict(os.environ, ENABLE_BEDROCK="false"):
            local = advisor.lambda_handler(event, None)
        fixed = local["remediated_code"]
        self.assertTrue(fixed)
        self.assertEqual(run_static_scan(fixed, "sam"), [])

        def names(code):
            return {(typ, name) for typ, name, _ in resources(code, "sam")}

        self.assertEqual(names(SAM), names(fixed))
        self.assertEqual(sam.propose(scan(fixed, "sam")), "")
        self.assertIn("reglas locales", local["ai_summary"])
        self.assertEqual(len(local["static_findings"]), 4)
        with (
            patch.dict(os.environ, ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock"),
            patch("advisor.app.runtime") as client,
        ):
            for untrusted in ("", None, ["invalid"], SAM.replace("AdministratorAccess", "PowerUserAccess")):
                client.return_value.converse.return_value = model(remediated_code=untrusted)
                result = advisor.lambda_handler(event, None)
                self.assertEqual(result["remediated_code"], fixed)
                self.assertEqual(result["risk_level"], "CRITICAL")
                self.assertLessEqual(result["overall_score"], 34)
                self.assertEqual(result["static_findings"], event["static_findings"])
            self.assertEqual(client.return_value.converse.call_count, 4)

    def test_exact_change_set(self):
        original = yaml.safe_load(SAM)
        expected = original["Resources"]
        table = expected["OrdersTable"]["Properties"]
        table["BillingMode"] = "PAY_PER_REQUEST"
        del table["ProvisionedThroughput"]
        fn = expected["ProcessOrderFunction"]["Properties"]
        del fn["Policies"]
        fn["Architectures"] = ["arm64"]
        expected["ProcessOrderLogGroup"]["Properties"]["RetentionInDays"] = 7
        self.assertEqual(yaml.safe_load(sam.propose(scan(SAM, "sam"))), original)

    def test_skip_dynamic_and_unsupported_properties(self):
        code = (
            SAM.replace("ReadCapacityUnits: 50", "ReadCapacityUnits: !Ref ReadLimit")
            .replace("Runtime: python3.13", "Runtime: python3.13\n      Layers: [!Ref Layer]")
            .replace("- AdministratorAccess", "- !Ref Policy")
        )
        fixed = sam.propose(scan(code, "sam"))
        self.assertIn("!Ref", fixed)
        self.assertIn("ReadLimit", fixed)
        self.assertIn("PROVISIONED", fixed)
        self.assertNotIn("arm64", fixed)
        self.assertIn("Policies", fixed)
        self.assertIn("RetentionInDays", fixed)
        for raw in (
            SAM.replace(
                "      AttributeDefinitions:", "      GlobalSecondaryIndexes: []\n      AttributeDefinitions:"
            ),
            SAM + "\n  Scaling:\n    Type: AWS::ApplicationAutoScaling::ScalableTarget\n",
        ):
            self.assertIn("ProvisionedThroughput", sam.propose(scan(raw, "sam")))

    def test_sensitive_and_ambiguous_inputs_fail_closed(self):
        event = scan(SAM, "sam")
        for code in (SAM + "\npassword: PREFLIGHT_REDACTED", "invalid", json.dumps(yaml.safe_load(SAM))):
            self.assertEqual(sam.propose({**event, "code": code}), "")
        self.assertEqual(sam.propose({**event, "iac_type": "cloudformation"}), "")
        self.assertEqual(sam.propose({**event, "static_findings": []}), "")

    def test_no_grade_override_or_identity_hint(self):
        event = scan(SELF, "sam")
        instructions = prompts.instructions(event)
        self.assertNotRegex(instructions, r"\b(?:80|85)\b|PreFlight|hackat[oó]n")
        data = json.loads(prompts.messages(event)[0]["content"][0]["text"])
        self.assertEqual(data["plantilla"], event["code"])
        self.assertNotIn("overall_score", data)
        baseline = advisor.static_result([])
        for score, level in [(31, "CRITICAL"), (65, "MEDIUM"), (81, "LOW"), (93, "LOW"), (100, "LOW")]:
            report = advisor.normalize(model(overall_score=score, risk_level=level), event, baseline)
            self.assertEqual((report["overall_score"], report["risk_level"]), (score, level))
        self.assertEqual(
            advisor.normalize(model(overall_score=99, risk_level="MEDIUM"), event, baseline)["overall_score"],
            79,
        )

    def test_self_review_gates_are_independent_of_pillar_average(self):
        event = scan(SELF, "sam")
        baseline = advisor.static_result(event["static_findings"])
        self.assertEqual(baseline["risk_level"], "LOW")
        pillars = dict(zip(advisor.PILLARS, (80, 70, 85, 75, 80), strict=True))
        for raw, risk, effective in [
            (75, "MEDIUM", 75), (85, "MEDIUM", 79), (84, "LOW", 84), (85, "LOW", 85)
        ]:
            with self.subTest(raw=raw, risk=risk):
                result = advisor.normalize(
                    model(overall_score=raw, risk_level=risk, pillar_scores=pillars), event, baseline
                )
                self.assertEqual(result["overall_score"], effective)
                self.assertEqual(result["pillar_scores"], pillars)

    def test_evidence_uses_actions_not_sid_and_keeps_unknowns(self):
        facts = prompts.wildcard_evidence(SELF)
        self.assertEqual(len(facts), 1)
        self.assertTrue(facts[0]["solo_acciones_de_entrega_logs"])
        self.assertTrue(facts[0]["con_condicion"])
        for action in ("iam:PassRole", "logs:*", "*"):
            edited = SELF.replace("logs:CreateLogDelivery", '"' + action + '"')
            self.assertFalse(prompts.wildcard_evidence(edited)[0]["solo_acciones_de_entrega_logs"])
        self.assertEqual(prompts.wildcard_evidence(SAM), [])
        self.assertIsNone(prompts.wildcard_evidence("Resources: {broken"))

    def test_cost_assumptions_match_report_and_apply_to_all_templates(self):
        with patch.dict(os.environ, AWS_REGION="eu-west-1"):
            for code in (SAM, SELF):
                event = scan(code, "sam")
                data = json.loads(prompts.messages(event)[0]["content"][0]["text"])
                scenario = data["escenario_de_costos"]
                self.assertIn("eu-west-1", scenario)
                self.assertIn("100 solicitudes", scenario)
                result = advisor.normalize(model(), event, advisor.static_result(event["static_findings"]))
                self.assertIn(scenario, result["ai_summary"])
                self.assertEqual(result["estimated_monthly_cost_usd"]["optimized"], 30)

    def test_deployment_guards(self):
        self.assertLessEqual(len(SELF), 12000)
        self.assertFalse(scan(SELF, "sam")["static_findings"])
        doc = TemplateLoader.read(SELF)
        self.assertEqual(doc["Parameters"]["EnableBedrock"]["Default"], "false")
        self.assertEqual(doc["Parameters"]["WorkflowLogLevel"]["Default"], "ERROR")
        resources_map = doc["Resources"]
        self.assertLessEqual(len(SELF.replace("\n", "\r\n")), 12000)
        for name in ("ReportsBucket", "AuditHistoryTable"):
            for policy in ("DeletionPolicy", "UpdateReplacePolicy"):
                self.assertEqual(resources_map[name][policy], "Delete")
        for name in ("Scanner", "Advisor", "Reporter", "ApiTrigger"):
            scope = resources_map[name + "LogScope"]["Properties"]["PolicyDocument"]["Statement"]
            self.assertEqual(scope, [{"Effect": "Deny", "Action": "logs:*", "NotResource": "!GetAtt"}])
            self.assertIn(f"NotResource: !GetAtt {name}LogGroup.Arn", SELF)
        statements = resources_map["AdvisorFunction"]["Properties"]["Policies"][0]["Statement"]
        self.assertEqual(len(statements), 2)
        for stmt in statements:
            self.assertEqual(stmt["Effect"], ["UseBedrock", "Allow", "Deny"])
            self.assertEqual(stmt["Action"], "bedrock:InvokeModel")
        self.assertIn("bedrock:InferenceProfileArn", statements[1]["Condition"]["StringEquals"])
        logging = resources_map["AuditStateMachine"]["Properties"]["Logging"]
        self.assertFalse(logging["IncludeExecutionData"])
        self.assertIn("aws:RequestedRegion: !Ref AWS::Region", SELF)

    def test_processed_policy_rejects_wildcards_and_unrelated_actions(self):
        workflow = TemplateLoader.read(SELF)["Resources"]["AuditStateMachine"]["Properties"]
        self.assertNotIn("LambdaInvokePolicy", SELF)
        role = {"Policies": [{"PolicyDocument": workflow["Policies"][0]}]}
        invoke, delivery = role["Policies"][0]["PolicyDocument"]["Statement"]
        invoke["Resource"] = [
            {"Fn::GetAtt": [fn, "Arn"]} for fn in ("ScannerFunction", "AdvisorFunction", "ReporterFunction")
        ]
        delivery["Condition"]["StringEquals"]["aws:RequestedRegion"] = {"Ref": "AWS::Region"}
        session = Mock()
        session.client.return_value.get_template.return_value = {
            "TemplateBody": {"Resources": {"AuditStateMachineRole": {"Properties": role}}}
        }
        verify_workflow_role(session, "fixture")
        for statement, changes in (
            (invoke, {"Resource": ["*"]}),
            (delivery, {"Action": ["logs:*"]}),
            (delivery, {"Condition": {}}),
        ):
            with patch.dict(statement, changes), self.assertRaises(RuntimeError):
                verify_workflow_role(session, "fixture")

    @patch.dict(os.environ, ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock")
    @patch("advisor.app.runtime")
    def test_zero_output_retains_local_fix_and_reports_no_estimate(self, runtime):
        event = scan(TF)
        self.assertTrue(prompts.review_only(event))
        call = runtime.return_value.converse
        call.return_value = {
            "usage": {"inputTokens": 1247, "outputTokens": 0},
            "stopReason": "untrusted_reason",
            "output": {"message": {"content": []}},
        }
        with self.assertLogs(advisor.logger, level="INFO") as log:
            result = advisor.lambda_handler(event, None)
        self.assertEqual(call.call_count, 1)
        self.assertNotIn("untrusted_reason", str(log.output))
        self.assertTrue(result["ai_summary"].startswith("Solo análisis estático"))
        self.assertIn("Sin estimación", result["ai_summary"])
        self.assertIn("Secrets Manager", result["ai_summary"])
        self.assertIn("manage_master_user_password = true", result["remediated_code"])
        self.assertEqual(len(run_static_scan(result["remediated_code"])), 8)
        self.assertEqual(result["static_findings"], event["static_findings"])
        self.assertEqual(result["risk_level"], "CRITICAL")
        self.assertEqual(result["estimated_monthly_cost_usd"]["potential_savings"], 0)
