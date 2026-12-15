"""Pruebas sin credenciales, llamadas a AWS ni inferencias."""

import json
import os
import unittest
from decimal import Decimal
from unittest.mock import Mock, patch

import pricing
from advisor import app, prompts
from check_rates import verify
from release_qa import verify_free_plan
from reporter.app import audit_details, markdown
from test_audit import SAM, SELF, TF, model, scan


@patch.dict(os.environ, AWS_REGION=pricing.REGION)
class PricingTests(unittest.TestCase):
    def test_reference_and_totals(self):
        for code, kind, expected in [
            (SAM, "sam", "28.475111"),
            (SELF, "sam", "0.010190"),
            (TF, "terraform", "552.610765"),
        ]:
            ref = pricing.reference(scan(code, kind))
            self.assertEqual(ref["subtotal_usd"], expected)
            total = sum(Decimal(line["cantidad"]) * Decimal(line["tarifa_usd"]) for line in ref["partidas"])
            self.assertEqual(f"{total:.6f}", expected)
            self.assertNotIn("EXAMPLE_ONLY", json.dumps(ref))
        self.assertEqual(pricing.inference_cost(13692, 3031), Decimal("0.00154896"))

    def test_unknown_regions_dynamic_capacity_and_unrelated_shapes(self):
        with patch.dict(os.environ, AWS_REGION="eu-west-1"):
            self.assertIsNone(pricing.reference(scan(SELF, "sam")))
        code = SAM.replace("ReadCapacityUnits: 50", "ReadCapacityUnits: !Ref ReadUnits")
        lines = pricing.reference(scan(code, "sam"))["partidas"]
        self.assertNotIn("ReadCapacityUnit-Hrs", {line["concepto"] for line in lines})
        self.assertNotIn(
            "postgres_m5_2xl",
            pricing._units(
                [
                    (
                        "aws_db_instance",
                        "db",
                        {"engine": "mysql", "instance_class": "db.m5.2xlarge", "multi_az": False},
                    )
                ]
            )[0],
        )
        self.assertIsNone(pricing.reference(scan('resource "aws_nat_gateway" "dynamic" { count = 0 }')))
        self.assertIsNone(pricing.reference({"iac_type": "sam", "code": "invalid"}))

    def test_retention_counts_are_neutral_and_read_from_input(self):
        data = prompts.lifecycle_evidence(SELF)
        self.assertEqual(data["RetentionInDays"], {"recursos": 5, "con_propiedad": 5})
        self.assertEqual(data["TimeToLiveSpecification"]["con_propiedad"], 1)
        self.assertEqual(data["LifecycleConfiguration"]["con_propiedad"], 1)
        self.assertEqual(prompts.lifecycle_evidence(SAM)["RetentionInDays"]["con_propiedad"], 0)

    @patch.dict(os.environ, ENABLE_BEDROCK="true", BEDROCK_MODEL_ID="mock")
    @patch("advisor.app.runtime")
    def test_model_disagreement_is_preserved(self, runtime):
        call = runtime.return_value.converse
        call.return_value = model(
            overall_score=65,
            risk_level="MEDIUM",
            estimated_monthly_cost_usd={"current": 150, "optimized": 120},
        )
        event = scan(SELF, "sam")
        result = app.lambda_handler(event, None)
        self.assertEqual(call.call_count, 1)
        self.assertEqual(result["overall_score"], 65)
        self.assertEqual(result["estimated_monthly_cost_usd"]["optimized"], 120)
        data = json.loads(call.call_args.kwargs["messages"][0]["content"][0]["text"])
        self.assertNotIn("overall_score", data)
        self.assertEqual(data["referencia_aws_price_list"]["subtotal_usd"], "0.010190")
        self.assertEqual(data["plantilla"], event["code"])
        report = markdown({**result, "timestamp": "now", "audit_id": "demo"}, audit_details(result))
        self.assertIn("150.00 | 120.00", report)
        self.assertIn("Subtotal parcial USD 0.010190", report)
        self.assertIn("No incluye créditos", report)

    @patch.dict(os.environ, ENABLE_BEDROCK="false")
    @patch("advisor.app.runtime")
    def test_offline_reference_is_not_inference(self, runtime):
        result = app.lambda_handler(scan(TF), None)
        runtime.assert_not_called()
        self.assertTrue(result["ai_summary"].startswith("Solo análisis estático"))
        self.assertIn("552.610765", result["ai_summary"])
        self.assertEqual(result["estimated_monthly_cost_usd"]["potential_savings"], 0)

    def test_missing_or_drifted_rate_blocks_validation(self):
        client = Mock()
        row = pricing.RATES["input"]
        dimension = {"beginRange": "0", "unit": row["unit"], "pricePerUnit": {"USD": "3"}}
        product = {"terms": {"OnDemand": {"term": {"priceDimensions": {"dim": dimension}}}}}
        for rows in ([], [json.dumps(product)]):
            client.get_paginator.return_value.paginate.return_value = [{"PriceList": rows}]
            with self.assertRaises(ValueError):
                verify(client, row)


class PlanTests(unittest.TestCase):
    def test_inactive_plan_empty_credit_or_exhausted_budget_stops_qa(self):
        session = Mock()
        client = session.client.return_value
        client.get_caller_identity.return_value = {"Account": "fixture"}
        plan = {
            "accountPlanType": "FREE",
            "accountPlanStatus": "ACTIVE",
            "accountPlanRemainingCredits": {"amount": 10},
        }
        client.get_account_plan_state.return_value = plan
        spend = {"Amount": "0.01", "Unit": "USD"}
        client.describe_budget.return_value = {
            "Budget": {
                "TimeUnit": "MONTHLY",
                "CostTypes": {"IncludeCredit": False},
                "BudgetLimit": {"Amount": "1", "Unit": "USD"},
                "CalculatedSpend": {"ActualSpend": spend},
            }
        }
        notice = {
            "NotificationType": "ACTUAL",
            "NotificationState": "OK",
            "ThresholdType": "ABSOLUTE_VALUE",
            "ComparisonOperator": "GREATER_THAN",
            "Threshold": 1,
        }
        client.describe_notifications_for_budget.return_value = {"Notifications": [notice]}
        verify_free_plan(session, "fixture")
        for obj, change in (
            (plan, {"accountPlanType": "PAID"}),
            (plan, {"accountPlanStatus": "EXPIRED"}),
            (plan["accountPlanRemainingCredits"], {"amount": 0}),
            (spend, {"Amount": "1"}),
            (notice, {"NotificationState": "ALARM"}),
        ):
            with patch.dict(obj, change), self.assertRaises(RuntimeError):
                verify_free_plan(session, "fixture")
