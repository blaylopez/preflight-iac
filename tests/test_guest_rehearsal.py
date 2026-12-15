"""Validar las barreras de retirada y la separación del ensayo sin abrir conexiones."""

import unittest
from unittest.mock import Mock, patch

import guest_rehearsal as run


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        self.name = "preflight-iac-guest-0123456789ab"
        self.cf = Mock()
        self.state = {
            "StackId": "fixture",
            "StackName": self.name,
            "StackStatus": "CREATE_COMPLETE",
        }
        self.state["Tags"] = [{"Key": "Purpose", "Value": "GuestRehearsal"}]
        self.cf.describe_stacks.return_value = {"Stacks": [self.state]}

    def test_never_delete_private_or_unrelated_stack(self):
        for name, stack in [
            ("preflight-iac-private-01234567", "fixture"),
            (self.name, "another"),
        ]:
            self.state["StackName"] = name
            with self.assertRaises(RuntimeError):
                run.remove(self.cf, stack, name)
        self.cf.delete_stack.assert_not_called()

    def test_guard_requires_guest_tag(self):
        del self.state["Tags"]
        with self.assertRaises(RuntimeError):
            run.remove(self.cf, "fixture", self.name)
        self.cf.delete_stack.assert_not_called()

    @patch("guest_rehearsal.remove")
    @patch("guest_rehearsal.secrets.token_hex", return_value="owned")
    def test_ambiguous_creation_needs_matching_request(self, _token, remove):
        self.cf.create_stack.side_effect = TimeoutError
        for request_id in ("other", "owned"):
            event = {"StackId": "fixture", "StackName": self.name, "ClientRequestToken": request_id}
            self.cf.describe_stack_events.return_value = {"StackEvents": [event]}
            with self.assertRaises(TimeoutError), run.ExitStack() as cleanup:
                run.launch(self.cf, cleanup, self.name)
            if request_id == "other":
                remove.assert_not_called()
            else:
                remove.assert_called_once_with(self.cf, "fixture", self.name)

    def test_verify_schedule_target_and_capacity_before_requests(self):
        ids = {k: k for k in ("Stop", "Timers", "StopRole", "Gateway", "Quota")}
        session = Mock()
        client = session.client.return_value
        target = {
            "Arn": "arn:aws:scheduler:::aws-sdk:apigatewayv2:deleteStage",
            "RoleArn": "role/StopRole",
            "Input": '{"ApiId":"Gateway","StageName":"demo"}',
        }
        schedule = {
            "Target": target,
            "State": "ENABLED",
            "FlexibleTimeWindow": {"Mode": "OFF"},
            "ScheduleExpression": "at(1970-01-01T00:00:00)",
            "ScheduleExpressionTimezone": "UTC",
        }
        limits = {"MaxReadRequestUnits": 5, "MaxWriteRequestUnits": 20}
        client.get_schedule.return_value = schedule
        client.describe_table.return_value = {"Table": {"OnDemandThroughput": limits, "TableArn": "table"}}
        self.assertEqual(run.verify_limits(session, ids, 0)[1], "table")
        for obj, key, bad in (
            (target, "Input", '{"ApiId":"private","StageName":"demo"}'),
            (target, "RoleArn", "role/other"),
            (schedule, "State", "DISABLED"),
            (schedule, "ScheduleExpressionTimezone", "America/Guatemala"),
            (limits, "MaxWriteRequestUnits", 21),
        ):
            with self.subTest(key=key), patch.dict(obj, {key: bad}), self.assertRaises(RuntimeError):
                run.verify_limits(session, ids, 0)

    def test_incomplete_removal_cannot_pass(self):
        self.state["StackStatus"] = "DELETE_COMPLETE"
        self.cf.list_stack_resources.return_value = {
            "StackResourceSummaries": [{"ResourceStatus": "DELETE_SKIPPED"}]
        }
        with self.assertRaises(RuntimeError):
            run.remove(self.cf, "fixture", self.name)
        self.cf.delete_stack.assert_not_called()

    def test_wait_until_own_stack_is_gone(self):
        self.cf.describe_stacks.side_effect = [
            {"Stacks": [dict(self.state, StackStatus=state)]}
            for state in ("CREATE_COMPLETE", "DELETE_IN_PROGRESS", "DELETE_COMPLETE")
        ]
        self.cf.list_stack_resources.return_value = {
            "StackResourceSummaries": [{"ResourceStatus": "DELETE_COMPLETE"}]
        }
        with patch.object(run.time, "sleep") as wait:
            run.remove(self.cf, "fixture", self.name)
        wait.assert_called_once()
        self.cf.delete_stack.assert_called_once_with(StackName="fixture")

    @patch("guest_rehearsal.boto3.Session")
    def test_no_deploy_without_opt_in_and_budget(self, session):
        with (
            patch.object(run.sys, "argv", ["guest_rehearsal.py"]),
            patch("sys.stderr"),
            self.assertRaises(SystemExit),
        ):
            run.main()
        session.assert_not_called()
        session.return_value.region_name = "us-east-1"
        with patch.dict(run.os.environ, clear=True), self.assertRaises(RuntimeError):
            run.rehearse(run.Path("."))
        session.return_value.client.assert_not_called()
