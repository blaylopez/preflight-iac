"""Límites de la limpieza. No se consulta AWS."""

import unittest
from unittest.mock import Mock

from preview_aws import clean_late_logs


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.name = "preflight-iac-qa-0123456789"
        self.stack = "test-stack"
        self.group = "/aws/lambda/" + self.name + "-ReporterFunction-example"
        self.cf = Mock()
        self.logs = Mock()
        self.state = {"StackName": self.name, "StackStatus": "DELETE_COMPLETE", "StackId": self.stack}
        self.cf.describe_stacks.return_value = {"Stacks": [self.state]}
        self.cf.list_stack_resources.return_value = {
            "StackResourceSummaries": [
                {
                    "PhysicalResourceId": self.group,
                    "ResourceType": "AWS::Logs::LogGroup",
                    "ResourceStatus": "DELETE_COMPLETE",
                }
            ]
        }

    def test_only_exact_deleted_group(self):
        self.logs.describe_log_groups.side_effect = [
            {"logGroups": [{"logGroupName": self.group}]},
            {"logGroups": []},
        ]
        clean_late_logs(self.cf, self.logs, self.stack, self.name)
        self.logs.delete_log_group.assert_called_once_with(logGroupName=self.group)

    def test_never_delete_by_prefix(self):
        self.logs.describe_log_groups.return_value = {
            "logGroups": [{"logGroupName": self.group + "-different"}]
        }
        with self.assertRaises(RuntimeError):
            clean_late_logs(self.cf, self.logs, self.stack, self.name)
        self.logs.delete_log_group.assert_not_called()

    def test_never_delete_active(self):
        self.state["StackStatus"] = "CREATE_COMPLETE"
        with self.assertRaises(RuntimeError):
            clean_late_logs(self.cf, self.logs, self.stack, self.name)
        self.logs.delete_log_group.assert_not_called()
