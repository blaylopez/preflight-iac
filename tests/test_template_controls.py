"""Comprobar el alcance de las observaciones de 3-C.1 sobre la plantilla fuente."""

import unittest

from security_policy import TaggedLoader, verify_template
from test_audit import SELF


class TemplateControlsTests(unittest.TestCase):
    def setUp(self):
        self.doc = TaggedLoader.read(SELF)
        self.resources = self.doc["Resources"]

    def props(self, resource):
        return self.resources[resource]["Properties"]

    def test_local_privilege_contract(self):
        verify_template(self.doc)

    def test_contract_rejects_privilege_and_retention_changes(self):
        mutations = [
            ("ScannerFunction", ("Policies",), ["AdministratorAccess"]),
            ("ReporterFunction", ("Role",), {"Ref": "Other"}),
            ("ReporterFunction", ("Policies", 0, "Statement", 1, "Resource"), "*"),
            ("ApiTriggerFunction", ("Policies", 0, "Statement", 0, "Action"), "dynamodb:Scan"),
            ("ApiTriggerFunction", ("Events", "PostAudit", "Properties", "Auth"), {"Authorizer": "NONE"}),
            ("PreFlightHttpApi", ("Auth", "DefaultAuthorizer"), "NONE"),
            ("PreFlightHttpApi", ("CorsConfiguration", "AllowOrigins"), ["*"]),
            ("AuditStateMachine", ("Policies", 0, "Statement", 0, "Resource"), ["*"]),
            ("AuditStateMachine", ("Policies", 0, "Statement", 1, "Condition"), {}),
            ("AuditStateMachine", ("Logging", "IncludeExecutionData"), True),
            ("AdvisorFunction", ("Policies", 0, "Statement", 1, "Condition"), {}),
            ("AdvisorFunction", ("Environment", "Variables", "ENABLE_BEDROCK"), "true"),
            ("ReporterLogScope", ("PolicyDocument", "Statement", 0, "Effect"), "Allow"),
            ("ReportsBucketPolicy", ("PolicyDocument", "Statement", 0, "Effect"), "Allow"),
            ("ReportsBucket", ("PublicAccessBlockConfiguration", "IgnorePublicAcls"), False),
            ("AuditHistoryTable", ("ResourcePolicy",), {}),
            ("AuditHistoryTable", ("TimeToLiveSpecification", "Enabled"), False),
            ("ScannerLogGroup", ("RetentionInDays",), 90),
        ]
        for name, path, value in mutations:
            doc = TaggedLoader.read(SELF)
            node = doc["Resources"][name]["Properties"]
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(name=name, path=path), self.assertRaises(RuntimeError):
                verify_template(doc)

    def test_contract_rejects_alternate_grants_and_bedrock_by_default(self):
        for path, value in [
            (("Resources", "ExtraRole"), {"Type": "AWS::IAM::Role"}),
            (("Globals", "Function", "Role"), {"Ref": "Other"}),
            (("Parameters", "EnableBedrock", "Default"), "true"),
            (("Parameters", "AllowedOrigin", "AllowedPattern"), ".*"),
        ]:
            doc = TaggedLoader.read(SELF)
            node = doc
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                verify_template(doc)

    def test_reports_deny_insecure_transport_for_bucket_and_objects(self):
        policy = self.props("ReportsBucketPolicy")
        self.assertEqual(policy["Bucket"], {"Ref": "ReportsBucket"})
        self.assertIn(
            {
                "Sid": "EnforceTLSOnly",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [{"GetAtt": "ReportsBucket.Arn"}, {"Sub": "${ReportsBucket.Arn}/*"}],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            policy["PolicyDocument"]["Statement"],
        )

    def test_each_function_and_workflow_has_a_matching_finite_log_group(self):
        groups = {k for k, v in self.resources.items() if v["Type"] == "AWS::Logs::LogGroup"}
        functions = {k for k, v in self.resources.items() if v["Type"] == "AWS::Serverless::Function"}
        logging = self.props("AuditStateMachine")["Logging"]
        self.assertEqual(
            logging["Destinations"],
            [{"CloudWatchLogsLogGroup": {"LogGroupArn": {"GetAtt": "AuditStateMachineLogGroup.Arn"}}}],
        )
        self.assertIs(logging["IncludeExecutionData"], False)
        expected = {"AuditStateMachineLogGroup"}
        for fn in functions:
            prefix = fn.removesuffix("Function")
            group = prefix + "LogGroup"
            expected.add(group)
            self.assertEqual(self.props(group)["LogGroupName"], {"Sub": "/aws/lambda/${" + fn + "}"})
            scope = self.props(prefix + "LogScope")
            self.assertEqual(scope["RoleName"], {"Ref": fn + "Role"})
            self.assertEqual(
                scope["PolicyDocument"]["Statement"],
                [{"Effect": "Deny", "Action": "logs:*", "NotResource": {"GetAtt": group + ".Arn"}}],
            )
        self.assertEqual(groups, expected)
        for group in groups:
            self.assertEqual(self.props(group)["RetentionInDays"], 7)

    def test_bedrock_is_opt_in_and_scoped_to_selected_profile(self):
        params = self.doc["Parameters"]
        self.assertEqual(params["EnableBedrock"]["Default"], "false")
        self.assertEqual(self.doc["Conditions"]["UseBedrock"], {"Equals": [{"Ref": "EnableBedrock"}, "true"]})
        self.assertEqual(params["BedrockModelId"]["AllowedValues"], ["us.amazon.nova-lite-v1:0"])
        props = self.props("AdvisorFunction")
        env = props["Environment"]["Variables"]
        self.assertEqual(env["ENABLE_BEDROCK"], {"Ref": "EnableBedrock"})
        self.assertEqual(env["BEDROCK_MODEL_ID"], {"Ref": "BedrockModelId"})
        policies = props["Policies"]
        self.assertEqual(len(policies), 1)
        profile, model = policies[0]["Statement"]
        for stmt in (profile, model):
            self.assertEqual(stmt["Effect"], {"If": ["UseBedrock", "Allow", "Deny"]})
            self.assertEqual(stmt["Action"], "bedrock:InvokeModel")
        self.assertEqual(
            profile["Resource"],
            {
                "Sub": "arn:${AWS::Partition}:bedrock:${AWS::Region}:${AWS::AccountId}:inference-profile/${BedrockModelId}"
            },
        )
        self.assertEqual(
            model["Resource"],
            {"Sub": "arn:${AWS::Partition}:bedrock:*::foundation-model/amazon.nova-lite-v1:0"},
        )
        self.assertEqual(
            model["Condition"], {"StringEquals": {"bedrock:InferenceProfileArn": profile["Resource"]}}
        )
