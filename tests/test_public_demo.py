"""Controles de la versión temporal de jurado. Sin acceso a AWS."""

import json
import os
import subprocess
import unittest
from unittest.mock import patch

from local_tools import ROOT, local_environment, run_tool
from public_demo import template, viewer
from test_perimeter import SharedTable
from guest_aws.perimeter import circuit, edge_stop, quota

START = 1900000000
END = START + 7 * 86400


class PublicDemoTests(unittest.TestCase):
    def test_surface(self):
        code = viewer(ROOT, START, END, ["index.html", "assets/site.js"])
        script = """
        const assert=require("node:assert/strict");
        let now=1900000010;
        Date.now=()=>now*1000;
        let headers={host:{value:"demo.cloudfront.net"}};
        const call=(uri,method="GET")=>handler({
           viewer:{ip:"192.0.2.1"},
           context:{distributionDomainName:"demo.cloudfront.net",distributionId:"DEMO"},
           request:{method,uri,headers:{...headers},querystring:{},cookies:{}}
        });
        assert.equal(call("/").uri,"/index.html");
        assert.equal(call("/assets/site.js").uri,"/assets/site.js");
        for (const path of ["/web/audits","/assets/other.js","/env"]) assert.equal(call(path).statusCode,404);
        assert.equal(call("/guest/audit","POST").statusCode,403);
        headers["x-preflight-trial"]={value:"fixture"};
        assert.equal(call("/").statusCode,403);
        delete headers["x-preflight-trial"];
        Object.assign(headers,{"content-length":{value:"23"},"content-type":{value:"application/json"},
          origin:{value:"https://demo.cloudfront.net"},"sec-fetch-site":{value:"same-origin"},
          "x-preflight":{value:"audit"},"x-amz-content-sha256":{value:"a".repeat(64)}});
        assert.equal(call("/guest/audit","POST").headers["x-preflight-distribution"].value,"DEMO");
        for(const t of [1899999999,1900604780]){
          now=t;
          assert.equal(call("/").statusCode,403);
          assert.equal(call("/guest/audit","POST").statusCode,403);
        }
        """
        result = run_tool(
            "node",
            ["-"],
            input=(code + script).encode(),
            env=local_environment(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr[:350])

    def test_window(self):
        with self.assertRaises(RuntimeError):
            viewer(ROOT, START, START + 9 * 86400, ["index.html"])
        with self.assertRaises(RuntimeError):
            viewer(ROOT, START, END, ["index.html", "config.json"])

    def test_idle_does_not_reset_ledger(self):
        db = SharedTable()
        first = quota.reserve(db, "daily-fixture", b"demo", START * 1000, keep_until=END)
        quota.release(db, "daily-fixture", first)
        self.assertGreater(int(db.item["expires"]["N"]), END)
        later = (START + 2 * 86400) * 1000
        self.assertEqual(quota.reserve(db, "daily-fixture", b"demo", later, keep_until=END), {"N": "2"})
        self.assertEqual(json.loads(db.item["record"]["S"])["times"], [later])

    def test_close(self):
        with patch.dict(os.environ, END_EPOCH=str(END), ADMISSION_ARN="guest"):
            with patch("time.time", return_value=START):
                self.assertFalse(circuit.handler({"action": "expire"}, None))
                self.assertFalse(edge_stop.handler({"action": "expire"}, None))
            with patch("time.time", return_value=END), patch.object(circuit.boto3, "client") as client:
                self.assertTrue(circuit.handler({"action": "expire"}, None))
                client.return_value.put_function_concurrency.assert_called_once_with(
                    FunctionName="guest", ReservedConcurrentExecutions=0
                )

    def test_isolated_at_creation(self):
        codes = {k: {"S3Bucket": "fixture", "S3Key": k} for k in ("Admission", "Worker", "Rules")}
        r = template(ROOT, START, END, "a" * 64, "us-east-1a", codes)["Resources"]
        self.assertEqual(r["Endpoint"]["Properties"]["AuthType"], "AWS_IAM")
        self.assertIn("x-preflight-trial", r["Viewer"]["Properties"]["FunctionCode"])
        self.assertEqual(r["Admission"]["Properties"]["Environment"]["Variables"]["ARMED"], "false")
        self.assertEqual(len([x for x in r.values() if x["Type"] == "AWS::Scheduler::Schedule"]), 3)
        for obj in r.values():
            if obj["Type"] == "AWS::Lambda::Function":
                self.assertEqual(obj["Properties"]["Environment"]["Variables"]["ENABLE_BEDROCK"], "false")
        self.assertNotIn("bedrock:", json.dumps(r).lower())
