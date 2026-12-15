import { test } from "node:test";
import assert from "node:assert/strict";
import { localEnvironment } from "../dev/bridge.ts";

test("el puente local solo hereda variables necesarias y desactiva Bedrock", () => {
  const env = localEnvironment({
    SystemRoot: "system",
    AWS_REGION: "us-east-1",
    AWS_PROFILE: "demo",
    AWS_SESSION_TOKEN: "dummy",
    PYTHONPATH: "untrusted",
    NODE_OPTIONS: "untrusted",
    ENABLE_BEDROCK: "true",
    AWS_EC2_METADATA_DISABLED: "false",
    Unrelated: "private",
  });
  assert.deepEqual(env, {
    SystemRoot: "system",
    AWS_REGION: "us-east-1",
    AWS_EC2_METADATA_DISABLED: "true",
    ENABLE_BEDROCK: "false",
  });
});
