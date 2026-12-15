import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const source = readFileSync(
  new URL("../../guest_aws/perimeter/viewer.js", import.meta.url),
  "utf8",
);
const host = "distribution.example.invalid";
const end = 1850000000;
function sample() {
  const headers = {
    host,
    origin: "https://" + host,
    "sec-fetch-site": "same-origin",
    "content-type": "application/json",
    "content-length": "123",
    "x-amz-content-sha256": "b".repeat(64),
    "x-preflight": "audit",
  };
  return {
    context: { distributionDomainName: host, distributionId: "D123" },
    viewer: { ip: "192.0.2.5" },
    request: {
      uri: "/guest/audit",
      method: "POST",
      cookies: {},
      querystring: {},
      headers: Object.fromEntries(
        Object.entries(headers).map(([key, value]) => [key, { value }]),
      ),
    },
  };
}

function check(
  event,
  offset = -60,
  code = source.replace("__END_EPOCH__", String(end)),
) {
  return vm.runInNewContext(
    code + "\nhandler(event)",
    {
      event,
      Date: { now: () => (end + offset) * 1000 },
    },
    { timeout: 1000 },
  );
}

test("El filtro queda cerrado por defecto y antes del vencimiento", () => {
  assert.equal(check(sample(), -60, source).statusCode, 403);
  for (const offset of [-1801, -20, 0, 30])
    assert.equal(check(sample(), offset).statusCode, 403);
  assert.equal(check(sample(), -1800).uri, "/guest/audit");
  assert.ok(Buffer.byteLength(source) < 10000);
});

test("La identidad de red procede del evento de la distribución", () => {
  const event = sample();
  event.request.headers["x-forwarded-for"] = { value: "192.0.2.55" };
  const result = check(event);
  assert.equal(result.headers["x-preflight-viewer"].value, event.viewer.ip);
  assert.equal(result.headers["x-preflight-distribution"].value, "D123");
  assert.equal(result.headers["x-preflight-digest"].value, "b".repeat(64));
  assert.equal(result.headers["x-amz-content-sha256"].value, "b".repeat(64));
});

test("Solo se permite el POST exacto sin consultas, sesión ni cabeceras ambiguas", () => {
  for (const change of [
    { method: "GET" },
    { uri: "/web/audits" },
    { uri: "/guest/audit/" },
    { querystring: { debug: { value: "1" } } },
    { cookies: { a: { value: "b" } } },
  ]) {
    const event = sample();
    Object.assign(event.request, change);
    const denied = check(event);
    assert.ok([403, 404].includes(denied.statusCode));
    assert.equal(denied.headers["cache-control"].value, "no-store");
    assert.equal(denied.body, "{}");
  }
  for (const [name, value, status] of [
    ["authorization", "invalid", 403],
    ["x-preflight-viewer", "192.0.2.1", 403],
    ["x-preflight-distribution", "D123", 403],
    ["x-preflight-digest", "b".repeat(64), 403],
    ["x-amz-security-token", "x", 403],
    ["origin", "https://other.invalid", 403],
    ["host", "other.invalid", 403],
    ["content-encoding", "gzip", 403],
    ["content-type", "text/plain", 403],
    ["sec-fetch-site", "cross-site", 403],
    ["x-amz-content-sha256", "UNSIGNED-PAYLOAD", 403],
    ["content-length", "0", 400],
    ["content-length", "131073", 413],
  ]) {
    const event = sample();
    event.request.headers[name] = { value };
    assert.equal(check(event).statusCode, status, name);
  }
  for (const name of Object.keys(sample().request.headers)) {
    const event = sample();
    const field = event.request.headers[name];
    field.multiValue = [{ value: field.value }, { value: field.value }];
    assert.ok(check(event).statusCode >= 400);
    delete event.request.headers[name];
    assert.ok(check(event).statusCode >= 400);
  }
});
