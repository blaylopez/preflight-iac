import { test } from "node:test";
import assert from "node:assert/strict";
import {
  inputError,
  safeUrl,
  valid,
  runAudit,
} from "../src/services/auditApi.ts";
import { pillars } from "../src/types/audit.ts";
const request = {
  filename: "stack.yaml",
  iac_type: "sam",
  code: "Resources: {}",
};
const id = "aud_" + "d".repeat(32);
const signed =
  "https://preflight-iac-sample-reportsbucket-example.s3.us-east-1.amazonaws.com/reports/" +
  "b".repeat(64) +
  "/" +
  id +
  ".md?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=3600&X-Amz-Signature=" +
  "a".repeat(64);
const report = {
  ...request,
  audit_id: id,
  timestamp: "2026-12-11T12:00:00Z",
  overall_score: 60,
  risk_level: "MEDIUM",
  pillar_scores: Object.fromEntries(Object.keys(pillars).map((k) => [k, 80])),
  estimated_monthly_cost_usd: {
    current: 1,
    optimized: 0,
    potential_savings: 1,
  },
  static_findings: [],
  ai_summary: "Resumen",
  remediated_code: "",
  mermaid_diagram: "",
  report_download_url: signed,
};
delete report.code;
test("rechaza archivos vacíos o rutas", () => {
  assert.ok(inputError({ ...request, code: " " }));
  assert.ok(inputError({ ...request, filename: "../file.yml" }));
  assert.equal(inputError(request), "");
});
test("bloquea indicios de credenciales antes de fetch y sin repetir su valor", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", () =>
    assert.fail("No enviar"),
  );
  const id = "AKIA" + "X".repeat(16);
  for (const code of [
    "# Authorization: Bearer placeholder",
    '# "Authorization": "Basic ZGVtbw=="',
    "https://example.invalid/?X-Amz-Signature=placeholder",
    "postgres://user:placeholder@example.invalid",
    "eyJtest.payload.placeholder",
    "-----BEGIN PRIVATE KEY-----",
    id,
  ]) {
    const data = { ...request, code };
    assert.ok(!inputError(data).includes(code));
    await assert.rejects(runAudit(data), /credencial/);
  }
  await assert.rejects(
    runAudit({ ...request, filename: id + ".tf" }),
    /credencial/,
  );
  assert.equal(fetch.mock.callCount(), 0);
});

test("oculta asignaciones antes del envío sin alterar el original, las referencias ni las líneas", async (t) => {
  const code = [
    'password = "sample value"',
    'settings={token="sample"}',
    '{"ApiKey":"sample"}',
    "MasterUserPassword: sample",
    "password = var.password",
    "Password: !Ref FromParameter",
    "GenerateSecret: false",
    "TokenValidityUnits: {AccessToken: minutes, RefreshToken: hours}",
  ].join("\n");
  const data = { ...request, code, unexpected: "sample" };
  const mock = t.mock.method(globalThis, "fetch", async (_, init) => {
    const payload = JSON.parse(init.body);
    assert.ok(!init.body.includes("sample"));
    assert.equal(payload.code.split("\n").length, code.split("\n").length);
    assert.deepEqual(
      payload.code.split("\n").slice(4),
      code.split("\n").slice(4),
    );
    assert.equal(payload.code.match(/PREFLIGHT_REDACTED/g).length, 4);
    return Response.json(report);
  });
  await runAudit(data);
  assert.equal(data.code, code);
  for (const ambiguous of [
    "Password: |\n  sample",
    "password = <<EOF\nsample\nEOF",
    "ApiKey: sample value",
    "ApiKey: sample#suffix",
    'token = "sample',
  ]) {
    await assert.rejects(
      runAudit({ ...request, code: ambiguous }),
      /credencial/,
    );
  }
  assert.equal(mock.mock.callCount(), 1);
});

test("el límite usa caracteres Unicode", () => {
  assert.equal(inputError({ ...request, code: "🛫".repeat(25000) }), "");
  assert.ok(inputError({ ...request, code: "a".repeat(25001) }));
});
test("restringe la descarga a las rutas firmadas del proyecto", () => {
  assert.ok(safeUrl(signed));
  for (const invalid of [
    "javascript:alert(0)",
    signed.replace("https", "http"),
    signed.replace(".com/", ".com.evil.org/"),
    signed.split("?")[0],
    signed.replace("reports/", "secrets/"),
    signed.replace("3600", "3601"),
    signed.replace("SHA256", "other"),
    signed.slice(0, -1),
    signed + "#extra",
    signed + "&X-Amz-Expires=2",
    signed + "&response-content-type=text/html",
  ])
    assert.equal(safeUrl(invalid), false);
});
test("admite reportes locales y de S3", () => {
  assert.ok(valid(report));
  assert.ok(
    valid({ ...report, local_report: "# Markdown", report_download_url: "" }),
  );
});
test("los destinos opcionales deben pertenecer al documento auditado", async (t) => {
  const finding = {
    rule_id: "SEC-001",
    severity: "HIGH",
    pillar: "security",
    title: "IAM",
    evidence: "Role",
    recommendation: "Revisar",
  };
  const withLine = (line_number) => ({
    ...report,
    static_findings: [{ ...finding, line_number }],
  });
  assert.ok(valid({ ...report, static_findings: [finding] }, 1));
  for (const line of [1, 2]) assert.ok(valid(withLine(line), 2));
  for (const line of [null, true, "1", 0, -1, 1.5, 3, [], {}])
    assert.equal(valid(withLine(line), 2), false);
  t.mock.method(globalThis, "fetch", async () => Response.json(withLine(2)));
  await assert.rejects(runAudit(request), /contrato/);
  await runAudit({ ...request, code: "\r\n" + request.code });
});

test("no renderiza resultados inválidos", () => {
  for (const delta of [
    { overall_score: 101 },
    { pillar_scores: {} },
    { static_findings: [{}] },
    { risk_level: "__proto__" },
    { risk_level: ["HIGH"] },
    { code: "internal" },
    { ai_summary: "texto\u202einvertido" },
    { ai_summary: "Bearer placeholder" },
    { ai_summary: "x".repeat(4097) },
    { remediated_code: 'password = "sample"' },
    { remediated_code: "PREFLIGHT_REDACTED" },
    { mermaid_diagram: "x".repeat(3501) },
    { pillar_scores: { ...report.pillar_scores, extra: 1 } },
    { local_report: "unexpected" },
    { report_download_url: signed.replace(id, "aud_" + "e".repeat(32)) },
    { estimated_monthly_cost_usd: {} },
    { report_download_url: "" },
  ])
    assert.equal(valid({ ...report, ...delta }), false);
});

test("la web solo admite el bucket del stack y el ID del informe", async (t) => {
  const session = {
    config: {
      api: "https://example.invalid/prod",
      bucket: new URL(signed).hostname.split(".")[0],
    },
    token: "fixture",
    expires: Date.now() + 60000,
  };
  let data = report;
  t.mock.method(globalThis, "fetch", async () => Response.json(data));
  assert.deepEqual(await runAudit(request, session), report);
  for (const override of [
    { report_download_url: signed.replace("sample", "other") },
    { filename: "other.yaml" },
    { iac_type: "cloudformation" },
    { audit_id: "aud_" + "e".repeat(32) },
    { report_download_url: "", local_report: "text" },
  ]) {
    data = { ...report, ...override };
    await assert.rejects(runAudit(request, session), /contrato/);
  }
});

const controls = Object.fromEntries(
  [
    "SEC-001",
    "SEC-002",
    "SEC-003",
    "SEC-004",
    "SEC-005",
    "SEC-006",
    "FIN-001",
    "FIN-002",
    "FIN-003",
    "FIN-004",
    "PERF-001",
    "REL-001",
  ].map((id) => [id, "Control"]),
);
const source = {
  id: "E1",
  resource: "Table",
  detail: "TimeToLiveSpecification.Enabled=true",
  line: 1,
  cited: true,
};
const details = {
  analysis: "nova",
  controls,
  sources: [source],
  truncated: false,
  unknown_citations: false,
  prices: null,
  proposal: null,
};

test("las evidencias requieren controles conocidos, rangos reales y campos cerrados", () => {
  const accepted = (change) =>
    valid({ ...report, audit_details: { ...details, ...change } }, 1);
  assert.ok(accepted({ unknown_citations: true }));
  for (const invalid of [
    { owner: "interno" },
    { analysis: "static" },
    { controls: { ...controls, extra: "extra" } },
    { truncated: true },
    { sources: [null] },
    { sources: [source, source] },
    { sources: [{ ...source, line: 2 }] },
    { sources: [{ ...source, resource: "Bearer placeholder" }] },
    { sources: [{ ...source, code: "interno" }] },
    { sources: [{ ...source, detail: "Bearer placeholder" }] },
    { proposal: { origin: "rules", remaining: [] } },
  ])
    assert.equal(accepted(invalid), false);
  const changed = {
    ...report,
    remediated_code: "# propuesta",
    static_findings: [
      {
        rule_id: "SEC-001",
        title: "Control",
        severity: "HIGH",
        pillar: "security",
        evidence: "ejemplo",
        recommendation: "Revisar",
      },
    ],
  };
  const proposal = (remaining) =>
    valid({
      ...changed,
      audit_details: { ...details, proposal: { origin: "rules", remaining } },
    });
  assert.ok(proposal([]));
  assert.equal(proposal(["SEC-001"]), false);
  assert.equal(proposal(["SEC-002"]), false);
});

test("partidas exactas, redondeo al par y ausencia de cargos inventados", () => {
  const line = {
    sku: "A".repeat(16),
    servicio: "Test",
    concepto: "Uso",
    unidad: "GB",
    cantidad: "5",
    tarifa_usd: "0.0000001",
    usd: "0.0000005",
  };
  const prices = {
    region: "us-east-1",
    escenario: "Ejemplo",
    publicaciones: ["2026-12-10"],
    subtotal_usd: "0.000000",
    partidas: [line],
    supuestos: [],
    alcance: "Parcial",
  };
  const accepted = (change) =>
    valid({
      ...report,
      audit_details: { ...details, prices: { ...prices, ...change } },
    });
  assert.ok(accepted({}));
  assert.ok(
    accepted({
      partidas: [{ ...line, cantidad: "15", usd: "0.0000015" }],
      subtotal_usd: "0.000002",
    }),
  );
  for (const invalid of [
    { subtotal_usd: "0.000001" },
    { partidas: [] },
    { partidas: [line, line] },
    { supuestos: ["Bearer placeholder"] },
    ...[
      { usd: "0.0000004" },
      { cantidad: "1e99" },
      { tarifa_usd: "-1" },
      { owner: "interno" },
      { sku: null },
    ].map((change) => ({ partidas: [{ ...line, ...change }] })),
  ]) {
    assert.equal(accepted(invalid), false);
  }
});
