import { test } from "node:test";
import assert from "node:assert/strict";
import { diagramLayout } from "../src/features/arch-diagram/diagram.ts";
import { compare } from "../src/features/remediation/changes.ts";
import { summary, entries, history } from "../src/services/history.ts";

test("Mermaid limitado, conserva etiquetas y conexiones", () => {
  const g = diagramLayout("graph TD\nA[API] --> B[Función]\nB --> C\nC --> A;");
  assert.equal(g.links.length, 3);
  assert.deepEqual(g.descriptions, [
    "API se conecta con Función",
    "Función se conecta con C",
    "C se conecta con API",
  ]);
  assert.deepEqual(
    g.boxes.map((n) => n.label),
    ["API", "Función", "C"],
  );
  assert.ok(g.width > 0 && g.height > 0);
  assert.ok(g.boxes.every((n) => Number.isFinite(n.x) && Number.isFinite(n.y)));
  const local = diagramLayout(
    "graph TD\nInventory[Recursos declarados] --> Type0[2 x S3 Bucket]",
  );
  assert.equal(local.inventory, true);
  assert.deepEqual(local.descriptions, ["2 x S3 Bucket"]);
});
test("no ejecuta directivas, HTML, enlaces ni diagramas excesivos", () => {
  for (const v of [
    "click A evil",
    "A[<svg>] --> B",
    "A --> B\n%%{init: {}}%%",
    "A --> B\n".repeat(16),
    Array.from({ length: 10 }, (_, i) => "A --> R" + i).join("\n"),
  ]) {
    assert.equal(diagramLayout("graph TD\n" + v), null);
  }
});
test("diff conserva espacios, numeración, líneas vacías y fin de archivo", () => {
  const d = compare("a\r\n b\r\n\r\nc", "a\n  b\n\nc");
  assert.equal(d.added, 1);
  assert.equal(d.removed, 1);
  assert.deepEqual(
    d.rows.map((i) => [i.old, i.next]),
    [
      [1, 1],
      [2, null],
      [null, 2],
      [3, 3],
      [4, 4],
    ],
  );
  assert.equal(d.rows.at(-1).noNewline, true);
  assert.equal(compare("a\n".repeat(4100), "b"), null);
});
const row = {
  audit_id: "aud_" + "e".repeat(32),
  timestamp: "2026-12-11T19:30:00Z",
  filename: "demo.tf",
  iac_type: "terraform",
  risk_level: "HIGH",
  overall_score: 43,
  estimated_monthly_cost_usd: { potential_savings: 12 },
  ai_summary: "Evaluación",
  findings_count: 3,
  code: "private",
  report_download_url: "private",
  static_findings: [],
};
test("solo conserva campos de resumen y no inventa ahorro local", () => {
  const clean = entries({ audits: [row], count: 1 })[0];
  assert.equal(clean.savings, 12);
  assert.equal(clean.findings_count, 3);
  assert.ok(!JSON.stringify(clean).includes("private"));
  assert.equal(
    summary({ ...row, ai_summary: "Solo análisis estático." }).savings,
    undefined,
  );
  for (const data of [
    { count: 2, audits: [row, row] },
    { count: 0, audits: [row] },
    { count: 1, audits: [{ ...row, timestamp: "invalid" }] },
    { count: 1, audits: [{ ...row, risk_level: "__proto__" }] },
  ])
    assert.throws(() => entries(data));
});
test("GET de historial usa credenciales solo en su destino", async (t) => {
  const config = { api: "https://api.example.invalid/prod" };
  const session = { config, token: "fixture", expires: Date.now() + 5000 };
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(options.credentials, "omit");
    assert.equal(options.redirect, "error");
    assert.equal(options.cache, "no-store");
    if (url === "/api/audits") {
      assert.equal(options.headers.Authorization, undefined);
      assert.equal(options.headers["X-Preflight"], "history");
    } else {
      assert.equal(url, config.api + "/web/audits");
      assert.equal(options.headers.Authorization, "Bearer fixture");
    }
    return Response.json({ count: 1, audits: [row] });
  });
  assert.equal((await history(session)).length, 1);
  assert.equal((await history()).length, 1);
  await assert.rejects(history({ ...session, expires: 0 }));
});
