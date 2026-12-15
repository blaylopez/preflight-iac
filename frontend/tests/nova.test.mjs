import { test } from "node:test";
import assert from "node:assert/strict";
import { novaChecks } from "../../tests/browser/nova.mjs";
import { runAudit } from "../src/services/auditApi.ts";

const details = {
  analysis: "nova",
  truncated: false,
  unknown_citations: false,
  sources: [{ id: "E1", cited: true }],
};
const audit = {
  audit_details: details,
  overall_score: 85,
  risk_level: "LOW",
  ai_summary: "Ejemplo sintético [E1].",
};

test("el ensayo exige procedencia explícita y menos de doce segundos", () => {
  for (const elapsed of [0, -1, 12000, NaN, Infinity])
    assert.ok(novaChecks(audit, elapsed, false).includes("latencia"));
  assert.deepEqual(novaChecks(audit, 11999, true), []);
  for (const audit_details of [undefined, { ...details, analysis: "static" }])
    assert.ok(novaChecks({ ...audit, audit_details }, 1000, false).length);
  assert.ok(
    novaChecks({ ...audit, ai_summary: "Solo análisis estático" }, 1000, false)
      .length,
  );
});

test("80 y 85 se aplican de forma independiente a la autoauditoría", () => {
  for (const [score, pending] of [
    [75, 2],
    [79, 2],
    [80, 1],
    [84, 1],
    [85, 0],
    [101, 2],
  ]) {
    const input = { ...audit, overall_score: score };
    assert.equal(novaChecks(input, 3000, true).length, pending);
    assert.equal(input.overall_score, score);
  }
  assert.deepEqual(
    novaChecks(
      { ...audit, overall_score: 34, risk_level: "CRITICAL" },
      3000,
      false,
    ),
    [],
  );
  assert.ok(novaChecks({ ...audit, risk_level: "MEDIUM" }, 3000, true).length);
  for (const change of [
    { unknown_citations: true },
    { truncated: true },
    { sources: [] },
  ]) {
    assert.ok(
      novaChecks(
        { ...audit, audit_details: { ...details, ...change } },
        3000,
        true,
      ).length,
    );
  }
});

test("una respuesta privada incierta invita a revisar el historial y nunca reenvía", async (t) => {
  const session = {
    expires: Date.now() + 60000,
    config: { api: "https://example.invalid" },
    token: "fixture",
  };
  const request = {
    filename: "demo.tf",
    iac_type: "terraform",
    code: "sample",
  };
  let failure;
  const fetch = t.mock.method(globalThis, "fetch", async () => {
    if (!failure) throw Error("PRIVATE_DETAIL");
    return Response.json({ error: "PRIVATE_DETAIL" }, { status: failure });
  });
  for (failure of [502, 504, 0])
    await assert.rejects(
      runAudit(request, session),
      (e) => /historial/.test(e.message) && !/PRIVATE_DETAIL/.test(e.message),
    );
  assert.equal(fetch.mock.callCount(), 3);
});
