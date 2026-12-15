// Todos los destinos se simulan en memoria. No hay perfil, trazas, credenciales ni peticiones reales.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, extname } from "node:path";
import { chromium } from "playwright-core";
import { createHash } from "node:crypto";

const { root, api, bucket, headers } = JSON.parse(readFileSync(0, "utf8"));
const origin = "https://app.example.invalid";
const identity = "https://cognito-idp.us-east-1.amazonaws.com";
const cors = {
  "Access-Control-Allow-Origin": origin,
  "Access-Control-Allow-Headers": "Content-Type,Authorization,X-Amz-Target",
  "Access-Control-Allow-Methods": "GET, POST",
};
const contentTypes = {
  ".css": "text/css",
  ".js": "text/javascript",
  ".html": "text/html",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
};
const id = "aud_" + "c".repeat(32);
const signed =
  "https://" +
  bucket +
  ".s3.us-east-1.amazonaws.com/reports/" +
  "a".repeat(64) +
  "/" +
  id +
  ".md?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=3600&X-Amz-Signature=" +
  "b".repeat(64);
let scenario = "valid";
function result({ filename, iac_type }) {
  const report = {
    filename,
    iac_type,
    audit_id: id,
    timestamp: "2026-12-12T00:00:00Z",
    overall_score: 65,
    risk_level: "MEDIUM",
    pillar_scores: {
      security: 70,
      cost_optimization: 80,
      reliability: 60,
      operational_excellence: 70,
      performance_efficiency: 45,
    },
    estimated_monthly_cost_usd: {
      current: 2,
      optimized: 1,
      potential_savings: 1,
    },
    static_findings: [
      {
        rule_id: "SEC-004",
        severity: "HIGH",
        pillar: "security",
        title: "Revisar el acceso",
        recommendation: "Revisar la declaración.",
        evidence: "Bucket",
        line_number: 1,
      },
    ],
    ai_summary: "Resultado simulado",
    remediated_code: 'resource "aws_s3_bucket" "demo" {}',
    mermaid_diagram: "graph TD\nA[API] --> B[Función]",
    report_download_url: signed,
  };
  if (scenario === "text") {
    report.ai_summary = "<em>Dato de prueba</em>";
    report.audit_details = {
      analysis: "nova",
      controls: Object.fromEntries(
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
        ].map((id) => [id, "Revisar el acceso"]),
      ),
      sources: [
        {
          id: "E1",
          line: 1,
          resource: "Bucket",
          detail: "LifecycleConfiguration.Rules=ausente",
          cited: true,
        },
        {
          id: "E2",
          line: 1,
          resource: "Policy",
          detail: "Statement Deny s3:* Resource(1)",
          cited: false,
        },
      ],
      truncated: false,
      unknown_citations: true,
      proposal: { origin: "rules", remaining: [] },
      prices: null,
    };
    report.mermaid_diagram = "graph TD\nA[<em>texto</em>] --> B";
  }
  if (scenario === "wrong")
    report.report_download_url = signed.replace(bucket, bucket + "other");
  return report;
}
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const context = await browser.newContext({
    serviceWorkers: "block",
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.name));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push("error de consola");
  });
  await context.route("**/*", (route) => {
    const req = route.request(),
      url = new URL(req.url());
    if (
      url.origin === origin &&
      /^\/(?:index\.html|plane\.svg|assets\/[\w.-]+)?$/.test(url.pathname)
    ) {
      const name = url.pathname.slice(1) || "index.html";
      return route.fulfill({
        headers,
        contentType: contentTypes[extname(name)],
        body: readFileSync(resolve(root, name)),
      });
    }
    if (
      [identity + "/", api + "/web/audits", api + "/web/audit"].includes(
        url.href,
      )
    ) {
      if (req.method() === "OPTIONS")
        return route.fulfill({ status: 204, headers: cors });
      if (url.origin === identity)
        return route.fulfill({
          headers: cors,
          json: {
            AuthenticationResult: { AccessToken: "fixture", ExpiresIn: 600 },
          },
        });
      if (req.headers().authorization !== "Bearer fixture") {
        errors.push("identidad");
        return route.abort();
      }
      if (req.method() === "GET" && url.href === api + "/web/audits")
        return route.fulfill({ headers: cors, json: { count: 0, audits: [] } });
      if (req.method() === "POST" && url.href === api + "/web/audit")
        return route.fulfill({
          headers: cors,
          json: result(req.postDataJSON()),
        });
    }
    errors.push("destino inesperado");
    return route.abort();
  });
  await page.addInitScript(() => {
    window.violations = [];
    document.addEventListener("securitypolicyviolation", (event) =>
      window.violations.push(event.effectiveDirective),
    );
  });
  await page.goto(origin);
  const meta = await page
    .locator('meta[http-equiv="Content-Security-Policy"]')
    .getAttribute("content");
  assert.equal(
    meta,
    "connect-src " +
      new URL(api).origin +
      " " +
      identity +
      "; form-action 'none'",
  );
  const policy = headers["content-security-policy"];
  assert.ok(
    !policy.includes("unsafe-") && policy.includes("frame-ancestors 'none'"),
  );
  await page.getByLabel("Usuario").fill("demo");
  await page.getByLabel("Contraseña").fill("fixture");
  await page.getByRole("button", { name: "Entrar" }).click();
  await page.locator(".cm-content").waitFor();
  async function styles() {
    const css = await page.locator("head style").allTextContents();
    assert.equal(css.length, 1);
    const hash = createHash("sha256").update(css[0]).digest("base64");
    assert.ok(
      policy.includes("'sha256-" + hash + "'"),
      "Revisar estilos de CodeMirror",
    );
    assert.equal(
      await page
        .locator(".source .cm-editor")
        .evaluate((node) => getComputedStyle(node).display),
      "flex",
    );
  }
  const audit = () =>
    page.getByRole("button", { name: /Ejecutar auditoría/ }).click();
  const tab = (name) =>
    page.locator(".tabs").getByRole("button", { name }).click();
  await styles();
  await audit();
  await page.getByText("Resultado simulado", { exact: true }).waitFor();
  assert.ok((await page.locator("a.download").getAttribute("href")) === signed);
  await tab("Código");
  await page.locator(".proposal").waitFor();
  await styles();
  await tab("Arquitectura");
  await page.locator("svg[role=img]").waitFor();
  await page.getByText("Relaciones propuestas en texto").click();
  assert.equal(
    await page.locator(".architecture li").innerText(),
    "API se conecta con Función",
  );
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Exportar SVG" }).click(),
  ]);
  const svg = readFileSync(await download.path(), "utf8");
  assert.ok(
    svg.includes("<desc>API se conecta con Función</desc>") &&
      !/script|foreignObject|href=|<image/i.test(svg),
  );
  await download.delete();
  await page.getByRole("button", { name: /SAM de alto costo/ }).click();
  await styles();
  await page.locator("input[type=file]").setInputFiles({
    name: "sample.json",
    mimeType: "application/json",
    buffer: Buffer.from("{}"),
  });
  await page.locator('input[value="sample.json"]').waitFor();
  await styles();
  scenario = "text";
  await audit();
  await page
    .locator(".summary")
    .getByText("<em>Dato de prueba</em>", { exact: true })
    .waitFor();
  assert.equal(await page.locator(".summary em").count(), 0);
  await page
    .getByRole("button", { name: "Revisar citas de Nova (1)" })
    .press("Enter");
  await page
    .locator('[data-filter="Citadas"][aria-pressed="true"]:focus')
    .waitFor();
  assert.equal(await page.locator(".source-lines li").count(), 1);
  await page.getByText("Citada por Nova").waitFor();
  await page.getByText(/referencias fuera del índice/).waitFor();
  await page.getByText("Sin datos", { exact: true }).waitFor();
  await tab("Arquitectura");
  await page.getByText(/No hay un diagrama compatible/).waitFor();
  assert.equal(
    await page
      .locator(
        ".architecture em,.architecture svg[role=img],.architecture .download,.architecture li",
      )
      .count(),
    0,
  );
  scenario = "wrong";
  await audit();
  await page.getByRole("alert").filter({ hasText: "contrato" }).waitFor();
  assert.equal(await page.locator("a.download").count(), 0);
  assert.deepEqual(errors, []);
  assert.deepEqual(await page.evaluate(() => window.violations), []);
  console.log(
    "Compilación aislada OK · CSP, sesión simulada, tres lenguajes, respuesta como texto, SVG y rechazo de otro bucket",
  );
} finally {
  await browser.close();
}
