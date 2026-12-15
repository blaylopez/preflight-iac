import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chromium } from "playwright-core";

const origin = process.argv[2];
const trial = process.argv[3] === "--restricted";
const live = process.argv[3] === "--public";
let proof;
if (trial) {
  assert.match(origin, /^https:\/\/[a-z0-9]+\.cloudfront\.net$/);
  process.stdin.setEncoding("utf8");
  proof = "";
  for await (const chunk of process.stdin) proof += chunk;
  if (!/^[a-f0-9]{64}$/.test(proof)) throw new Error("Acceso de prueba");
} else if (live) {
  assert.match(origin, /^https:\/\/[a-z0-9]+\.cloudfront\.net$/);
} else {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
}
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const context = await browser.newContext({ serviceWorkers: "block" });
  const errors = [];
  const posts = [];
  await context.route("**/*", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (
      url.origin !== origin ||
      (req.method() !== "GET" && url.pathname !== "/guest/audit")
    ) {
      errors.push("destino inesperado");
      return route.abort();
    }
    if (req.method() === "POST") {
      const digest = createHash("sha256").update(req.postDataBuffer()).digest("hex");
      const headers = await req.allHeaders();
      if (
        headers["x-amz-content-sha256"] !== digest ||
        headers["x-preflight"] !== "audit" ||
        headers.authorization ||
        headers.cookie
      ) {
        errors.push("contrato del perímetro");
        return route.abort();
      }
      posts.push(req.postDataJSON());
    }
    if (trial) {
      return route.continue({
        headers: { ...req.headers(), "x-preflight-trial": proof },
      });
    }
    return route.continue();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(13000);
  page.on("pageerror", () => errors.push("script"));
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push("console");
  });
  const index = await page.goto(origin);
  assert(
    index.headers()["content-security-policy"].includes("connect-src 'self';"),
  );
  assert.equal(index.headers()["cache-control"], "no-store");
  await page.getByText("Demo · Sin cuenta").waitFor();
  assert.equal(await page.locator("input[type=password]").count(), 0);
  const button = (name) => page.getByRole("button", { name });
  async function audit(count) {
    if (trial || live) await new Promise((resolve) => setTimeout(resolve, 1100));
    const response = page.waitForResponse(origin + "/guest/audit");
    await button(/Ejecutar auditoría/).click();
    const res = await response;
    if (trial || live) console.log("guest-status", res.status());
    assert.equal(res.status(), 200);
    const data = await res.json();
    assert.equal(data.audit_details.analysis, "static");
    assert.equal(data.static_findings.length, count);
    assert.equal(data.report_download_url, "");
    assert.deepEqual(Object.keys(posts.at(-1)).sort(), ["code", "iac_type"]);
    await page.getByText("Descargar reporte", { exact: true }).waitFor();
    return data;
  }
  for (const [label, count] of [
    ["Terraform vulnerable", 9],
    ["SAM de alto costo", 4],
    ["Auditar PreFlight", 0],
  ]) {
    await button(label).click();
    await audit(count);
  }
  const fileName = "proyecto-personal.tf";
  for (const [acl, count] of [
    ["public-read", 2],
    ["private", 1],
  ]) {
    const before = posts.length;
    await page.locator("input[type=file]").setInputFiles({
      name: fileName,
      mimeType: "text/plain",
      buffer: Buffer.from(
        'resource "aws_s3_bucket" "example" {\n  acl = "' + acl + '"\n}\n',
      ),
    });
    await page.getByText(/Archivo cargado/).waitFor();
    assert.equal(posts.length, before);
    const result = await audit(count);
    assert.deepEqual(
      result.static_findings.map((f) => f.rule_id).sort(),
      acl === "private" ? ["SEC-005"] : ["SEC-004", "SEC-005"],
    );
    assert.ok(!result.local_report.includes(fileName));
    assert.ok(posts.at(-1).code.includes(acl));
  }
  const download = page.waitForEvent("download");
  await page.getByText("Descargar reporte", { exact: true }).click();
  const report = await download;
  assert.match(report.suggestedFilename(), /\.md$/);
  assert.equal(await report.failure(), null);
  await button(/^Historial 5$/).click();
  assert.equal(
    await page.locator(".history-info").getByText(fileName).count(),
    2,
  );
  const second = await context.newPage();
  await second.goto(origin);
  await second.getByText("Demo · Sin cuenta").waitFor();
  await second.getByRole("button", { name: "Historial", exact: true }).click();
  await second.getByText("Aún no has realizado auditorías.").waitFor();
  await page.reload();
  await button(/Ejecutar auditoría/).waitFor();
  await button(/^Historial$/).click();
  await page.getByText("Aún no has realizado auditorías.").waitFor();
  assert.equal(
    await page.evaluate(() => localStorage.length + sessionStorage.length),
    0,
  );
  assert.equal(posts.length, 5);
  if (live) console.log("PUBLIC_OK static:9,4,0 upload:2,1 download:md history:empty");
  assert.deepEqual(errors, []);
} finally {
  await browser.close();
}
