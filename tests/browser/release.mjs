// Suite de integración. Un contexto de prueba nuevo, sin perfil persistente ni trazas.
import { novaChecks } from "./nova.mjs";
import { chromium } from "playwright-core";
import { readFileSync } from "node:fs";
import { webConfig } from "../../frontend/src/services/web.ts";
import { valid } from "../../frontend/src/services/auditApi.ts";
import { entries } from "../../frontend/src/services/history.ts";

let step = "inicio";
const gates = [];
function requireCheck(ok, message) {
  if (!ok) {
    step += " · " + message;
    throw new Error(message);
  }
}
function gate(ok, message) {
  if (!ok) gates.push(message);
}
const cases = [
  ["Terraform vulnerable", "01-vulnerable-vpc.tf", 9],
  ["SAM de alto costo", "02-expensive-sam.yaml", 4],
  ["Auditar PreFlight", "template.yaml", 0],
];

async function verify() {
  const local = process.argv.includes("--local");
  const config = local ? null : webConfig(process.env);
  const { origin, basic, username, password } = local
    ? { origin: "http://127.0.0.1:5173" }
    : JSON.parse(readFileSync(0, "utf8"));
  const options = {
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 1,
    locale: "es-GT",
  };
  if (!local) {
    requireCheck(
      config && /^https:\/\/preview\.[a-z0-9]+\.amplifyapp\.com$/.test(origin),
      "origen",
    );
    const [user, pass] = Buffer.from(basic, "base64").toString().split(":");
    options.httpCredentials = { origin, username: user, password: pass };
  }
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    if (local) options.serviceWorkers = "block";
    const context = await browser.newContext(options);
    const errors = [];
    if (local) {
      await context.route("**/*", (route) => {
        if (new URL(route.request().url()).origin === origin)
          return route.continue();
        errors.push("origen ajeno");
        return route.abort();
      });
    }
    const page = await context.newPage();
    page.on("pageerror", () => errors.push("error JS"));
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push("consola");
    });
    page.setDefaultTimeout(8500);
    const button = (name) =>
      page.getByRole("button", { name, exact: typeof name === "string" });
    const api = config?.api + "/web";
    const historyResponse = () =>
      page.waitForResponse(
        (r) => r.url() === api + "/audits" && r.request().method() === "GET",
        { timeout: 45000 },
      );
    const ids = [];
    step = "carga";
    const main = await page.goto(origin + "/");
    requireCheck(main.status() === 200, "HTTPS");
    if (local) {
      requireCheck(
        (await page.locator(".mode").textContent()) === "Modo local",
        "se requiere el analizador local",
      );
    } else {
      step = "sesión de prueba";
      await page.getByLabel("Usuario", { exact: true }).fill(username);
      await page.getByLabel("Contraseña", { exact: true }).fill(password);
      const [response] = await Promise.all([
        historyResponse(),
        button("Entrar").click(),
      ]);
      requireCheck(
        response.ok() && entries(await response.json()).length === 0,
        "historial inicial",
      );
    }
    await button(/^Ejecutar auditoría/).waitFor();
    console.log("Inicio OK", local ? "local" : "Cognito", "1920x1080");
    for (const [index, [name, file, count]] of cases.entries()) {
      step = "auditoría " + file;
      await button(new RegExp("^" + name)).click();
      const post = page.waitForResponse(
        (r) =>
          r.request().method() === "POST" &&
          r.url() === (local ? origin + "/api/audit" : api + "/audit"),
        { timeout: 42000 },
      );
      const hist = local ? null : historyResponse();
      const start = performance.now();
      await button(/^Ejecutar auditoría/).click();
      if (index === 0) {
        await page.locator(".steps .active").first().waitFor();
        requireCheck(
          (await page.locator(".steps span").count()) === 3,
          "tres pasos",
        );
      }
      const [response, history] = await Promise.all([post, hist]);
      const data = await response.json();
      const timing = response.request().timing();
      const elapsed =
        timing.responseEnd > 0 ? timing.responseEnd : performance.now() - start;
      requireCheck(
        response.ok() &&
          valid(data) &&
          data.filename === file &&
          data.static_findings.length === count,
        "contrato",
      );
      ids.unshift(data.audit_id);
      if (!local) {
        const rows = entries(await history.json());
        requireCheck(
          history.ok() &&
            rows.length === ids.length &&
            rows.every((row, i) => row.audit_id === ids[i]),
          "orden",
        );
        requireCheck(
          response.headers()["access-control-allow-origin"] === origin,
          "CORS",
        );
        for (const reason of novaChecks(data, elapsed, index === 2))
          gates.push(reason + " " + file);
        if (index === 2) {
          // El texto generado puede contener código. Solo emitir metadatos validados.
          const details = data.audit_details;
          const cited = details?.sources.filter((s) => s.cited).length ?? 0;
          console.log(
            "Autoauditoría",
            JSON.stringify(data.pillar_scores),
            "referencias reconocidas",
            cited,
            "de",
            details?.sources.length ?? 0,
          );
          if (!cited)
            console.log(
              "Revisión humana necesaria para contrastar afirmaciones sin citas.",
            );
        }
      }
      if (index === 1) {
        gate(
          Boolean(data.remediated_code) &&
            data.ai_summary.includes("Propuesta SAM por reglas locales"),
          "propuesta SAM",
        );
        gate(
          !data.remediated_code.includes("AdministratorAccess") &&
            data.remediated_code.includes("PAY_PER_REQUEST") &&
            data.remediated_code.includes("RetentionInDays") &&
            data.remediated_code.includes("arm64"),
          "controles de la propuesta SAM",
        );
      }
      const codes = data.static_findings.map((f) => f.rule_id);
      if (index === 0)
        requireCheck(
          data.overall_score < 45 &&
            ["HIGH", "CRITICAL"].includes(data.risk_level),
          "riesgo TF",
        );
      if (index === 1)
        requireCheck(
          ["SEC-001", "FIN-003", "FIN-004", "PERF-001"].every((id) =>
            codes.includes(id),
          ),
          "controles SAM",
        );
      requireCheck(
        (await page.locator(".ring b").innerText()) ===
          String(data.overall_score),
        "puntaje visible",
      );
      requireCheck(
        (await page.locator(".findings details").count()) === count,
        "hallazgos visibles",
      );
      if (!local && !data.ai_summary.startsWith("Solo análisis")) {
        requireCheck((await page.locator(".cost b").count()) === 3, "costos");
        requireCheck(
          await page.locator(".cost b").last().isVisible(),
          "ahorro visible",
        );
      }
      console.log(
        file,
        response.status(),
        Math.round(elapsed),
        "ms",
        count,
        "controles",
        data.overall_score,
        data.risk_level,
        data.ai_summary.startsWith("Solo análisis")
          ? "sin estimación"
          : "USD optimizados " + data.estimated_monthly_cost_usd.optimized,
      );
      if (!local && !data.ai_summary.startsWith("Solo análisis")) {
        const { current, optimized, potential_savings } =
          data.estimated_monthly_cost_usd;
        console.log("Proyección USD", current, optimized, potential_savings);
        if (index === 0) gate(potential_savings > 0, "ahorro Terraform");
      }
      step = "reporte " + file;
      const report = page.getByText("Descargar reporte", { exact: true });
      if (!local) {
        const url = new URL(data.report_download_url);
        requireCheck(
          url.hostname.startsWith(config.bucket + ".s3.") &&
            url.pathname.endsWith("/" + data.audit_id + ".md"),
          "bucket",
        );
        const denied = await fetch(url.origin + url.pathname, {
          redirect: "error",
        });
        requireCheck(denied.status === 403, "S3 sin firma");
      }
      const [md] = await Promise.all([
        page.waitForEvent("download", { timeout: 16000 }),
        report.click(),
      ]);
      const body = readFileSync(await md.path(), "utf8");
      requireCheck(
        md.suggestedFilename().endsWith(".md") &&
          body.includes(data.audit_id) &&
          !body.includes("EXAMPLE_ONLY_CHANGE_ME") &&
          body.includes("## Arquitectura") &&
          codes.every((id) => body.includes(id)),
        "Markdown",
      );
      if (local) {
        const { controls, proposal, prices } = data.audit_details;
        requireCheck(
          Object.entries(controls).every(([id, title]) =>
            body.includes("| " + id + " | " + title + " |"),
          ) &&
            prices.partidas.every((item) =>
              body.includes(
                "| " +
                  item.servicio +
                  " | " +
                  item.concepto +
                  " | " +
                  item.sku +
                  " |",
              ),
            ) &&
            (proposal
              ? body.includes(
                  "reglas locales. Controles activos de " +
                    count +
                    " a " +
                    proposal.remaining.length +
                    ".",
                ) &&
                proposal.remaining.every((id) =>
                  body.includes(
                    "| " +
                      id +
                      " | " +
                      controls[id] +
                      " | Activado | Persiste |",
                  ),
                )
              : !body.includes("## Propuesta de corrección")),
          "coherencia entre Markdown y auditoría local",
        );
      }
      if (index === 2) {
        requireCheck(
          body.includes("## Permisos y retención en la plantilla") &&
            body.includes("TimeToLiveSpecification.Enabled=true") &&
            body.includes("Status=Enabled ExpirationInDays=7") &&
            body.includes("Condition.Bool.aws:SecureTransport=false") &&
            body.includes("Fn::If(Allow, Deny) bedrock:InvokeModel") &&
            body.includes("lambda:InvokeFunction Resource(3)") &&
            body.includes('Resource="*" + Condition') &&
            (body.match(/LogGroup RetentionInDays=7/g) ?? []).length === 5 &&
            (body.match(/Deny logs:\* NotResource/g) ?? []).length === 4,
          "índice de permisos y retención en Markdown",
        );
      }
      const subtotal = body.match(
        /\*\*Subtotal parcial USD (\d+\.\d{6})\*\*/,
      )?.[1];
      gate(
        Boolean(
          subtotal &&
          body.includes("## Referencia parcial de AWS Price List") &&
          data.ai_summary.includes("USD " + subtotal) &&
          (await page.locator(".summary").innerText()).includes(
            "USD " + subtotal,
          ),
        ),
        "referencia de precios " + file,
      );
      console.log("Subtotal de lista USD", subtotal);
      await page
        .getByRole("status")
        .filter({ hasText: "Descarga solicitada" })
        .waitFor();
      step = "diff " + file;
      await button("Código").click();
      if (data.remediated_code) {
        requireCheck(
          body.includes(data.remediated_code.trim()),
          "propuesta en Markdown",
        );
        if (index === 1)
          gate(
            (await page.locator(".proposal p").innerText()).includes(
              "Propuesta SAM por reglas locales",
            ),
            "origen visible de la propuesta SAM",
          );
        const added = await page.locator(".diff-code .insert").count();
        const removed = await page.locator(".diff-code .remove").count();
        requireCheck(added + removed > 0, "diff");
        if (index === 0)
          gate(added > 0 && removed > 0, "líneas de ambos tipos en Terraform");
        await button("Código limpio").click();
        await page.locator(".proposal .cm-editor").waitFor();
        await button("Copiar código").click();
        await button("Copiado").waitFor();
        await page
          .getByRole("status")
          .filter({ hasText: "Código copiado." })
          .waitFor();
        console.log("Diff y copia OK +", added, "-", removed);
      } else {
        await page.getByText("No hay cambios propuestos").waitFor();
        gate(index !== 0, "diff Terraform");
      }
      step = "SVG " + file;
      await button("Arquitectura").click();
      const [svg] = await Promise.all([
        page.waitForEvent("download"),
        button("Exportar SVG").click(),
      ]);
      await page
        .getByRole("status")
        .filter({ hasText: "Descarga del SVG solicitada." })
        .waitFor();
      const markup = readFileSync(await svg.path(), "utf8");
      requireCheck(
        svg.suggestedFilename().endsWith(".svg") &&
          markup.startsWith("<svg") &&
          markup.includes("<text") &&
          !/<script|foreignObject|\son\w+=/i.test(markup),
        "SVG",
      );
      console.log("MD y SVG OK", markup.split("<text").length - 1, "nodos");
      step = "historial " + file;
      await button(new RegExp("^Historial " + ids.length + "$")).click();
      const labels = await page.locator(".history li strong").allTextContents();
      requireCheck(
        JSON.stringify(labels) ===
          JSON.stringify(
            cases
              .slice(0, ids.length)
              .reverse()
              .map((c) => c[1]),
          ),
        "historial visual",
      );
    }
    step = "vista adaptable";
    for (const width of [1366, 390]) {
      await page.setViewportSize({ width, height: width === 390 ? 844 : 768 });
      await button("Resumen").click();
      for (const current of [
        /^Ejecutar auditoría/,
        /^Resumen$/,
        /^Código$/,
        /^Arquitectura$/,
        /^Historial/,
      ]) {
        const item = button(current);
        const rect = await item.boundingBox();
        gate(
          rect && rect.x >= 0 && rect.x + rect.width <= width + 1,
          "desborde " + width + " " + current.source,
        );
        await item.click({ trial: true });
      }
    }
    if (!local) {
      await button("Salir").click();
      await button("Entrar").waitFor();
    }
    console.log(
      "Consola",
      errors.length,
      "errores. Historial y vistas comprobados.",
    );
    gate(!errors.length, "errores de consola");
    console.log("Criterios pendientes", JSON.stringify(gates));
    await context.close();
    if (gates.length) process.exitCode = 2;
  } finally {
    await browser.close();
  }
}
await verify().catch((error) => {
  console.error(
    "Fallo en",
    step,
    error.name,
    "Se omiten credenciales, trazas y URLs.",
  );
  process.exitCode = 1;
});
