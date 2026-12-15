// Prueba deliberadamente fuera de *.test.mjs. Recibe una cuenta desechable vía stdin.
import { readFileSync } from "node:fs";
import { webConfig, signIn } from "../src/services/web.ts";
import { history } from "../src/services/history.ts";
import { diagramLayout } from "../src/features/arch-diagram/diagram.ts";
import { compare } from "../src/features/remediation/changes.ts";
import { runAudit } from "../src/services/auditApi.ts";

async function verify() {
  const { username, password, origin } = JSON.parse(readFileSync(0, "utf8"));
  const config = webConfig(process.env);
  if (!config) throw Error();
  const session = await signIn(config, username, password);
  console.log("Cognito OK");
  const browserFetch = globalThis.fetch;
  globalThis.fetch = (url, init) =>
    browserFetch(url, {
      ...init,
      headers: { ...init.headers, Origin: origin },
    }).then((response) => {
      if (response.headers.get("access-control-allow-origin") !== origin)
        throw Error();
      if (!response.ok) console.log("HTTP", response.status);
      return response;
    });
  const ids = [];
  if ((await history(session)).length) throw Error();
  for (const [file, iac_type, count] of [
    ["samples/01-vulnerable-vpc.tf", "terraform", 9],
    ["samples/02-expensive-sam.yaml", "sam", 4],
    ["template.yaml", "sam", 0],
  ]) {
    const code = readFileSync("../" + file, "utf8").replaceAll("\r\n", "\n");
    const result = await runAudit(
      { filename: file.split("/").pop(), code, iac_type },
      session,
    );
    ids.unshift(result.audit_id);
    const rows = await history(session);
    if (
      rows.length !== ids.length ||
      rows.some((row, i) => row.audit_id !== ids[i]) ||
      rows[0].findings_count !== count
    )
      throw Error();
    const graph = diagramLayout(result.mermaid_diagram);
    if (!graph) throw Error();
    const changes = result.remediated_code
      ? compare(code, result.remediated_code)
      : null;
    if (result.remediated_code && !changes) throw Error();
    console.log(
      "DynamoDB",
      rows.length,
      graph.inventory ? "inventario" : "diagrama",
      graph.boxes.length,
      "nodos",
      "diff +",
      changes?.added ?? 0,
      "-",
      changes?.removed ?? 0,
    );
    const url = result.report_download_url;
    const publicResponse = await browserFetch(url.split("?")[0], {
      redirect: "error",
    });
    const report = await browserFetch(url, { redirect: "error" });
    const body = await report.text();
    if (
      publicResponse.status !== 403 ||
      report.status !== 200 ||
      report.headers.get("x-amz-server-side-encryption") !== "AES256" ||
      !body.includes("PreFlight IaC") ||
      body.includes("EXAMPLE_ONLY_CHANGE_ME") ||
      result.static_findings.length !== count
    )
      throw Error();
    console.log(
      file,
      count,
      result.risk_level,
      result.overall_score,
      result.ai_summary.startsWith("Solo análisis estático") ? "static" : "AI",
      "S3 403/200 AES256",
    );
  }
}
verify().catch(() => {
  console.error("Falló el ensayo web. Se omiten credenciales y enlaces.");
  process.exitCode = 1;
});
