import { exact, displayText, ruleId, validDetails } from "./details.ts";
import type { Session } from "./web.ts";
import { boundedText, readJson } from "./response.ts";
import {
  pillars,
  riskLabels,
  languages,
  type Result,
  type AuditRequest,
} from "../types/audit.ts";
import {
  containsCredential,
  maskAssignments,
  privacyError,
} from "./privacy.ts";

declare const __MODE__: string;

export function inputError({ code, filename }: AuditRequest) {
  if (!code.trim()) return "Escribe o carga una plantilla antes de auditar.";
  if ([...code].length > 25000)
    return "La plantilla supera los 25.000 caracteres.";
  if (!/^[\p{L}\p{N}_-][\p{L}\p{N}_ .-]{0,119}$/u.test(filename))
    return "Usa un nombre de archivo válido, sin rutas.";
  if (containsCredential(code) || containsCredential(filename))
    return privacyError;
  return "";
}

export function safeUrl(value: string) {
  try {
    if (!boundedText(value, 8192) || /[\s\\#]/.test(value)) return false;
    const u = new URL(value);
    const params = u.searchParams;
    const names = [...params.keys()].map((k) => k.toLowerCase());
    if (
      new Set(names).size !== names.length ||
      names.some((k) => !k.startsWith("x-amz-") && k !== "x-id")
    )
      return false;
    const ttl = params.get("X-Amz-Expires") ?? "";
    return (
      u.protocol === "https:" &&
      !u.username &&
      !u.password &&
      !u.port &&
      value === u.href &&
      /^preflight-iac-[a-z0-9-]+-reportsbucket-[a-z0-9]+\.s3(?:\.[a-z]{2}-[a-z]+-\d+)?\.amazonaws\.com$/.test(
        u.hostname,
      ) &&
      /^\/reports\/[0-9a-f]{64}\/aud_[0-9a-f]{32}\.md$/.test(u.pathname) &&
      params.get("X-Amz-Algorithm") === "AWS4-HMAC-SHA256" &&
      /^[1-9]\d{0,3}$/.test(ttl) &&
      Number(ttl) <= 3600 &&
      /^[0-9a-f]{64}$/.test(params.get("X-Amz-Signature") ?? "")
    );
  } catch {
    return false;
  }
}
const score = (n: number) => Number.isInteger(n) && n >= 0 && n <= 100;
const fields = [
  "audit_id",
  "timestamp",
  "iac_type",
  "filename",
  "overall_score",
  "risk_level",
  "pillar_scores",
  "estimated_monthly_cost_usd",
  "static_findings",
  "ai_summary",
  "remediated_code",
  "mermaid_diagram",
  "report_download_url",
];
const money = ["current", "optimized", "potential_savings"];
function safeProposal(code: string) {
  if (
    !boundedText(code, 50000) ||
    [...code].length > 25000 ||
    containsCredential(code) ||
    code.includes("PREFLIGHT_REDACTED")
  )
    return false;
  try {
    return maskAssignments(code) === code;
  } catch {
    return false;
  }
}
export function valid(r: Result, lineCount = 25000) {
  const cost = r?.estimated_monthly_cost_usd;
  const local = r?.report_download_url === "";
  return Boolean(
    exact(r, [
      ...fields,
      ...(local ? ["local_report"] : []),
      ...(r?.audit_details === undefined ? [] : ["audit_details"]),
    ]) &&
    typeof r.audit_id === "string" &&
    /^aud_[0-9a-f]{32}$/.test(r.audit_id) &&
    score(r.overall_score) &&
    typeof r.iac_type === "string" &&
    Object.hasOwn(languages, r.iac_type) &&
    boundedText(r.timestamp, 40) &&
    Number.isFinite(Date.parse(r.timestamp)) &&
    typeof r.risk_level === "string" &&
    Object.hasOwn(riskLabels, r.risk_level) &&
    exact(r.pillar_scores, Object.keys(pillars)) &&
    Object.values(r.pillar_scores).every(score) &&
    exact(cost, money) &&
    Object.values(cost).every(
      (n) => Number.isFinite(n) && n >= 0 && n <= 1e9,
    ) &&
    displayText(r.filename, 240) &&
    /^[\p{L}\p{N}_-][\p{L}\p{N}_ .-]{0,119}$/u.test(r.filename) &&
    displayText(r.ai_summary, 4096) &&
    safeProposal(r.remediated_code) &&
    boundedText(r.mermaid_diagram, 3500) &&
    !containsCredential(r.mermaid_diagram) &&
    Array.isArray(r.static_findings) &&
    r.static_findings.length <= 12 &&
    r.static_findings.every(
      (f) =>
        f &&
        exact(f, [
          "severity",
          "pillar",
          "rule_id",
          "title",
          "evidence",
          "recommendation",
          ...(f.line_number === undefined ? [] : ["line_number"]),
        ]) &&
        typeof f.severity === "string" &&
        Object.hasOwn(riskLabels, f.severity) &&
        typeof f.pillar === "string" &&
        Object.hasOwn(pillars, f.pillar) &&
        (f.line_number === undefined ||
          (Number.isSafeInteger(f.line_number) &&
            f.line_number >= 1 &&
            f.line_number <= lineCount)) &&
        ruleId(f.rule_id) &&
        displayText(f.title, 256) &&
        displayText(f.evidence, 256) &&
        displayText(f.recommendation, 1024),
    ) &&
    new Set(r.static_findings.map((f) => f.rule_id)).size ===
      r.static_findings.length &&
    (r.audit_details === undefined || validDetails(r, lineCount)) &&
    (local
      ? displayText(r.local_report, 150000)
      : safeUrl(r.report_download_url) &&
        new URL(r.report_download_url).pathname.endsWith(
          "/" + r.audit_id + ".md",
        )),
  );
}
export async function runAudit(request: AuditRequest, session?: Session) {
  if (session && session.expires <= Date.now())
    throw Error("La sesión ha caducado.");
  const validation = inputError(request);
  if (validation) throw Error(validation);
  const guest = typeof __MODE__ !== "undefined" && __MODE__ === "guest";
  if (guest && session) throw Error("La demo no admite credenciales.");
  const { filename, iac_type } = request;
  const expected = guest
    ? iac_type === "terraform"
      ? "plantilla.tf"
      : "plantilla"
    : filename;
  const code = maskAssignments(request.code);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (session) headers.Authorization = "Bearer " + session.token;
  else headers["X-Preflight"] = "audit";
  const body = JSON.stringify(
    guest ? { iac_type, code } : { filename, iac_type, code },
  );
  const remote =
    Boolean(session) || (typeof __MODE__ !== "undefined" && __MODE__ === "aws");
  const uncertain =
    "No pudimos confirmar el resultado. Consulta el historial antes de repetir la auditoría.";
  let response: Response;
  try {
    if (guest) {
      // CloudFront OAC firma el POST con la huella de los mismos bytes que enviamos.
      const bytes = new TextEncoder().encode(body);
      const digest = await crypto.subtle.digest("SHA-256", bytes);
      headers["X-Amz-Content-Sha256"] = Array.from(new Uint8Array(digest))
        .map((value) => value.toString(16).padStart(2, "0"))
        .join("");
    }
    response = await fetch(
      guest
        ? "/guest/audit"
        : session
          ? session.config.api + "/web/audit"
          : "/api/audit",
      {
        method: "POST",
        headers,
        redirect: "error",
        credentials: "omit",
        body,
        signal: AbortSignal.timeout(40000),
        cache: "no-store",
      },
    );
  } catch {
    throw Error(remote ? uncertain : "No se pudo completar el análisis.");
  }
  if (!response.ok) {
    await response.body?.cancel();
    if (response.status === 401 || response.status === 403)
      throw Error(
        guest
          ? "La demo no admite solicitudes en este momento."
          : "Acceso rechazado. Revisa tu sesión.",
      );
    if ([400, 413, 422].includes(response.status))
      throw Error(
        "Revisa la sintaxis, el tamaño y los datos sensibles de la plantilla.",
      );
    if (remote && [502, 504].includes(response.status)) throw Error(uncertain);
    if (response.status === 429)
      throw Error(
        guest
          ? "Hay una auditoría en curso o se alcanzó el límite de la demo. Consulta la guía rápida."
          : "Hay demasiadas solicitudes. Inténtalo más tarde.",
      );
    throw Error("No se pudo completar el análisis.");
  }
  const result = await readJson(response, session ? 262144 : 524288);
  if (
    !valid(result, request.code.split(/\r\n?|\n/).length) ||
    result.filename !== expected ||
    (guest && result.audit_details?.analysis !== "static") ||
    result.iac_type !== iac_type ||
    (typeof __MODE__ !== "undefined" &&
      (guest || __MODE__ === "local") !==
        (result.report_download_url === "")) ||
    (session &&
      (!result.report_download_url ||
        !new URL(result.report_download_url).hostname.startsWith(
          session.config.bucket + ".s3.",
        )))
  )
    throw Error("El informe recibido no cumple el contrato de la API.");
  return guest ? ({ ...result, filename } as Result) : (result as Result);
}
