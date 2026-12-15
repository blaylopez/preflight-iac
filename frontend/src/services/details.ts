import type { PriceReference, Result } from "../types/audit.ts";
import { containsCredential } from "./privacy.ts";
import { boundedText } from "./response.ts";

export function exact(obj: unknown, names: string[]) {
  return (
    !!obj &&
    typeof obj === "object" &&
    !Array.isArray(obj) &&
    Object.keys(obj).length === names.length &&
    names.every((k) => Object.hasOwn(obj, k))
  );
}
export function displayText(text: unknown, max: number): text is string {
  return boundedText(text, max) && !!text.trim() && !containsCredential(text);
}

export const ruleId = (id: unknown) =>
  typeof id === "string" &&
  /^(?:SEC-00[1-6]|FIN-00[1-4]|REL-001|PERF-001)$/.test(id);
const decimal = (value: unknown) =>
  typeof value === "string" &&
  /^(?:0|[1-9]\d{0,15})(?:\.\d{1,18})?$/.test(value);
// Hasta 8 decimales de GB-segundo por 10 de tarifa. Redondear solo la suma, como Decimal.
const scale = 10n ** 18n;
function units(value: string) {
  const [whole, part = ""] = value.split(".");
  return BigInt(whole + part.padEnd(18, "0"));
}
function validPrices(p: PriceReference) {
  if (
    !exact(p, [
      "region",
      "escenario",
      "publicaciones",
      "subtotal_usd",
      "partidas",
      "supuestos",
      "alcance",
    ]) ||
    !displayText(p.region, 32) ||
    !/^[a-z]{2}-[a-z]+-\d+$/.test(p.region) ||
    !displayText(p.escenario, 512) ||
    !displayText(p.alcance, 512) ||
    !decimal(p.subtotal_usd) ||
    !/\.\d{6}$/.test(p.subtotal_usd) ||
    !Array.isArray(p.publicaciones) ||
    !p.publicaciones.length ||
    p.publicaciones.length > 24 ||
    !p.publicaciones.every(
      (date) =>
        typeof date === "string" &&
        /^\d{4}-\d\d-\d\d$/.test(date) &&
        Number.isFinite(Date.parse(date)),
    ) ||
    !Array.isArray(p.supuestos) ||
    p.supuestos.length > 24 ||
    !p.supuestos.every((s) => displayText(s, 256)) ||
    !Array.isArray(p.partidas) ||
    !p.partidas.length ||
    p.partidas.length > 24
  )
    return false;
  let total = 0n;
  const seen = new Set<string>();
  for (const item of p.partidas) {
    if (
      !exact(item, [
        "sku",
        "servicio",
        "concepto",
        "unidad",
        "cantidad",
        "tarifa_usd",
        "usd",
      ]) ||
      !displayText(item.sku, 16) ||
      !/^[A-Z0-9]{16}$/.test(item.sku) ||
      seen.has(item.sku) ||
      !displayText(item.servicio, 64) ||
      !displayText(item.concepto, 128) ||
      !displayText(item.unidad, 64) ||
      ![item.cantidad, item.tarifa_usd, item.usd].every(decimal) ||
      units(item.cantidad) * units(item.tarifa_usd) !== units(item.usd) * scale
    )
      return false;
    seen.add(item.sku);
    total += units(item.usd);
  }
  const micro = scale / 1000000n;
  const whole = total / micro;
  const twice = 2n * (total % micro);
  const roundUp = twice > micro || (twice === micro && whole % 2n === 1n);
  return (whole + BigInt(roundUp)) * micro === units(p.subtotal_usd);
}

export function validDetails(r: Result, lineCount: number) {
  const d = r.audit_details;
  if (
    !d ||
    !exact(d, [
      "analysis",
      "controls",
      "sources",
      "truncated",
      "unknown_citations",
      "prices",
      "proposal",
    ]) ||
    !["static", "nova"].includes(d.analysis) ||
    (d.analysis === "static") !==
      r.ai_summary.startsWith("Solo análisis estático") ||
    (r.report_download_url === "" && d.analysis !== "static") ||
    !d.controls ||
    typeof d.controls !== "object" ||
    Array.isArray(d.controls) ||
    Object.keys(d.controls).length !== 12 ||
    !Object.entries(d.controls).every(
      ([id, title]) => ruleId(id) && displayText(title, 256),
    ) ||
    r.static_findings.some((f) => d.controls[f.rule_id] !== f.title) ||
    typeof d.truncated !== "boolean" ||
    typeof d.unknown_citations !== "boolean" ||
    (d.unknown_citations && d.analysis !== "nova") ||
    !Array.isArray(d.sources) ||
    d.sources.length > 24 ||
    (d.truncated && d.sources.length !== 24) ||
    (r.iac_type === "terraform" && d.sources.length > 0) ||
    !d.sources.every(
      (s, i) =>
        exact(s, ["id", "line", "resource", "detail", "cited"]) &&
        s.id === "E" + (i + 1) &&
        Number.isSafeInteger(s.line) &&
        s.line >= 1 &&
        s.line <= lineCount &&
        displayText(s.resource, 64) &&
        /^(?:[a-zA-Z][a-zA-Z0-9]{0,63}|\(identificador omitido\))$/.test(
          s.resource,
        ) &&
        !/\d{12}/.test(s.resource) &&
        displayText(s.detail, 256) &&
        typeof s.cited === "boolean" &&
        (!s.cited || d.analysis === "nova"),
    ) ||
    (d.prices !== null && !validPrices(d.prices))
  )
    return false;
  const p = d.proposal;
  if (!r.remediated_code) return p === null;
  const before = new Set(r.static_findings.map((f) => f.rule_id));
  return (
    !!p &&
    exact(p, ["origin", "remaining"]) &&
    (p.origin === "rules" || (p.origin === "nova" && d.analysis === "nova")) &&
    Array.isArray(p.remaining) &&
    p.remaining.length < before.size &&
    new Set(p.remaining).size === p.remaining.length &&
    p.remaining.every((id) => before.has(id))
  );
}
