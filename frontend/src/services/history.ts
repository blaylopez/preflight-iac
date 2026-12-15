import { languages, riskLabels, type Result } from "../types/audit.ts";
import type { Session } from "./web.ts";
import { boundedText, readJson } from "./response.ts";
import { containsCredential } from "./privacy.ts";

export type Entry = Pick<
  Result,
  | "audit_id"
  | "timestamp"
  | "filename"
  | "iac_type"
  | "overall_score"
  | "risk_level"
> & { findings_count: number; savings?: number };
type StoredSummary = Omit<Entry, "savings"> &
  Pick<Result, "ai_summary" | "estimated_monthly_cost_usd">;

export function summary(r: Result): Entry {
  return asEntry({ ...r, findings_count: r.static_findings.length });
}

function asEntry(r: StoredSummary): Entry {
  const { audit_id, timestamp, filename, iac_type, overall_score, risk_level } =
    r;
  const savings = r.ai_summary.startsWith("Solo análisis estático")
    ? undefined
    : r.estimated_monthly_cost_usd.potential_savings;
  return {
    audit_id,
    timestamp,
    filename,
    iac_type,
    overall_score,
    risk_level,
    findings_count: r.findings_count,
    savings,
  };
}
export function entries(data: unknown): Entry[] {
  const d = data as {
    count: number;
    audits: StoredSummary[];
  };
  const invalid = () => Error("El historial recibido no es válido.");
  if (!Array.isArray(d?.audits) || d.count !== d.audits.length || d.count > 15)
    throw invalid();
  const ids = new Set<string>();
  return d.audits.map((r) => {
    const savings = r?.estimated_monthly_cost_usd?.potential_savings;
    if (
      !r ||
      typeof r.audit_id !== "string" ||
      !/^aud_[a-f0-9]{32}$/.test(r.audit_id) ||
      ids.has(r.audit_id) ||
      !boundedText(r.filename, 240) ||
      !/^[\p{L}\p{N}_-][\p{L}\p{N}_ .-]{0,119}$/u.test(r.filename) ||
      containsCredential(r.filename) ||
      !boundedText(r.timestamp, 40) ||
      !Number.isFinite(Date.parse(r.timestamp)) ||
      typeof r.iac_type !== "string" ||
      typeof r.risk_level !== "string" ||
      !Object.hasOwn(languages, r.iac_type) ||
      !Object.hasOwn(riskLabels, r.risk_level) ||
      !Number.isInteger(r.overall_score) ||
      r.overall_score < 0 ||
      r.overall_score > 100 ||
      !Number.isInteger(r.findings_count) ||
      r.findings_count < 0 ||
      r.findings_count > 12 ||
      !boundedText(r.ai_summary, 4096) ||
      containsCredential(r.ai_summary) ||
      savings > 1e9 ||
      !Number.isFinite(savings) ||
      savings < 0
    )
      throw invalid();
    ids.add(r.audit_id);
    return asEntry(r);
  });
}

export async function history(session?: Session, signal?: AbortSignal) {
  const headers: Record<string, string> = {};
  if (session) {
    if (session.expires <= Date.now()) throw Error("Sesión caducada.");
    headers.Authorization = "Bearer " + session.token;
  } else headers["X-Preflight"] = "history";
  const response = await fetch(
    session ? session.config.api + "/web/audits" : "/api/audits",
    {
      headers,
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      signal: AbortSignal.any([
        AbortSignal.timeout(14000),
        ...(signal ? [signal] : []),
      ]),
    },
  );
  if (!response.ok) throw Error("No se pudo consultar el historial.");
  return entries(await readJson(response, 262144));
}
