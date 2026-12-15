import {
  useEffect,
  useImperativeHandle,
  useState,
  useRef,
  type Ref,
} from "react";
import {
  Check,
  ChevronDown,
  Download,
  ScanLine,
  FileCheck2,
  ShieldCheck,
  Braces,
  Network,
  History,
  ChartNoAxesColumn,
  ArrowDownToLine,
} from "lucide-react";
import { type Result, pillars, riskLabels } from "../../types/audit";
import { ArchDiagramPanel } from "../arch-diagram/ArchDiagramPanel";
import {
  AuditHistoryPanel,
  type useHistory,
} from "../audit-history/AuditHistoryPanel";
import { Remediation } from "../remediation/Remediation";
import { Transparency, type SourceFocus } from "./Transparency";
import type { SourceEntry } from "../../types/audit";
import { FlightStack } from "./FlightStack";

const money = (n: number) =>
  n.toLocaleString("en-US", { style: "currency", currency: "USD" });
const stages = [
  "Escaneo estático",
  "Evaluación y costos",
  "Generación del informe",
];
function Intro({ busy, local }: { busy: boolean; local: boolean }) {
  const [stage, setStage] = useState(0);
  useEffect(() => {
    if (!busy) {
      setStage(0);
      return;
    }
    const timers = [
      setTimeout(() => setStage(1), local ? 450 : 1300),
      setTimeout(() => setStage(2), local ? 950 : 4500),
    ];
    return () => timers.forEach(clearTimeout);
  }, [busy, local]);
  return (
    <div className="intro">
      <FlightStack busy={busy} />
      <h3>{busy ? "Analizando infraestructura…" : "Listo para el análisis"}</h3>
      <p>
        {busy
          ? "El tiempo puede variar según la plantilla."
          : "Revisa el código del editor y ejecuta la auditoría para ver los hallazgos."}
      </p>
      <div className="steps">
        {stages.map((label, i) => {
          const Icon = [ScanLine, ShieldCheck, FileCheck2][i];
          return (
            <div key={label} className={busy && i === stage ? "active" : ""}>
              <Icon size={17} />
              <span>{local && i === 1 ? "Evaluación de riesgos" : label}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
type GoTo = (index: number) => void;
type Jump = (entry: SourceEntry) => void;
export type ResultHandle = { reveal: (target: number | string) => void };
function Summary({
  r,
  goTo,
  jump,
  reveal,
  focus,
}: {
  focus?: SourceFocus;
  r: Result;
  goTo?: GoTo;
  jump?: Jump;
  reveal: (target: number | string) => void;
}) {
  const details = useRef<HTMLDivElement>(null);
  const c = r.estimated_monthly_cost_usd;
  const citations = r.audit_details?.sources.filter((s) => s.cited).length ?? 0;
  const staticOnly = r.audit_details
    ? r.audit_details.analysis === "static"
    : r.ai_summary.startsWith("Solo análisis estático");
  const critical = r.static_findings.filter(
    (f) => f.severity === "CRITICAL",
  ).length;
  const high = r.static_findings.filter((f) => f.severity === "HIGH").length;
  return (
    <>
      <div className="overview">
        <div className={"score " + r.risk_level}>
          <div
            className="ring"
            style={{
              background:
                "conic-gradient(var(--risk) " +
                r.overall_score +
                "%, var(--track) 0)",
            }}
          >
            <div>
              <b>{r.overall_score}</b>
              <small>/100</small>
            </div>
          </div>
          <div>
            <span className="eyebrow">
              Riesgo {riskLabels[r.risk_level].toLowerCase()} ·{" "}
              {staticOnly ? "Solo reglas" : "Reglas + IA"}
            </span>
            <h3>
              {r.static_findings.length === 0
                ? "Sin hallazgos estáticos"
                : r.static_findings.length === 1
                  ? "1 control activado"
                  : r.static_findings.length + " controles activados"}
            </h3>
            <p>
              {r.static_findings.length ? (
                <>
                  {critical} {critical === 1 ? "crítico" : "críticos"} · {high}{" "}
                  {high === 1 ? "alto" : "altos"}
                </>
              ) : (
                "Requiere revisión manual antes de desplegar."
              )}
            </p>
          </div>
        </div>
        {r.static_findings.length > 0 && (
          <button
            className="jump download"
            onClick={() => {
              const target =
                details.current?.querySelector("summary") ?? details.current;
              target?.focus({ preventScroll: true });
              target?.scrollIntoView({ block: "center" });
            }}
          >
            Ver hallazgos ({r.static_findings.length}) <ChevronDown size={14} />
          </button>
        )}
        {r.audit_details && (
          <Transparency
            data={r.audit_details}
            findings={r.static_findings}
            terraform={r.iac_type === "terraform"}
            jump={jump}
            reveal={reveal}
            focus={focus}
          />
        )}
        <div className="pillars">
          <h4>Pilares Well-Architected</h4>
          {Object.entries(pillars).map(([k, title]) => {
            const v = r.pillar_scores[k as keyof typeof pillars];
            return (
              <div className="pillar" key={k}>
                <span>{title}</span>
                <div>
                  <i
                    style={{
                      width: v + "%",
                      background:
                        v < 40 ? "#fb8586" : v < 80 ? "#ffbe70" : "var(--mint)",
                    }}
                  />
                </div>
                <b>{v}</b>
              </div>
            );
          })}
        </div>
        {!staticOnly && (
          <div className="cost">
            <h4>Proyección de Nova · USD al mes</h4>
            <div className="flex justify-between gap-2">
              {[
                ["Actual", c.current],
                ["Optimizado", c.optimized],
                ["Ahorro potencial", c.potential_savings],
              ].map(([title, n]) => (
                <div key={title}>
                  <small>{title}</small>
                  <b>{money(Number(n))}</b>
                </div>
              ))}
            </div>
          </div>
        )}
        <p className="summary">
          {!staticOnly && <strong>Resumen de Nova · </strong>}
          <span>{r.ai_summary}</span>
        </p>
        {citations > 0 && (
          <button className="jump download" onClick={() => reveal("cited")}>
            <ScanLine size={15} aria-hidden /> Revisar citas de Nova (
            {citations})
          </button>
        )}
      </div>
      <Findings r={r} ref={details} goTo={goTo} />
    </>
  );
}
function Findings({
  r,
  ref,
  goTo,
}: {
  r: Result;
  ref: Ref<HTMLDivElement>;
  goTo?: GoTo;
}) {
  return (
    <div className="findings" ref={ref} tabIndex={-1}>
      <h4>Hallazgos · {r.static_findings.length}</h4>
      {!r.static_findings.length ? (
        <p className="success">
          <Check size={16} /> Ninguno de los 12 controles estáticos se activó.
        </p>
      ) : (
        r.static_findings.map((f, i) => (
          <details key={f.rule_id} open={!i} className={f.severity}>
            <summary>
              <span>
                {f.rule_id} · {riskLabels[f.severity]}
              </span>
              {goTo && f.line_number && <small>Línea {f.line_number}</small>}
              <ChevronDown size={15} aria-hidden />
              <b>{f.title}</b>
            </summary>
            <code>{f.evidence}</code>
            <p>{f.recommendation}</p>
            {goTo && f.line_number && (
              <button
                className="go-line"
                onClick={() => goTo(i)}
                aria-label={
                  "Ir a línea " + f.line_number + " en el editor · " + f.rule_id
                }
              >
                <ScanLine size={15} aria-hidden /> Ir a línea {f.line_number}
              </button>
            )}
          </details>
        ))
      )}
    </div>
  );
}
function DownloadReport({ r }: { r: Result }) {
  const [requested, setRequested] = useState(false);
  function save() {
    const url = URL.createObjectURL(
      new Blob([r.local_report!], { type: "text/markdown;charset=utf-8" }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = "preflight-" + r.audit_id + ".md";
    link.click();
    setRequested(true);
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }
  return (
    <div className="report-action">
      {r.report_download_url ? (
        <a
          className="download"
          href={r.report_download_url}
          onClick={() => setRequested(true)}
          rel="noreferrer"
          referrerPolicy="no-referrer"
        >
          <Download size={15} />
          Descargar reporte
        </a>
      ) : (
        <button className="download" onClick={save}>
          <ArrowDownToLine size={15} />
          Descargar reporte
        </button>
      )}
      <span role="status" className="report-status">
        {requested && "Descarga solicitada"}
      </span>
    </div>
  );
}
export function Results({
  ref,
  goTo,
  jump,
  r,
  busy,
  local,
  original,
  stale,
  recent,
}: {
  ref?: Ref<ResultHandle>;
  goTo: GoTo;
  jump: Jump;
  r?: Result;
  busy: boolean;
  local: boolean;
  original: string;
  stale: boolean;
  recent: ReturnType<typeof useHistory>;
}) {
  const [tab, setTab] = useState(0);
  const panel = useRef<HTMLElement>(null);
  const [target, setTarget] = useState<number | string>();
  useImperativeHandle(
    ref,
    () => ({
      reveal(index) {
        setTab(0);
        setTarget(index);
      },
    }),
    [],
  );
  useEffect(() => {
    if (typeof target !== "number") return;
    const item =
      panel.current?.querySelectorAll<HTMLDetailsElement>(".findings details")[
        target
      ];
    if (item) {
      item.open = true;
      item.querySelector("summary")?.focus({ preventScroll: true });
      item.scrollIntoView({ block: "center" });
    }
    setTarget(undefined);
  }, [target]);
  useEffect(() => setTab(0), [r, busy]);
  return (
    <section
      ref={panel}
      className="panel result"
      aria-label="Resultados"
      aria-busy={busy}
    >
      <header className="panel-head">
        <h2>
          <ChartNoAxesColumn size={19} /> Resultados
        </h2>
        {tab === 3 && !busy ? (
          <span className="tag">{local ? "En memoria" : "Por identidad"}</span>
        ) : r ? (
          <DownloadReport r={r} />
        ) : (
          <span className="tag">
            <i />
            {busy ? "En proceso" : "Sin ejecutar"}
          </span>
        )}
      </header>
      {stale && r && tab !== 3 && (
        <p role="status" className="stale">
          Resultados de {r.filename} antes de los cambios. Vuelve a auditar para
          actualizarlos.
        </p>
      )}
      <div
        className="tabs"
        role="group"
        aria-label="Vistas de la auditoría"
        onKeyDown={(event) => {
          if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key))
            return;
          const buttons = Array.from(
            event.currentTarget.querySelectorAll<HTMLButtonElement>(
              "button:enabled",
            ),
          );
          if (!buttons.length) return;
          event.preventDefault();
          const current = buttons.indexOf(event.target as HTMLButtonElement);
          const next =
            event.key === "Home"
              ? 0
              : event.key === "End"
                ? buttons.length - 1
                : (current +
                    (event.key === "ArrowRight" ? 1 : -1) +
                    buttons.length) %
                  buttons.length;
          buttons[next].focus();
          buttons[next].click();
        }}
      >
        {["Resumen", "Código", "Arquitectura", "Historial"].map((title, i) => {
          const Icon = [ChartNoAxesColumn, Braces, Network, History][i];
          return (
            <button
              aria-pressed={i === tab}
              key={title}
              disabled={busy || (!r && (i === 1 || i === 2))}
              onClick={() => setTab(i)}
            >
              <Icon size={15} />
              {title}
              {i === 3 && recent.items.length > 0 && (
                <span>{recent.items.length}</span>
              )}
            </button>
          );
        })}
      </div>
      {tab === 3 && !busy ? (
        <div className="result-body">
          <AuditHistoryPanel {...recent} />
        </div>
      ) : !r ? (
        <Intro busy={busy} local={local} />
      ) : (
        <div key={tab} className="result-body">
          {tab === 0 ? (
            <Summary
              r={r}
              goTo={stale ? undefined : goTo}
              jump={stale ? undefined : jump}
              reveal={setTarget}
              focus={
                typeof target === "string"
                  ? { target, done: () => setTarget(undefined) }
                  : undefined
              }
            />
          ) : tab === 1 ? (
            <Remediation result={r} original={original} />
          ) : (
            <ArchDiagramPanel result={r} />
          )}
        </div>
      )}
    </section>
  );
}
