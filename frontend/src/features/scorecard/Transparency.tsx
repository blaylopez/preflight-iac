import { Fragment, useEffect, useRef, useState } from "react";
import {
  Search,
  ChevronDown,
  ListChecks,
  ScanLine,
  ChartNoAxesColumn,
  ArrowUpRight,
} from "lucide-react";
import type {
  AuditDetails,
  PriceReference,
  Finding,
  SourceEntry,
} from "../../types/audit";
import "./transparency.css";

function Costs({ prices: p }: { prices: PriceReference }) {
  const items = [...p.partidas].sort((a, b) => Number(b.usd) - Number(a.usd));
  const sum = items.reduce((s, item) => s + Number(item.usd), 0);
  return (
    <>
      <p>
        <strong>AWS Price List · {p.region}</strong> · Catálogos del{" "}
        {p.publicaciones.join(" y ")}.
      </p>
      <p>{p.escenario}</p>
      <ol className="price-lines">
        {items.map((item) => (
          <li key={item.sku}>
            <div>
              <strong>
                {item.servicio} · {item.concepto}
              </strong>
              <b>USD {item.usd}</b>
            </div>
            <svg width="100%" height="4" aria-hidden="true">
              <rect width="100%" height="4" rx="2" fill="var(--track)" />
              <rect
                width={(sum ? (Number(item.usd) / sum) * 100 : 0) + "%"}
                height="4"
                rx="2"
                fill="var(--accent)"
              />
            </svg>
            <span>
              {item.cantidad} {item.unidad} × USD {item.tarifa_usd} por unidad
            </span>
            <code>SKU {item.sku}</code>
          </li>
        ))}
      </ol>
      {p.supuestos.length > 0 && (
        <>
          <strong>Supuestos de uso</strong>
          <ul className="assumptions">
            {p.supuestos.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </>
      )}
      <p>
        {p.alcance} El subtotal se redondea al final. No representa un cargo en
        tu cuenta.
      </p>
    </>
  );
}

export type SourceFocus = { target: string; done: () => void };
const filters = {
  Todas: (_s: SourceEntry) => true,
  Permisos: (s: SourceEntry) => s.detail.startsWith("Statement "),
  Retención: (s: SourceEntry) =>
    /^(RetentionInDays|TimeToLiveSpecification|LifecycleConfiguration)/.test(
      s.detail,
    ),
  Citadas: (s: SourceEntry) => s.cited,
};

function Sources({
  data: d,
  terraform,
  jump,
  focus,
}: {
  data: AuditDetails;
  terraform: boolean;
  jump?: (entry: SourceEntry) => void;
  focus?: SourceFocus;
}) {
  const [filter, setFilter] = useState<keyof typeof filters>("Todas");
  const [query, setQuery] = useState("");
  const list = useRef<HTMLOListElement>(null);
  const term = query.trim().toLowerCase();
  const matches = d.sources.filter(
    (s) =>
      filters[filter](s) &&
      (/^e\d+$/.test(term)
        ? s.id.toLowerCase() === term
        : [s.id, s.resource, s.detail].some((value) =>
            value.toLowerCase().includes(term),
          )),
  );
  useEffect(() => {
    if (!focus) return;
    const panel = list.current?.closest("details");
    if (!panel) return;
    panel.open = true;
    const cited = focus.target === "cited";
    const destination = cited
      ? panel.querySelector<HTMLButtonElement>('[data-filter="Citadas"]')
      : Array.from(
          panel.querySelectorAll<HTMLButtonElement>("[data-entry]"),
        ).find((b) => b.dataset.entry === focus.target);
    if (cited && (filter !== "Citadas" || query)) {
      setFilter("Citadas");
      setQuery("");
      return;
    }
    if (!cited && !destination && jump && (query || filter !== "Todas")) {
      // La entrada de regreso puede haber quedado fuera del filtro.
      setQuery("");
      setFilter("Todas");
      return;
    }
    const node = destination ?? panel.querySelector("summary");
    node?.focus({ preventScroll: true });
    if (cited)
      panel.querySelector("summary")?.scrollIntoView({ block: "start" });
    else node?.scrollIntoView({ block: "center" });
    focus.done();
  }, [focus, query, filter, jump]);
  return (
    <>
      {terraform ? (
        <p>
          El índice de permisos y retención cubre SAM y CloudFormation. En
          Terraform puedes ir al código desde los hallazgos.
        </p>
      ) : !d.sources.length ? (
        <p>
          Sin declaraciones indexadas. Revisa manualmente los permisos y la
          retención.
        </p>
      ) : (
        <>
          <p>
            Índice parcial de permisos y retención. Cada línea señala el valor o
            el inicio del bloque saneado. Revisa condiciones, roles generados y
            filtros de S3 para determinar su efecto.
          </p>
          {d.truncated && (
            <p className="attention">
              Índice truncado a las primeras {d.sources.length} entradas.
            </p>
          )}
        </>
      )}
      {d.analysis === "nova" && d.sources.length > 0 && (
        <p>
          {d.sources.some((s) => s.cited)
            ? "Una cita de Nova identifica una entrada. Verifica si respalda la conclusión."
            : "Nova no citó entradas reconocidas del índice."}
        </p>
      )}
      {d.unknown_citations && (
        <p className="attention">
          El resumen de Nova contiene referencias fuera del índice. Revisa esas
          afirmaciones.
        </p>
      )}
      {d.sources.length > 0 && (
        <>
          <div
            className="source-filters"
            role="group"
            aria-label="Filtrar evidencias"
          >
            {(Object.keys(filters) as (keyof typeof filters)[]).map((name) => {
              const count = d.sources.filter(filters[name]).length;
              return (
                count > 0 && (
                  <button
                    key={name}
                    data-filter={name}
                    aria-pressed={filter === name}
                    onClick={() => setFilter(name)}
                  >
                    {name} <span>{count}</span>
                  </button>
                )
              );
            })}
          </div>
          <label className="source-search">
            <Search size={15} aria-hidden />
            <input
              type="search"
              maxLength={128}
              autoComplete="off"
              spellCheck={false}
              aria-label="Buscar evidencia por identificador, recurso o propiedad"
              placeholder="ID, recurso o propiedad"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
          <div className="source-count" role="status" aria-atomic="true">
            {matches.length
              ? matches.length + " de " + d.sources.length + " evidencias"
              : "Sin coincidencias. Cambia el filtro o la búsqueda."}
          </div>
        </>
      )}
      <ol className="source-lines" ref={list}>
        {matches.map((s) => (
          <li key={s.id}>
            <div>
              <strong>
                <b>{s.id}</b> {s.resource}
              </strong>
              {jump && (
                <button
                  aria-label={
                    "Ir a línea " + s.line + " en el editor · " + s.id
                  }
                  data-entry={s.id}
                  onClick={() => jump(s)}
                >
                  Línea {s.line} <ArrowUpRight size={15} aria-hidden />
                </button>
              )}
            </div>
            <code>
              {s.detail.split(/(?<=[.=])/).map((part, i) => (
                <Fragment key={i}>
                  {i > 0 && <wbr />}
                  {part}
                </Fragment>
              ))}
            </code>
            {s.cited && <span>Citada por Nova</span>}
          </li>
        ))}
      </ol>
    </>
  );
}

export function Transparency({
  data: d,
  findings,
  terraform,
  jump,
  reveal,
  focus,
}: {
  focus?: SourceFocus;
  data: AuditDetails;
  findings: Finding[];
  terraform: boolean;
  jump?: (entry: SourceEntry) => void;
  reveal: (index: number) => void;
}) {
  const rules = Object.entries(d.controls);
  const active = new Map(findings.map((f, i) => [f.rule_id, i]));
  return (
    <section className="transparency" aria-label="Bases de la auditoría">
      <details name="audit-basis">
        <summary>
          <ListChecks size={17} aria-hidden />
          Controles estáticos
          <span className="rule-scale" aria-hidden>
            {rules.map(([id]) => (
              <i key={id} className={active.has(id) ? "hit" : ""} />
            ))}
          </span>
          <b>
            {active.size} / {rules.length}
          </b>
          <ChevronDown size={15} aria-hidden />
        </summary>
        <p>
          Cada regla cuenta una vez aunque afecte a varios recursos. Si no se
          activa, puede que no aplique o que no detecte el problema.
        </p>
        {[true, false].map((hit) => {
          const group = rules.filter(([id]) => active.has(id) === hit);
          return (
            group.length > 0 && (
              <div className="rule-group" key={String(hit)}>
                <h4>
                  {hit ? "Activados" : "Sin activar"} · {group.length}
                </h4>
                <ul>
                  {group.map(([id, title]) => (
                    <li key={id}>
                      {hit ? (
                        <button onClick={() => reveal(active.get(id)!)}>
                          <code>{id}</code>
                          {title}
                          <ArrowUpRight size={15} aria-hidden />
                        </button>
                      ) : (
                        <span>
                          <code>{id}</code>
                          {title}
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )
          );
        })}
      </details>
      <details name="audit-basis" className="sources">
        <summary>
          <ScanLine size={17} aria-hidden />
          Evidencias
          <b>
            {terraform
              ? "Sin índice"
              : d.sources.length + (d.truncated ? "+" : "")}
          </b>
          <ChevronDown size={15} aria-hidden />
        </summary>
        <Sources data={d} terraform={terraform} jump={jump} focus={focus} />
      </details>
      <details name="audit-basis">
        <summary>
          <ChartNoAxesColumn size={17} aria-hidden />
          Costo parcial al mes
          <b>{d.prices ? "USD " + d.prices.subtotal_usd : "Sin datos"}</b>
          <ChevronDown size={15} aria-hidden />
        </summary>
        {d.prices ? (
          <Costs prices={d.prices} />
        ) : (
          <p>
            Sin tarifas de referencia para esta región o estos recursos. El
            costo se desconoce.
          </p>
        )}
      </details>
    </section>
  );
}
