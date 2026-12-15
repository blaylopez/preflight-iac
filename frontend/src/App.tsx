import { useRef, useState, useEffect } from "react";
import {
  ArrowDown,
  ArrowUp,
  ListChecks,
  BookOpen,
  Braces,
  ChevronDown,
  CircleHelp,
  Cloud,
  ScanLine,
  FileCheck2,
  ChartNoAxesColumn,
  CodeXml,
  FileCode2,
  FileUp,
  Layers,
  LoaderCircle,
  LockKeyhole,
  Maximize2,
  Minimize2,
  Play,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import type { Session } from "./services/web";
import { examples } from "./data/demoSamples";
import { Editor, type EditorHandle } from "./features/iac-editor/Editor";
import { useTemplateFile } from "./features/iac-editor/useTemplateFile";
import { useHistory } from "./features/audit-history/AuditHistoryPanel";
import { summary } from "./services/history";
import { Results, type ResultHandle } from "./features/scorecard/Results";
import { inputError, runAudit } from "./services/auditApi";
import {
  languages,
  type Kind,
  type Result,
  type SourceEntry,
  type AuditRequest,
} from "./types/audit";

declare const __MODE__: "aws" | "hosted" | "local" | "guest";
const guest = __MODE__ === "guest";
const local = guest || __MODE__ === "local";
function ExampleIcon({ id }: { id: number }) {
  if (id === 0)
    return (
      <svg
        width={24}
        height={25}
        viewBox="0 0 26 28"
        fill="currentColor"
        aria-hidden
      >
        <path d="M1 1 8.4 5.2v8.5L1 9.5zm8.5 4.9 7.4 4.2v8.5l-7.4-4.2zm0 9.9 7.4 4.2v8l-7.4-4.2zM18 10.1l7.4-4.2v8.5L18 18.6z" />
      </svg>
    );
  return id === 1 ? <Layers size={23} /> : <ShieldCheck size={23} />;
}
function App({ session, logout }: { session?: Session; logout?: () => void }) {
  const [doc, setDoc] = useState<AuditRequest>(examples[0]);
  const [version, reload] = useState(0);
  const [expanded, expand] = useState(false);
  const [snapshot, show] = useState<{
    result: Result;
    original: AuditRequest;
  }>();
  const recent = useHistory(local, session);
  const [busy, setBusy] = useState(false);
  const [error, warn] = useState("");
  const file = useRef<HTMLInputElement>(null);
  const guide = useRef<HTMLDialogElement>(null);
  const output = useRef<HTMLDivElement>(null);
  const editor = useRef<EditorHandle>(null);
  const results = useRef<ResultHandle>(null);
  const [entry, setEntry] = useState<SourceEntry>();
  const [active, setActive] = useState<number>();
  const { filename, code, iac_type } = doc;
  const stale =
    !!snapshot &&
    (code !== snapshot.original.code ||
      filename !== snapshot.original.filename ||
      iac_type !== snapshot.original.iac_type);
  const findings = stale ? undefined : snapshot?.result.static_findings;
  const located = findings?.flatMap((f, i) => (f.line_number ? [i] : [])) ?? [];
  const current = active === undefined ? undefined : findings?.[active];
  function jump(entry: SourceEntry) {
    if (busy || stale) return;
    setActive(undefined);
    setEntry(entry);
    editor.current?.focusLine(entry.line);
  }
  function goTo(index: number) {
    const line = findings?.[index]?.line_number;
    if (!line || busy) return;
    setEntry(undefined);
    setActive(index);
    editor.current?.focusLine(line);
  }
  function step(direction: number) {
    const count = located.length;
    if (!count) return;
    const pos =
      active === undefined ? (direction > 0 ? -1 : 0) : located.indexOf(active);
    goTo(located[(pos + count + direction) % count]);
  }
  useEffect(() => {
    if (!snapshot || guide.current?.open) return;
    output.current?.focus({ preventScroll: true });
    output.current?.scrollIntoView({
      block: window.innerWidth < 900 ? "start" : "nearest",
    });
  }, [snapshot]);
  const count = [...code].length;
  const lines = code.split("\n").length;
  function update(change: Partial<AuditRequest>, replace = false) {
    if (busy) return;
    setActive(undefined);
    setEntry(undefined);
    upload.cancel();
    setDoc((prev) => ({ ...prev, ...change }));
    warn("");
    if (replace) reload((v) => v + 1);
  }
  const upload = useTemplateFile(busy, (request) => update(request, true));
  const locked = busy || upload.notice.pending;
  async function audit() {
    if (locked || guide.current?.open) return;
    upload.cancel();
    const payload = { filename, code, iac_type };
    const validation = inputError(payload);
    if (validation) {
      expand(false);
      warn(validation);
      window.scrollTo({ top: 0 });
      return;
    }
    setActive(undefined);
    setEntry(undefined);
    setBusy(true);
    show(undefined);
    warn("");
    expand(false);
    if (window.innerWidth < 900)
      output.current?.scrollIntoView({ block: "start" });
    try {
      const result = await runAudit(payload, session);
      show({ result, original: payload });
      recent.refresh(summary(result));
    } catch (e) {
      warn(e instanceof Error ? e.message : "No se pudo conectar con la API.");
      window.scrollTo({ top: 0 });
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    function shortcut(e: KeyboardEvent) {
      if (guide.current?.open) return;
      if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && !e.repeat) {
        e.preventDefault();
        e.stopPropagation();
        void audit();
      }
      if (e.key === "Escape") expand(false);
    }
    window.addEventListener("keydown", shortcut, true);
    return () => window.removeEventListener("keydown", shortcut, true);
  });
  return (
    <>
      <nav inert={expanded}>
        <div className="wrap row">
          <div className="brand">
            <img src="/plane.svg" alt="" width={33} height={33} />
            PreFlight <strong>IaC</strong>
          </div>
          <div className="flex items-center gap-5">
            <span className="mode">
              <i />
              {guest
                ? "Demo · Sin cuenta"
                : local
                  ? "Modo local"
                  : __MODE__ === "aws"
                    ? "AWS · IAM"
                    : "AWS · Web"}
            </span>
            {logout && (
              <button className="help logout" onClick={logout}>
                Salir
              </button>
            )}
            <button
              className="help"
              aria-label="Guía rápida"
              onClick={() => {
                guide.current?.showModal();
                guide.current?.scrollTo(0, 0);
              }}
            >
              <CircleHelp size={17} />
              Guía rápida
            </button>
          </div>
        </div>
      </nav>
      <main className="wrap">
        <div className="hero row" inert={expanded}>
          <div>
            <h1>
              Auditoría de <em>infraestructura</em>
            </h1>
            <p>
              {guest
                ? "Usa archivos sin secretos. Al auditar, el motor local recibe el código y aplica 12 reglas."
                : "Detecta riesgos y estima costos antes de desplegar en AWS."}
            </p>
          </div>
          <button
            className="primary"
            aria-keyshortcuts="Control+Enter Meta+Enter"
            disabled={locked}
            onClick={audit}
          >
            {busy ? (
              <LoaderCircle className="spin" size={17} />
            ) : (
              <Play fill="currentColor" size={15} />
            )}
            {busy ? "Auditando…" : "Ejecutar auditoría"}
            <kbd>Ctrl ↵</kbd>
          </button>
        </div>
        {error && (
          <div role="alert" className="alert" inert={expanded}>
            {error}
            <button aria-label="Cerrar error" onClick={() => warn("")}>
              <X size={16} />
            </button>
          </div>
        )}
        <section className="sample-bar" aria-label="Ejemplos" inert={expanded}>
          <span className="eyebrow examplesLabel">Ejemplos</span>
          <div className="examples">
            {examples.map((ex, i) => {
              const active =
                ex.code === code &&
                ex.iac_type === iac_type &&
                ex.filename === filename;
              return (
                <button
                  key={ex.filename}
                  disabled={busy}
                  aria-pressed={active}
                  title={ex.hint}
                  onClick={() => update(ex, true)}
                >
                  <ExampleIcon id={i} />
                  {ex.name}
                </button>
              );
            })}
          </div>
        </section>
        <div className="workspace">
          <section
            ref={upload.source}
            className={"panel source " + (expanded ? "expanded" : "")}
            aria-label="Editor IaC"
            onKeyDownCapture={(event) => {
              if (
                event.key === "F8" &&
                located.length &&
                !event.altKey &&
                !event.metaKey &&
                !event.ctrlKey
              ) {
                event.preventDefault();
                event.stopPropagation();
                step(event.shiftKey ? -1 : 1);
              }
            }}
          >
            {upload.dragging && (
              <div className="drop-target">
                <FileUp size={32} aria-hidden />
                <strong>Suelta un archivo para reemplazar el código</strong>
                <span>.tf · .yaml · .yml · .json</span>
              </div>
            )}
            <header className="panel-head">
              <h2>
                <CodeXml size={18} />
                Editor IaC
              </h2>
              <div className="flex items-center gap-3">
                <button
                  className="tool"
                  disabled={busy}
                  title="Elige un archivo o arrástralo al editor"
                  onClick={() => file.current?.click()}
                >
                  <FileUp size={16} />
                  Cargar archivo
                </button>
                <input
                  type="file"
                  ref={file}
                  accept=".tf,.yaml,.yml,.json"
                  hidden
                  onChange={(e) => {
                    if (e.target.files?.length)
                      void upload.open(e.target.files);
                    e.target.value = "";
                  }}
                />
                <button
                  disabled={busy}
                  className="icon"
                  title={expanded ? "Restaurar editor" : "Ampliar editor"}
                  aria-expanded={expanded}
                  aria-label={expanded ? "Restaurar editor" : "Ampliar editor"}
                  onClick={() => expand(!expanded)}
                >
                  {expanded ? <Minimize2 size={16} /> : <Maximize2 size={16} />}
                </button>
              </div>
            </header>
            <div className="filebar">
              <FileCode2 size={16} />
              <input
                aria-label="Nombre del archivo"
                spellCheck={false}
                disabled={busy}
                maxLength={120}
                value={filename}
                onChange={(e) => update({ filename: e.target.value })}
              />
              <label>
                <select
                  aria-label="Lenguaje de infraestructura"
                  value={iac_type}
                  disabled={busy}
                  onChange={(e) => {
                    const kind = e.target.value as Kind;
                    update({
                      iac_type: kind,
                      filename:
                        kind === "terraform" ? "main.tf" : "template.yaml",
                    });
                  }}
                >
                  {Object.entries(languages).map(([value, name]) => (
                    <option key={value} value={value}>
                      {name}
                    </option>
                  ))}
                </select>
                <ChevronDown size={14} />
              </label>
              <button
                className="icon"
                disabled={busy || !code}
                title="Limpiar código"
                aria-label="Limpiar código"
                onClick={() => update({ code: "" })}
              >
                <Trash2 size={15} />
              </button>
            </div>
            <div className="file-notice" role="status" aria-atomic="true">
              {upload.notice.message &&
                !upload.notice.error &&
                upload.notice.message}
            </div>
            {upload.notice.error && (
              <div className="file-notice rejected" role="alert">
                {upload.notice.message}
              </div>
            )}
            <p id="editor-hint" className="sr-only">
              Control o Comando más Enter para auditar. Con hallazgos, F8 avanza
              y Mayús más F8 retrocede.
            </p>
            <Editor
              ref={editor}
              findings={findings}
              key={version}
              format={
                iac_type === "terraform"
                  ? "terraform"
                  : filename.toLowerCase().endsWith(".json")
                    ? "json"
                    : "yaml"
              }
              code={code}
              onChange={(code) => update({ code })}
              disabled={busy}
            />
            {(entry || located.length > 0) && (
              <div
                className="finding-nav"
                role="group"
                aria-label={
                  entry ? "Evidencia y hallazgos" : "Recorrer hallazgos"
                }
              >
                {entry ? (
                  <button
                    className="back-finding"
                    onClick={() => {
                      expand(false);
                      results.current?.reveal(entry.id);
                      setEntry(undefined);
                    }}
                  >
                    <ArrowDown size={16} aria-hidden /> Volver a {entry.id} ·
                    Línea {entry.line}
                  </button>
                ) : (
                  <button
                    className="back-finding"
                    onClick={() => {
                      expand(false);
                      results.current?.reveal(active ?? located[0]);
                    }}
                    aria-label={
                      current
                        ? "Volver al hallazgo " +
                          current.rule_id +
                          " · Línea " +
                          current.line_number
                        : "Ver " +
                          located.length +
                          (located.length === 1 ? " hallazgo" : " hallazgos") +
                          " en resultados"
                    }
                  >
                    <ListChecks size={16} aria-hidden />
                    {current
                      ? current.rule_id + " · Línea " + current.line_number
                      : located.length +
                        (located.length === 1 ? " hallazgo" : " hallazgos")}
                  </button>
                )}
                {located.length > 0 && (
                  <>
                    <span className="nav-count">
                      {active !== undefined &&
                        located.indexOf(active) + 1 + " / " + located.length}
                    </span>
                    <button
                      aria-label="Hallazgo anterior"
                      title="Anterior (Mayús + F8)"
                      aria-keyshortcuts="Shift+F8"
                      onClick={() => step(-1)}
                    >
                      <ArrowUp size={17} aria-hidden />
                    </button>
                    <button
                      aria-label="Hallazgo siguiente"
                      title="Siguiente (F8)"
                      aria-keyshortcuts="F8"
                      onClick={() => step(1)}
                    >
                      <ArrowDown size={17} aria-hidden />
                    </button>
                  </>
                )}
              </div>
            )}
            <div className="source-foot">
              <span>
                {lines} {lines === 1 ? "línea" : "líneas"}
              </span>
              <span className="drop-hint">Arrastra aquí un archivo</span>
              <span className={count > 25000 ? "excess" : ""}>
                {count.toLocaleString("es-ES")} / 25.000 caracteres
              </span>
            </div>
            <div className="editor-actions">
              <button
                disabled={busy}
                onClick={() => {
                  expand(false);
                  requestAnimationFrame(() => {
                    output.current?.focus({ preventScroll: true });
                    output.current?.scrollIntoView({ block: "start" });
                  });
                }}
              >
                <ArrowDown size={15} aria-hidden /> Ir a resultados
              </button>
              <button className="primary" disabled={locked} onClick={audit}>
                <Play size={14} aria-hidden /> {busy ? "Auditando…" : "Auditar"}
              </button>
            </div>
          </section>
          <div className="sr-only" role="status" aria-atomic="true">
            {busy
              ? "Auditoría en curso."
              : entry
                ? entry.id + ", " + entry.resource + ", línea " + entry.line
                : current
                  ? current.rule_id +
                    ", " +
                    current.title +
                    ", línea " +
                    current.line_number
                  : findings
                    ? "Auditoría completada. Hallazgos: " + findings.length
                    : ""}
          </div>
          <div
            ref={output}
            className="output"
            tabIndex={-1}
            inert={expanded}
            role="region"
            aria-label="Panel de auditoría"
          >
            <button
              className="return-editor"
              disabled={busy}
              onClick={() => editor.current?.focus()}
            >
              <ArrowUp size={15} aria-hidden /> Volver al editor
            </button>
            <Results
              ref={results}
              goTo={goTo}
              jump={jump}
              r={snapshot?.result}
              original={snapshot?.original.code ?? ""}
              stale={stale}
              busy={busy}
              local={local}
              recent={recent}
            />
          </div>
        </div>
        <footer>
          <LockKeyhole size={14} />
          {guest
            ? "Sin Nova. El historial se borra al recargar."
            : local
              ? "Análisis local sin enviar datos a AWS."
              : "Solo usa plantillas sin credenciales ni datos sensibles."}
          <span>PreFlight IaC · v0.2</span>
        </footer>
      </main>
      <dialog ref={guide} aria-label="Guía rápida">
        <div className="row">
          <h2>
            <BookOpen size={20} aria-hidden />
            Guía rápida
          </h2>
          <button
            className="icon"
            aria-label="Cerrar guía"
            onClick={() => guide.current?.close()}
          >
            <X size={20} />
          </button>
        </div>
        <h3>
          <Braces size={17} aria-hidden />
          1. Prepara el código
        </h3>
        <p>
          Pega código, elige un ejemplo o arrastra un archivo .tf, .yaml, .yml o
          .json para reemplazar el contenido. Usa UTF-8 y hasta 25.000
          caracteres sin secretos.
        </p>
        <h3>
          <Cloud size={17} aria-hidden />
          2. Ejecuta la auditoría
        </h3>
        <p>
          Pulsa Ctrl + Enter o ⌘ + Enter.{" "}
          {guest
            ? "Puedes ejecutar una auditoría a la vez y hasta seis por minuto. La demo admite 100 intentos en 30 minutos. El nombre del archivo se queda en esta pestaña."
            : local
              ? "El modo local aplica 12 controles, estima costos parciales y propone cambios por reglas sin usar AWS ni Nova."
              : "La API verifica tu identidad. Si Bedrock está habilitado, Nova puede evaluar entradas de hasta 12.000 caracteres. Comprueba en Resumen si se usaron solo reglas."}
        </p>
        <h3>
          <ScanLine size={17} aria-hidden />
          3. Comprueba las evidencias
        </h3>
        <p>
          Abre un hallazgo y pulsa «Ir a línea». F8 avanza y Mayús + F8
          retrocede. En SAM y CloudFormation, filtra Evidencias por permisos o
          retención y busca por ID, recurso o propiedad. Pulsa una línea y usa
          «Volver» para regresar.
          {!guest && " Comprueba cada cita de Nova en el código."}
        </p>
        <h3>
          <ChartNoAxesColumn size={17} aria-hidden />
          4. Contrasta los costos
        </h3>
        <p>
          «Costo parcial al mes» incluye tarifas de lista y supuestos.
          {!guest && " La proyección de Nova aparece aparte."} Ninguna cifra
          representa tu factura.
        </p>
        <h3>
          <FileCheck2 size={17} aria-hidden />
          5. Revisa el cambio y el informe
        </h3>
        <p>
          En Código, revisa la propuesta aunque no queden controles activos. El
          puntaje corresponde al original. Si editas, vuelve a auditar. Revisa
          el Markdown antes de compartirlo porque puede contener código.
        </p>
      </dialog>
    </>
  );
}
export default App;
