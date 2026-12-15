import { Check, Copy, FileCode2 } from "lucide-react";
import { useState } from "react";
import { CodeDiffView } from "./CodeDiffView";
import { Editor } from "../iac-editor/Editor";
import type { Result } from "../../types/audit";
export function Remediation({
  result: r,
  original,
}: {
  result: Result;
  original: string;
}) {
  const [diff, toggle] = useState(true);
  const [message, set] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(r.remediated_code);
      set("Copiado");
    } catch {
      set("Selecciona el código y cópialo manualmente.");
    }
  }
  const proposal = r.audit_details?.proposal;
  if (!r.remediated_code)
    return (
      <div className="placeholder">
        <FileCode2 size={30} />
        <h3>No hay cambios propuestos</h3>
        <p>
          {r.ai_summary.startsWith("Solo análisis")
            ? "No hay una corrección automática para esta plantilla. Consulta los hallazgos del resumen."
            : "No se recibió una propuesta que pasara los controles de validación."}
        </p>
      </div>
    );
  return (
    <div className="proposal">
      <div className="row">
        <div className="switch">
          <button aria-pressed={diff} onClick={() => toggle(true)}>
            Vista diff
          </button>
          <button aria-pressed={!diff} onClick={() => toggle(false)}>
            Código limpio
          </button>
        </div>
        <button className="download" onClick={copy}>
          {message === "Copiado" ? <Check size={15} /> : <Copy size={15} />}
          {message === "Copiado" ? message : "Copiar código"}
        </button>
      </div>
      <p>
        <span role="status" aria-atomic="true">
          {message &&
            (message === "Copiado" ? "Código copiado. " : message + " ")}
        </span>
        {proposal ? (
          <>
            <strong>
              {proposal.origin === "nova"
                ? "Propuesta de Nova"
                : r.iac_type === "sam"
                  ? "Propuesta SAM por reglas locales"
                  : "Propuesta por reglas locales"}{" "}
              · Cambio parcial
            </strong>{" "}
            <b>
              Controles activos de {r.static_findings.length} a{" "}
              {proposal.remaining.length}.
            </b>{" "}
            {proposal.remaining.length ? (
              <>
                Persisten{" "}
                {proposal.remaining.map((id, i) => (
                  <span key={id}>
                    <code>{id}</code>
                    {i === proposal.remaining.length - 1 ? "." : ", "}
                  </span>
                ))}
              </>
            ) : (
              "Sin activaciones en el segundo escaneo."
            )}{" "}
            Revisa el cambio antes de aplicarlo. La puntuación corresponde al
            original.
          </>
        ) : (
          <>Revisa la propuesta antes de aplicarla. Puede ser parcial.</>
        )}
      </p>
      {diff ? (
        <CodeDiffView original={original} proposed={r.remediated_code} />
      ) : (
        <Editor
          code={r.remediated_code}
          format={
            r.iac_type === "terraform"
              ? "terraform"
              : r.filename.endsWith(".json")
                ? "json"
                : "yaml"
          }
          readOnly
        />
      )}
    </div>
  );
}
