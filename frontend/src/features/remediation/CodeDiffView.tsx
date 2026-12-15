import { useLayoutEffect, useMemo, useRef } from "react";
import { compare } from "./changes";

export function CodeDiffView({
  original,
  proposed,
}: {
  original: string;
  proposed: string;
}) {
  const first = useRef<HTMLDivElement>(null);
  const changes = useMemo(
    () => compare(original, proposed),
    [original, proposed],
  );
  function centerChange() {
    const line = first.current;
    const pane = line?.parentElement;
    if (pane && line) pane.scrollTop = line.offsetTop - pane.clientHeight / 2;
  }
  useLayoutEffect(centerChange, [changes]);
  if (!changes)
    return (
      <p role="status">
        La comparación supera el límite de visualización. Abre Código limpio
        para revisar la propuesta.
      </p>
    );
  const { rows, added, removed } = changes;
  const start = rows.findIndex((l) => l.old === null || l.next === null);
  return (
    <>
      <div className="diff-summary">
        <span>
          +{added} {added === 1 ? "añadida" : "añadidas"}
        </span>
        <span>
          −{removed} {removed === 1 ? "eliminada" : "eliminadas"}
        </span>
        <button
          className="download"
          onClick={() => {
            first.current?.focus({ preventScroll: true });
            centerChange();
          }}
          disabled={start === -1}
        >
          Primer cambio
        </button>
      </div>
      <div
        className="diff-code"
        role="region"
        aria-label="Diferencias por línea"
        tabIndex={0}
      >
        {rows.map((line, i) => (
          <div
            className={
              line.old === null
                ? "changed insert"
                : line.next === null
                  ? "changed remove"
                  : ""
            }
            key={i}
            ref={i === start ? first : null}
            tabIndex={i === start ? -1 : undefined}
          >
            <span aria-hidden>{line.old}</span>
            <span aria-hidden>{line.next}</span>
            <b aria-hidden>{line.mark}</b>
            {line.old === null ? (
              <span className="sr-only">Añadida en la línea {line.next}. </span>
            ) : line.next === null ? (
              <span className="sr-only">
                Eliminada de la línea {line.old}.{" "}
              </span>
            ) : null}
            <code>
              {line.text}
              {line.noNewline && <em> ↵ sin salto final</em>}
            </code>
          </div>
        ))}
      </div>
    </>
  );
}
