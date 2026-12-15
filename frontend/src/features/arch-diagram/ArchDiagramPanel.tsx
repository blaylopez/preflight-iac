import { useMemo, useRef, useState } from "react";
import { Download, CodeXml, Network, Maximize2, Minimize2 } from "lucide-react";
import { diagramLayout } from "./diagram";
import type { Result } from "../../types/audit";

export function ArchDiagramPanel({ result }: { result: Result }) {
  const source = result.mermaid_diagram;
  const graph = useMemo(() => diagramLayout(source), [source]);
  const svg = useRef<SVGSVGElement>(null);
  const [expanded, zoom] = useState(false);
  const [requested, setRequested] = useState(false);
  function save() {
    if (!svg.current) return;
    const blob = new Blob(
      [new XMLSerializer().serializeToString(svg.current)],
      { type: "image/svg+xml;charset=utf-8" },
    );
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "preflight-" + result.audit_id + ".svg";
    link.click();
    setRequested(true);
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  }
  return (
    <div className="architecture">
      {graph ? (
        <>
          <div className="row">
            <h2>
              <Network size={17} />
              {graph.inventory ? "Inventario" : "Arquitectura"}
            </h2>
            <div className="flex gap-3">
              <button
                className="tool"
                aria-expanded={expanded}
                onClick={() => zoom(!expanded)}
                aria-label={expanded ? "Ajustar diagrama" : "Ampliar diagrama"}
              >
                {expanded ? <Minimize2 size={15} /> : <Maximize2 size={15} />}
              </button>
              <button className="download" onClick={save}>
                <Download size={15} />
                Exportar SVG
              </button>
            </div>
          </div>
          <div className="action-status" role="status">
            {requested && "Descarga del SVG solicitada."}
          </div>
          <p className="caption">
            {graph.inventory
              ? "Recursos agrupados por tipo. Las líneas indican pertenencia, sin inferir conexiones de red."
              : "Diagrama propuesto por Nova. Verifica las relaciones contra la plantilla."}
          </p>
          <div
            className={"diagram" + (expanded ? " zoom" : "")}
            tabIndex={0}
            role="region"
            aria-label="Vista del diagrama"
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              role="img"
              aria-label={
                graph.inventory
                  ? "Inventario de recursos"
                  : "Relaciones propuestas por Nova"
              }
              ref={svg}
              viewBox={`0 0 ${graph.width} ${graph.height}`}
              width={graph.width}
              height={graph.height}
            >
              <desc>{graph.descriptions.join(". ")}</desc>
              <defs>
                <marker
                  id="edgeTip"
                  viewBox="0 0 10 10"
                  refX="10"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M0 0L10 5L0 10Z" fill="#ff9564" />
                </marker>
              </defs>
              <rect width="100%" height="100%" fill="#141619" rx="10" />
              {graph.links.map((points, i) => (
                <polyline
                  key={i}
                  points={points.map((p) => p.x + "," + p.y).join(" ")}
                  stroke="#ff9564"
                  pathLength="1"
                  strokeLinecap="round"
                  strokeWidth={1.6}
                  strokeLinejoin="round"
                  fill="none"
                  markerEnd="url(#edgeTip)"
                />
              ))}
              {graph.boxes.map(({ width, x, y, label }, i) => (
                <g key={i}>
                  <rect
                    x={x - width / 2}
                    y={y - 22}
                    width={width}
                    height={44}
                    rx={9}
                    fill={i ? "#272a2f" : "#39261d"}
                    stroke={i ? "#636971" : "#ff9564"}
                  />
                  <text
                    x={x}
                    y={y + 5}
                    textAnchor="middle"
                    fontFamily="monospace"
                    fontSize={13}
                    fill={i ? "#f5f4f2" : "#ffb18a"}
                  >
                    {label}
                  </text>
                </g>
              ))}
            </svg>
          </div>
          <details>
            <summary>
              {graph.inventory
                ? "Recursos en texto"
                : "Relaciones propuestas en texto"}
            </summary>
            <ul>
              {graph.descriptions.map((description, index) => (
                <li key={index}>{description}</li>
              ))}
            </ul>
          </details>
        </>
      ) : (
        <p className="caption" role="status">
          No hay un diagrama compatible para esta auditoría.
        </p>
      )}
      {source && (
        <details open={!graph}>
          <summary>
            <CodeXml size={16} />
            Fuente Mermaid
          </summary>
          <pre>{source.slice(0, 3500)}</pre>
        </details>
      )}
    </div>
  );
}
