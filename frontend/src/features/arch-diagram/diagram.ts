import {
  Graph,
  layout,
  type EdgeLabel,
  type GraphLabel,
  type NodeLabel,
  type Point,
} from "@dagrejs/dagre";

// Only accept the bounded Mermaid grammar returned by the advisor. Never execute directives.
const node = String.raw`([A-Za-z][A-Za-z0-9_]{0,29})(?:\[([\p{L}\p{N}_ .-]{1,48})\])?`;
const edge = new RegExp("^" + node + "\\s*-->\\s*" + node + ";?$", "u");
type Box = { x: number; y: number; label: string; width: number };
export function diagramLayout(source: string) {
  if (!source || source.length > 3500) return null;
  const lines = source
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (
    lines.length < 2 ||
    lines.length > 16 ||
    !/^(?:graph|flowchart) TD;?$/.test(lines[0])
  )
    return null;
  const labels = new Map<string, string>();
  const paths: [string, string][] = [];
  for (const line of lines.slice(1)) {
    const parts = edge.exec(line);
    if (!parts) return null;
    const [, from, left, to, right] = parts;
    labels.set(from, left || labels.get(from) || from);
    labels.set(to, right || labels.get(to) || to);
    paths.push([from, to]);
  }
  if (labels.size > 10) return null;
  const boxes: Box[] = [];
  const links: Point[][] = [];
  if (
    labels.get("Inventory") === "Recursos declarados" &&
    paths.every(([from, to]) => from === "Inventory" && to !== "Inventory")
  ) {
    const height = 92 + paths.length * 58;
    boxes.push({ label: "Recursos declarados", width: 240, x: 220, y: 36 });
    paths.forEach(([, to], i) => {
      const y = 106 + i * 58;
      boxes.push({ label: labels.get(to)!, width: 350, x: 242, y });
      links.push([
        { x: 100, y: 36 },
        { x: 34, y: 36 },
        { x: 34, y },
        { x: 67, y },
      ]);
    });
    const descriptions = paths.map(([, to]) => labels.get(to)!);
    return { width: 440, height, boxes, links, descriptions, inventory: true };
  }
  try {
    const graph = new Graph<GraphLabel, NodeLabel, EdgeLabel>();
    graph.setGraph({
      rankdir: "TB",
      nodesep: 20,
      ranksep: 42,
      marginx: 20,
      marginy: 20,
    });
    // Separate untrusted Mermaid IDs from graphlib's internal keys.
    const ids = new Map<string, string>();
    for (const [key, label] of labels) {
      const id = "n" + ids.size;
      ids.set(key, id);
      graph.setNode(id, {
        width: Math.max(112, label.length * 8 + 38),
        height: 44,
      });
    }
    for (const [a, b] of paths) graph.setEdge(ids.get(a)!, ids.get(b)!, {});
    layout(graph);
    for (const [key, id] of ids) {
      const { x, y, width } = graph.node(id);
      boxes.push({ label: labels.get(key)!, x: x!, y: y!, width });
    }
    for (const e of graph.edges()) links.push(graph.edge(e).points!);
    const { width, height } = graph.graph();
    if (!width || !height || links.some((link) => !link?.length)) return null;
    const descriptions = paths.map(
      ([from, to]) => labels.get(from) + " se conecta con " + labels.get(to),
    );
    return { width, height, boxes, links, descriptions, inventory: false };
  } catch {
    return null;
  }
}
