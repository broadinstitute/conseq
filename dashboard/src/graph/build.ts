import type { Model } from "../report/model";
import { layered } from "./layered";
import type { LayoutEdge } from "./layered";
import type { WorkingSet } from "./workingSet";

export const NODE_W = 224;
const GX = 104;
const GY = 22;
const H_ART = 150;
const H_EXEC = 148;
const H_GROUP = 110;

export type NodeKind = "a" | "x" | "g";

export interface GraphNode {
  key: string;
  kind: NodeKind;
  /** the artifact or execution id, or the group id */
  id: string;
  depth: number;
  h: number;
  ord: number;
  x: number;
  y: number;
  grouped: boolean;
}

export interface GraphEdge {
  f: string;
  t: string;
  label: string;
}

export interface BuiltGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  width: number;
  height: number;
  /** nodes which are on the working set but hidden by a type or rule filter */
  hiddenCount: number;
  byKey: Map<string, GraphNode>;
}

/** hiddenTypes is keyed by artifact type, or by `rule:<name>` for executions */
export function buildGraph(
  m: Model,
  g: WorkingSet,
  hidden: Record<string, boolean>
): BuiltGraph {
  const draft: Omit<GraphNode, "x" | "y">[] = [];
  g.arts.forEach((id, i) => {
    const t = m.artById.get(id)!.props.type as string;
    if (hidden[t]) return;
    draft.push({
      key: `a:${id}`,
      kind: "a",
      id,
      depth: m.artDepth.get(id) ?? 0,
      h: H_ART,
      ord: i,
      grouped: false,
    });
  });
  g.execs.forEach((id, i) => {
    if (hidden[`rule:${m.execById.get(id)!.rule_name}`]) return;
    draft.push({
      key: `x:${id}`,
      kind: "x",
      id,
      depth: m.execDepth.get(id) ?? 0,
      h: H_EXEC,
      ord: 1000 + i,
      grouped: false,
    });
  });
  g.groups.forEach((gr, i) => {
    const isX = gr.kind === "execs";
    const first = gr.items[0];
    const isHidden = isX
      ? hidden[`rule:${m.execById.get(first)!.rule_name}`]
      : hidden[m.artById.get(first)!.props.type as string];
    if (isHidden) return;
    const depth = Math.min(
      ...gr.items.map(
        (x) => (isX ? m.execDepth.get(x) : m.artDepth.get(x)) ?? 0
      )
    );
    draft.push({
      key: `g:${gr.id}`,
      kind: "g",
      id: gr.id,
      depth,
      h: H_GROUP,
      ord: 2000 + i,
      grouped: true,
    });
  });
  const present = new Set(draft.map((n) => n.key));

  const edges: GraphEdge[] = [];
  const addEdge = (f: string, t: string, label: string) => {
    if (present.has(f) && present.has(t)) edges.push({ f, t, label });
  };
  for (const id of g.execs) {
    const ex = m.execById.get(id)!;
    for (const [v, ids] of Object.entries(ex.inputs)) {
      let first = true;
      for (const a of ids) {
        if (present.has(`a:${a}`) && present.has(`x:${id}`)) {
          addEdge(`a:${a}`, `x:${id}`, first ? v : "");
          first = false;
        }
      }
    }
    for (const o of ex.outputs) addEdge(`x:${id}`, `a:${o}`, "");
  }
  for (const gr of g.groups) {
    const k = `g:${gr.id}`;
    if (!gr.anchor) continue;
    if (gr.dir === "in") addEdge(k, gr.anchor, gr.edgeLabel);
    else addEdge(gr.anchor, k, "");
  }

  const { pos, width, height } = layered(draft, edges as LayoutEdge[], {
    w: NODE_W,
    gx: GX,
    gy: GY,
  });
  const nodes = draft.map((n) => ({ ...n, ...pos.get(n.key)! }));
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const total = g.arts.length + g.execs.length + g.groups.length;
  return {
    nodes,
    edges,
    width,
    height,
    hiddenCount: total - nodes.length,
    byKey,
  };
}

/** The first few string/file properties of an artifact, in the order its type lists them. */
export function artLines(
  m: Model,
  id: string,
  n: number
): { k: string; v: string }[] {
  const a = m.artById.get(id)!;
  const out: { k: string; v: string }[] = [];
  for (const k of m.typeKeys.get(a.props.type as string) ?? []) {
    if (out.length >= n) break;
    const v = a.props[k];
    if (typeof v === "string") out.push({ k, v });
  }
  return out;
}

export function artDesc(m: Model, id: string): string {
  return artLines(m, id, 2)
    .map((l) => l.v)
    .join(" · ");
}
