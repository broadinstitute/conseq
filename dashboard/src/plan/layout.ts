import type { Model } from "../report/model";
import { layered } from "../graph/layered";

export const PLAN_W = 224;
export const PLAN_H = 118;
const GX = 120;
const GY = 26;

export type EdgeKind = "blocked_by" | "after";

export interface PlanBuilt {
  rules: string[];
  edges: { f: string; t: string; kind: EdgeKind }[];
  pos: Map<string, { x: number; y: number }>;
  nb: Map<string, string[]>;
  width: number;
  height: number;
  entry: Map<string, { blocked_by: string[]; after: string[] }>;
  /** rule -> number of executions and how many are in each status */
  stats: Map<string, { n: number; by: Record<string, number> }>;
}

export function buildPlan(m: Model): PlanBuilt {
  const plan = m.report.plan;
  const rules: string[] = plan.map((p) => p.rule_name);
  const addRule = (r: string) => {
    if (!rules.includes(r)) rules.push(r);
  };
  for (const r of m.ruleOrder) addRule(r);
  for (const r of m.report.rules) addRule(r.name);

  const entry = new Map(plan.map((p) => [p.rule_name, p]));
  const edges: PlanBuilt["edges"] = [];
  for (const p of plan) {
    for (const b of p.blocked_by) {
      addRule(b);
      edges.push({ f: b, t: p.rule_name, kind: "blocked_by" });
    }
    for (const b of p.after) {
      addRule(b);
      edges.push({ f: b, t: p.rule_name, kind: "after" });
    }
  }

  // longest-path layering, capped so that a cycle can't hang the page
  const depth = new Map(rules.map((r) => [r, 0]));
  for (let it = 0; it < rules.length + 1; it++) {
    let changed = false;
    for (const e of edges) {
      if (
        depth.get(e.t)! < depth.get(e.f)! + 1 &&
        depth.get(e.f)! < rules.length
      ) {
        depth.set(e.t, depth.get(e.f)! + 1);
        changed = true;
      }
    }
    if (!changed) break;
  }

  const stats: PlanBuilt["stats"] = new Map();
  for (const x of m.execs) {
    const s = stats.get(x.rule_name) ?? { n: 0, by: {} };
    s.n++;
    s.by[x.status] = (s.by[x.status] ?? 0) + 1;
    stats.set(x.rule_name, s);
  }

  const nb = new Map<string, string[]>(rules.map((r) => [r, []]));
  for (const e of edges) {
    nb.get(e.f)!.push(e.t);
    nb.get(e.t)!.push(e.f);
  }
  const { pos, width, height } = layered(
    rules.map((r, i) => ({ key: r, depth: depth.get(r)!, h: PLAN_H, ord: i })),
    edges,
    { w: PLAN_W, gx: GX, gy: GY }
  );
  return { rules, edges, pos, nb, width, height, entry, stats };
}

export function statusText(
  s: { n: number; by: Record<string, number> } | undefined
): string {
  if (!s) return "none in this run";
  const parts = ["failed", "started", "pending"]
    .filter((k) => s.by[k])
    .map((k) => `${s.by[k]} ${k}`);
  return parts.length ? parts.join(" · ") : "all complete";
}
