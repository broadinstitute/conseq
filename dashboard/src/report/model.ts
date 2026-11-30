import type { Artifact, Execution, Report } from "../types";
import { isFile } from "./values";

/** Lookup tables derived from a report. Built once per report. */
export interface Model {
  report: Report;
  /** "now" for running durations: the moment the report was generated */
  now: number;
  arts: Artifact[];
  execs: Execution[];
  artById: Map<string, Artifact>;
  execById: Map<string, Execution>;
  /** artifact id -> executions which take it as an input */
  consumers: Map<string, string[]>;
  /** artifact id -> the execution which produced it */
  prov: Map<string, { rule: string; exec: string }>;
  /** artifact id -> number of executions which use it */
  used: Map<string, number>;
  artDepth: Map<string, number>;
  execDepth: Map<string, number>;
  /** rules which have executions, in order of first appearance */
  ruleOrder: string[];
  /** keys which have at least one plain-text value: these can be filtered on */
  facetKeys: string[];
  typeOrder: string[];
  /** type -> keys (other than "type") in order of first appearance */
  typeKeys: Map<string, string[]>;
  colKeys: string[];
  /** key -> types which have it */
  keyTypes: Map<string, string[]>;
  /** type -> key -> number of artifacts of that type with the key */
  coverage: Map<string, Map<string, number>>;
  typeTotals: Map<string, number>;
  /** keys which hold files on at least one artifact */
  fileKeys: Set<string>;
}

function push<K, V>(m: Map<K, V[]>, k: K, v: V) {
  const list = m.get(k);
  if (list) list.push(v);
  else m.set(k, [v]);
}

export function buildModel(report: Report): Model {
  const artById = new Map<string, Artifact>();
  for (const a of report.artifacts) artById.set(a.id, a);

  // Ignore references to artifacts which aren't in the report, rather than failing
  const execs: Execution[] = report.executions.map((x) => ({
    ...x,
    inputs: Object.fromEntries(
      Object.entries(x.inputs).map(([k, ids]) => [
        k,
        ids.filter((id) => artById.has(id)),
      ])
    ),
    outputs: x.outputs.filter((id) => artById.has(id)),
  }));
  const execById = new Map<string, Execution>();
  const consumers = new Map<string, string[]>();
  const prov = new Map<string, { rule: string; exec: string }>();
  const used = new Map<string, number>();
  const ruleOrder: string[] = [];
  for (const x of execs) {
    execById.set(x.id, x);
    if (!ruleOrder.includes(x.rule_name)) ruleOrder.push(x.rule_name);
    for (const o of x.outputs)
      if (!prov.has(o)) prov.set(o, { rule: x.rule_name, exec: x.id });
    const seen = new Set<string>();
    for (const ids of Object.values(x.inputs)) {
      for (const a of ids) {
        used.set(a, (used.get(a) ?? 0) + 1);
        if (!seen.has(a)) {
          seen.add(a);
          push(consumers, a, x.id);
        }
      }
    }
  }

  // Depth: source artifacts are 0, an execution is one deeper than its deepest input, and its
  // outputs one deeper again. (Memoized, with a guard so that a cycle can't hang the page.)
  const artDepth = new Map<string, number>();
  const execDepth = new Map<string, number>();
  const visiting = new Set<string>();
  const depthOfExec = (x: Execution): number => {
    const known = execDepth.get(x.id);
    if (known !== undefined) return known;
    if (visiting.has(x.id)) return 0;
    visiting.add(x.id);
    let d = 0;
    for (const ids of Object.values(x.inputs))
      for (const a of ids) d = Math.max(d, depthOfArt(a) + 1);
    visiting.delete(x.id);
    execDepth.set(x.id, d);
    return d;
  };
  const depthOfArt = (id: string): number => {
    const known = artDepth.get(id);
    if (known !== undefined) return known;
    const p = prov.get(id);
    const producer = p ? execById.get(p.exec) : undefined;
    const d = producer ? depthOfExec(producer) + 1 : 0;
    // while a cycle is being walked the value isn't final, so only cache outside one
    if (visiting.size === 0) artDepth.set(id, d);
    return d;
  };
  for (const a of report.artifacts) depthOfArt(a.id);
  for (const x of execs) depthOfExec(x);

  const facetKeys: string[] = [];
  const typeOrder: string[] = [];
  const typeKeys = new Map<string, string[]>();
  const colKeys: string[] = [];
  const keyTypes = new Map<string, string[]>();
  const coverage = new Map<string, Map<string, number>>();
  const typeTotals = new Map<string, number>();
  const fileKeys = new Set<string>();
  const seenFacet = new Set<string>();
  const seenCol = new Set<string>();
  for (const a of report.artifacts) {
    const t = a.props.type as string;
    if (!typeKeys.has(t)) {
      typeOrder.push(t);
      typeKeys.set(t, []);
      coverage.set(t, new Map());
      typeTotals.set(t, 0);
    }
    typeTotals.set(t, typeTotals.get(t)! + 1);
    const keysOfType = typeKeys.get(t)!;
    const cov = coverage.get(t)!;
    for (const [k, v] of Object.entries(a.props)) {
      if (typeof v === "string" && !seenFacet.has(k)) {
        seenFacet.add(k);
        facetKeys.push(k);
      }
      if (k === "type") continue;
      if (isFile(v)) fileKeys.add(k);
      cov.set(k, (cov.get(k) ?? 0) + 1);
      if (!keysOfType.includes(k)) {
        keysOfType.push(k);
        if (!seenCol.has(k)) {
          seenCol.add(k);
          colKeys.push(k);
        }
        push(keyTypes, k, t);
      }
    }
  }

  const generated = Date.parse(report.generated_at);
  return {
    report,
    now: Number.isNaN(generated) ? Date.now() : generated,
    arts: report.artifacts,
    execs,
    artById,
    execById,
    consumers,
    prov,
    used,
    artDepth,
    execDepth,
    ruleOrder,
    facetKeys,
    typeOrder,
    typeKeys,
    colKeys,
    keyTypes,
    coverage,
    typeTotals,
    fileKeys,
  };
}
