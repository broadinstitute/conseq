// The graph shows a working set of artifacts, rule executions and collapsed groups, which the
// user grows by following lineage one step at a time.
import type { Model } from "../report/model";

export interface Group {
  id: string;
  kind: "arts" | "execs";
  items: string[];
  anchor: string | null;
  dir: "in" | "out";
  label: string;
  edgeLabel: string;
}

export interface WorkingSet {
  arts: string[];
  execs: string[];
  groups: Group[];
  seq: number;
}

export const emptySet = (): WorkingSet => ({
  arts: [],
  execs: [],
  groups: [],
  seq: 0,
});

export const cloneSet = (g: WorkingSet): WorkingSet => ({
  arts: g.arts.slice(),
  execs: g.execs.slice(),
  groups: g.groups.map((x) => ({ ...x, items: x.items.slice() })),
  seq: g.seq,
});

function strip(g: WorkingSet, kind: Group["kind"], id: string) {
  g.groups = g.groups
    .map((x) =>
      x.kind === kind ? { ...x, items: x.items.filter((i) => i !== id) } : x
    )
    .filter((x) => x.items.length > 0);
}

export function addArt(g: WorkingSet, id: string) {
  if (!g.arts.includes(id)) g.arts.push(id);
  strip(g, "arts", id);
}

export function addExec(g: WorkingSet, id: string) {
  if (!g.execs.includes(id)) g.execs.push(id);
  strip(g, "execs", id);
}

const isGrouped = (g: WorkingSet, kind: Group["kind"], id: string) =>
  g.groups.some((x) => x.kind === kind && x.items.includes(id));

/** Is it on the graph, either as a node of its own or inside a group? */
export const isOn = (g: WorkingSet, kind: Group["kind"], id: string) =>
  (kind === "arts" ? g.arts : g.execs).includes(id) || isGrouped(g, kind, id);

export function typeOfList(m: Model, ids: string[]): string {
  const types = new Set(ids.map((i) => m.artById.get(i)!.props.type as string));
  return types.size === 1 ? [...types][0] : "artifacts";
}

/** Add ids one by one when there are few, otherwise as one collapsed group node. */
export function place(
  g: WorkingSet,
  kind: Group["kind"],
  ids: string[],
  anchor: string | null,
  dir: "in" | "out",
  label: (ids: string[]) => string,
  edgeLabel: string,
  max: number
) {
  ids = ids.filter((id) => !isOn(g, kind, id));
  if (!ids.length) return;
  if (ids.length <= max) {
    for (const id of ids) (kind === "arts" ? addArt : addExec)(g, id);
  } else {
    g.seq++;
    g.groups.push({
      id: `g${g.seq}`,
      kind,
      items: ids,
      anchor,
      dir,
      label: label(ids),
      edgeLabel,
    });
  }
}

export function showProducer(m: Model, g: WorkingSet, artId: string) {
  const p = m.prov.get(artId);
  if (p) addExec(g, p.exec);
}

export function showConsumers(
  m: Model,
  g: WorkingSet,
  artId: string,
  onlyRule?: string
) {
  const byRule = new Map<string, string[]>();
  for (const x of m.consumers.get(artId) ?? []) {
    const rule = m.execById.get(x)!.rule_name;
    if (onlyRule && rule !== onlyRule) continue;
    byRule.set(rule, [...(byRule.get(rule) ?? []), x]);
  }
  for (const [rule, ids] of byRule) {
    place(
      g,
      "execs",
      ids,
      `a:${artId}`,
      "out",
      (xs) => `${rule} × ${xs.length}`,
      "",
      4
    );
  }
}

export function showInputs(m: Model, g: WorkingSet, execId: string) {
  const ex = m.execById.get(execId)!;
  for (const [v, ids] of Object.entries(ex.inputs)) {
    place(
      g,
      "arts",
      ids,
      `x:${execId}`,
      "in",
      (xs) => `${v}: ${xs.length} ${typeOfList(m, xs)}`,
      v,
      6
    );
  }
}

export function showOutputs(m: Model, g: WorkingSet, execId: string) {
  const ex = m.execById.get(execId)!;
  place(
    g,
    "arts",
    ex.outputs,
    `x:${execId}`,
    "out",
    (xs) => `${xs.length} ${typeOfList(m, xs)} outputs`,
    "",
    6
  );
}

/** Removes a node by key ("a:<id>", "x:<id>" or "g:<id>"), and the groups hanging off it. */
export function removeNode(g: WorkingSet, key: string) {
  const t = key.charAt(0);
  const k = key.slice(2);
  if (t === "a") g.arts = g.arts.filter((i) => i !== k);
  else if (t === "x") g.execs = g.execs.filter((i) => i !== k);
  else g.groups = g.groups.filter((x) => x.id !== k);
  g.groups = g.groups.filter((x) => x.anchor !== key);
}

/** Everything upstream ("up") or downstream ("down") of a node, not including the node itself. */
export function lineage(
  m: Model,
  key: string,
  dir: "up" | "down"
): { arts: string[]; execs: string[] } {
  const arts: string[] = [];
  const execs: string[] = [];
  const seenA = new Set<string>();
  const seenX = new Set<string>();
  const queue = [key];
  (key.charAt(0) === "a" ? seenA : seenX).add(key.slice(2));
  while (queue.length) {
    const k = queue.shift()!;
    const id = k.slice(2);
    if (k.charAt(0) === "a") {
      const p = m.prov.get(id);
      const xs = dir === "up" ? (p ? [p.exec] : []) : m.consumers.get(id) ?? [];
      for (const x of xs) {
        if (!seenX.has(x)) {
          seenX.add(x);
          execs.push(x);
          queue.push(`x:${x}`);
        }
      }
    } else {
      const ex = m.execById.get(id)!;
      const as = dir === "up" ? Object.values(ex.inputs).flat() : ex.outputs;
      for (const a of as) {
        if (!seenA.has(a)) {
          seenA.add(a);
          arts.push(a);
          queue.push(`a:${a}`);
        }
      }
    }
  }
  return { arts, execs };
}

/** Drops ids which are no longer in the report (the working set outlives a refresh). */
export function prune(g: WorkingSet, m: Model): WorkingSet {
  const arts = g.arts.filter((i) => m.artById.has(i));
  const execs = g.execs.filter((i) => m.execById.has(i));
  const groups = g.groups
    .map((x) => ({
      ...x,
      items: x.items.filter((i) =>
        (x.kind === "arts" ? m.artById : m.execById).has(i)
      ),
    }))
    .filter((x) => x.items.length > 0);
  if (
    arts.length === g.arts.length &&
    execs.length === g.execs.length &&
    groups.length === g.groups.length
  ) {
    const same = groups.every(
      (x, i) => x.items.length === g.groups[i].items.length
    );
    if (same) return g;
  }
  return { ...g, arts, execs, groups };
}

/** The working set to start with: a model and the lineage around it, or nothing. */
export function seedSet(m: Model): WorkingSet {
  const g = emptySet();
  // prefer an artifact with something on both sides, so the first view isn't empty
  const pick =
    m.arts.find(
      (a) => m.prov.has(a.id) && (m.consumers.get(a.id)?.length ?? 0) > 0
    ) ?? m.arts.find((a) => m.prov.has(a.id));
  if (!pick) return g;
  addArt(g, pick.id);
  showProducer(m, g, pick.id);
  showConsumers(m, g, pick.id);
  for (const x of g.execs.slice(1)) showOutputs(m, g, x);
  return g;
}
