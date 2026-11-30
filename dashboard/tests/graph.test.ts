import { describe, expect, it } from "vitest";
import { buildGraph } from "../src/graph/build";
import { layered } from "../src/graph/layered";
import {
  addArt,
  emptySet,
  isOn,
  lineage,
  prune,
  seedSet,
  showConsumers,
  showInputs,
  showOutputs,
  showProducer,
} from "../src/graph/workingSet";
import { buildModel } from "../src/report/model";
import { sampleReport } from "../src/report/sample";
import { buildPlan } from "../src/plan/layout";

const m = buildModel(sampleReport(Date.UTC(2026, 10, 24, 12)));

describe("working set", () => {
  it("collapses many inputs into a group, and few into nodes", () => {
    const train = m.execs.find((x) => x.rule_name === "train")!;
    const g = emptySet();
    showInputs(m, g, train.id);
    // 3 train datasets and 3 val datasets: each variable has fewer than 6 items
    expect(g.groups).toHaveLength(0);
    expect(g.arts).toHaveLength(6);

    const clean = m.execs.find((x) => x.rule_name === "clean")!;
    const g2 = emptySet();
    showInputs(m, g2, clean.id);
    expect(
      g2.arts.length + g2.groups.reduce((n, x) => n + x.items.length, 0)
    ).toBe(clean.inputs.shards.length);
  });

  it("groups more than four consumers", () => {
    const shard = m.arts.find(
      (a) => a.props.type === "raw_shard" && a.props.source === "clickstream"
    )!;
    const g = emptySet();
    showConsumers(m, g, shard.id);
    for (const x of g.execs)
      expect(Object.values(m.execById.get(x)!.inputs).flat()).toContain(
        shard.id
      );
  });

  it("adding an item to the graph takes it out of the groups", () => {
    const g = emptySet();
    const evals = m.execs.find((x) => x.rule_name === "summarize")!;
    showInputs(m, g, evals.id);
    expect(g.groups).toHaveLength(1);
    const first = g.groups[0].items[0];
    addArt(g, first);
    expect(g.groups[0].items).not.toContain(first);
    expect(isOn(g, "arts", first)).toBe(true);
  });

  it("follows lineage upstream and downstream", () => {
    const model = m.arts.find((a) => a.props.type === "model")!;
    const up = lineage(m, `a:${model.id}`, "up");
    expect(up.execs.length).toBeGreaterThan(0);
    expect(
      up.arts.every((a) => m.artDepth.get(a)! < m.artDepth.get(model.id)!)
    ).toBe(true);
    const down = lineage(m, `a:${model.id}`, "down");
    expect(
      down.execs.some((x) => m.execById.get(x)!.rule_name === "evaluate")
    ).toBe(true);
    expect(
      down.arts.every((a) => m.artDepth.get(a)! > m.artDepth.get(model.id)!)
    ).toBe(true);
  });

  it("seeds something to look at", () => {
    const g = seedSet(m);
    expect(g.arts.length).toBeGreaterThan(0);
    expect(g.execs.length).toBeGreaterThan(0);
  });

  it("prunes ids which are no longer in the report", () => {
    const g = seedSet(m);
    expect(prune(g, m)).toBe(g);
    const smaller = buildModel({ ...m.report, artifacts: [], executions: [] });
    const pruned = prune(g, smaller);
    expect(pruned.arts).toEqual([]);
    expect(pruned.execs).toEqual([]);
  });
});

describe("buildGraph", () => {
  it("lays out columns left to right, with edges between the nodes", () => {
    const art = m.arts.find((a) => m.prov.has(a.id) && m.consumers.has(a.id))!;
    const g = emptySet();
    addArt(g, art.id);
    showProducer(m, g, art.id);
    showConsumers(m, g, art.id);
    for (const x of g.execs) showOutputs(m, g, x);
    const built = buildGraph(m, g, {});
    expect(built.nodes.length).toBe(
      g.arts.length + g.execs.length + g.groups.length
    );
    for (const e of built.edges) {
      expect(built.byKey.get(e.f)!.x).toBeLessThan(built.byKey.get(e.t)!.x);
    }
    // nodes in one column don't overlap
    for (const a of built.nodes) {
      for (const b of built.nodes) {
        if (a !== b && a.x === b.x)
          expect(a.y + a.h <= b.y || b.y + b.h <= a.y).toBe(true);
      }
    }
  });

  it("hides types and rules", () => {
    const g = seedSet(m);
    const all = buildGraph(m, g, {});
    const type = m.artById.get(g.arts[0])!.props.type as string;
    const rule = m.execById.get(g.execs[0])!.rule_name;
    const none = buildGraph(m, g, { [type]: true, [`rule:${rule}`]: true });
    expect(none.nodes.length).toBeLessThan(all.nodes.length);
    expect(none.hiddenCount).toBe(all.nodes.length - none.nodes.length);
  });
});

describe("layered", () => {
  it("places an empty graph", () => {
    const r = layered([], [], { w: 100, gx: 10, gy: 10 });
    expect(r.width).toBeGreaterThanOrEqual(600);
  });
});

describe("buildPlan", () => {
  it("makes edges from blocked_by and after, with earlier rules to the left", () => {
    const p = buildPlan(m);
    expect(p.rules).toContain("publish_report");
    const e = p.edges.find((x) => x.f === "clean" && x.t === "train")!;
    expect(e.kind).toBe("blocked_by");
    expect(p.pos.get("clean")!.x).toBeLessThan(p.pos.get("train")!.x);
    expect(p.stats.get("train")!.n).toBe(16);
    expect(p.stats.has("publish_report")).toBe(false);
  });

  it("shows rules which have executions but aren't in the plan", () => {
    const r = sampleReport();
    r.plan = r.plan.filter((x) => x.rule_name !== "evaluate");
    const p = buildPlan(buildModel(r));
    expect(p.rules).toContain("evaluate");
    expect(p.entry.has("evaluate")).toBe(false);
  });

  it("doesn't hang on a cycle", () => {
    const r = sampleReport();
    r.plan = [
      { rule_name: "a", blocked_by: ["b"], after: [] },
      { rule_name: "b", blocked_by: ["a"], after: [] },
    ];
    expect(buildPlan(buildModel(r)).rules).toContain("a");
  });
});
