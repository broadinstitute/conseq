import { describe, expect, it } from "vitest";
import { buildModel } from "../src/report/model";
import { propText } from "../src/report/values";
import { checkReport, parseReport } from "../src/report/parse";
import { sampleReport } from "../src/report/sample";
import type { Report } from "../src/types";

const NOW = Date.UTC(2026, 10, 24, 12, 0, 0);

/** The checks from §10 of the spec which the JSON Schema can't express. */
function crossRefErrors(r: Report): string[] {
  const errors: string[] = [];
  const arts = new Set(r.artifacts.map((a) => a.id));
  const execs = new Set(r.executions.map((x) => x.id));
  if (arts.size !== r.artifacts.length) errors.push("duplicate artifact ids");
  if (execs.size !== r.executions.length)
    errors.push("duplicate execution ids");
  const producer = new Map<string, string>();
  for (const x of r.executions) {
    for (const id of [...Object.values(x.inputs).flat(), ...x.outputs]) {
      if (!arts.has(id)) errors.push(`${x.id} refers to unknown ${id}`);
    }
    for (const o of x.outputs) {
      if (producer.has(o)) errors.push(`${o} has two producers`);
      producer.set(o, x.id);
    }
    if (x.status === "pending" && (x.start_time || x.end_time || x.work_dir))
      errors.push(`${x.id} pending with times`);
    if (
      (x.status === "complete" || x.status === "failed") &&
      !(x.start_time && x.end_time)
    )
      errors.push(`${x.id} missing times`);
    if (x.status === "started" && !(x.start_time && x.work_dir && !x.end_time))
      errors.push(`${x.id} started badly`);
  }
  return errors;
}

describe("sample report", () => {
  const report = sampleReport(NOW);
  it("is a consistent report", () => {
    expect(crossRefErrors(report)).toEqual([]);
    expect(report.generated_at).toBe("2026-11-24T12:00:00Z");
    expect(checkReport(JSON.parse(JSON.stringify(report)))).toBeTruthy();
  });
  it("finishes before it was generated", () => {
    for (const x of report.executions) {
      if (x.end_time) expect(Date.parse(x.end_time)).toBeLessThanOrEqual(NOW);
    }
  });
});

describe("buildModel", () => {
  const m = buildModel(sampleReport(NOW));

  it("indexes producers and consumers", () => {
    const model = m.arts.find((a) => a.props.type === "model")!;
    const p = m.prov.get(model.id)!;
    expect(p.rule).toBe("train");
    expect(m.execById.get(p.exec)!.outputs).toContain(model.id);
    const consumers = m.consumers.get(model.id) ?? [];
    expect(consumers.length).toBeGreaterThan(0);
    for (const x of consumers) {
      expect(Object.values(m.execById.get(x)!.inputs).flat()).toContain(
        model.id
      );
    }
    expect(m.used.get(model.id)).toBe(consumers.length);
  });

  it("puts every output deeper than the execution which made it", () => {
    for (const x of m.execs) {
      for (const o of x.outputs)
        expect(m.artDepth.get(o)).toBeGreaterThan(m.execDepth.get(x.id)!);
      for (const a of Object.values(x.inputs).flat())
        expect(m.execDepth.get(x.id)).toBeGreaterThan(m.artDepth.get(a)!);
    }
  });

  it("describes columns", () => {
    expect(m.typeOrder).toEqual([
      "raw_shard",
      "dataset",
      "model",
      "eval",
      "report",
    ]);
    expect(m.typeKeys.get("model")).toContain("checkpoint");
    expect(m.fileKeys.has("checkpoint")).toBe(true);
    expect(m.facetKeys).not.toContain("checkpoint");
    // "version" is on datasets only, "dataset_version" on models, evals and reports
    expect(m.keyTypes.get("dataset_version")).toEqual([
      "model",
      "eval",
      "report",
    ]);
    expect(m.coverage.get("dataset")!.get("dedup")).toBeLessThan(
      m.typeTotals.get("dataset")!
    );
  });

  it("uses the generation time as now", () => {
    expect(m.now).toBe(NOW);
  });

  it("ignores references to artifacts which aren't in the report", () => {
    const r = sampleReport(NOW);
    r.executions[0].outputs.push("art_missing");
    r.executions[0].inputs.extra = ["art_gone"];
    const model = buildModel(r);
    expect(model.execById.get(r.executions[0].id)!.outputs).not.toContain(
      "art_missing"
    );
    expect(model.execById.get(r.executions[0].id)!.inputs.extra).toEqual([]);
  });

  it("survives a cycle", () => {
    const r: Report = {
      ...sampleReport(NOW),
      artifacts: [
        { id: "a", props: { type: "t" } },
        { id: "b", props: { type: "t" } },
      ],
      executions: [
        {
          id: "x1",
          rule_name: "r",
          inputs: { i: ["a"] },
          outputs: ["b"],
          status: "complete",
          start_time: "2026-11-24T00:00:00Z",
          end_time: "2026-11-24T00:00:01Z",
        },
        {
          id: "x2",
          rule_name: "r",
          inputs: { i: ["b"] },
          outputs: ["a"],
          status: "complete",
          start_time: "2026-11-24T00:00:00Z",
          end_time: "2026-11-24T00:00:01Z",
        },
      ],
    };
    expect(buildModel(r).arts).toHaveLength(2);
  });
});

describe("propText", () => {
  it("shows a file's base name", () => {
    expect(propText({ $filename: "/a/b/c.txt" })).toBe("c.txt");
    expect(propText({ $file_url: "gs://bucket/dir/" })).toBe("dir");
    expect(propText("plain")).toBe("plain");
  });
});

describe("parseReport", () => {
  it("rejects documents it can't read", () => {
    expect(() => parseReport("{")).toThrow(/not valid JSON/);
    expect(() => parseReport('{"format":"other"}')).toThrow(
      /Not a conseq-exec-report/
    );
    expect(() =>
      parseReport('{"format":"conseq-exec-report","format_version":2}')
    ).toThrow(/format_version 2/);
    expect(() =>
      parseReport(
        '{"format":"conseq-exec-report","format_version":1,"generated_at":"x"}'
      )
    ).toThrow(/"rules"/);
  });
});
