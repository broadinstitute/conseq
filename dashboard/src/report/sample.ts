// A made-up pipeline in the report format, for trying the dashboard out without a conseq run.
import type {
  Artifact,
  Execution,
  PlanEntry,
  PropValue,
  Report,
  Status,
} from "../types";

function rng(seed: number) {
  let s = seed;
  return () => {
    s = (s * 1664525 + 1013904223) % 4294967296;
    return s / 4294967296;
  };
}

const MIN = 60000;
const DURATIONS: Record<string, [number, number]> = {
  ingest: [2, 4],
  clean: [9, 16],
  train: [35, 95],
  evaluate: [3, 7],
  summarize: [1, 2],
};

export const SAMPLE_PLAN: PlanEntry[] = [
  { rule_name: "ingest", blocked_by: [], after: [] },
  { rule_name: "validate_shard", blocked_by: [], after: ["ingest"] },
  { rule_name: "clean", blocked_by: ["ingest", "validate_shard"], after: [] },
  { rule_name: "train", blocked_by: ["clean"], after: [] },
  { rule_name: "export_model", blocked_by: [], after: ["train"] },
  { rule_name: "evaluate", blocked_by: [], after: ["train"] },
  { rule_name: "summarize", blocked_by: ["evaluate"], after: [] },
  {
    rule_name: "publish_report",
    blocked_by: ["summarize", "export_model"],
    after: [],
  },
];

export function sampleReport(now = Date.now()): Report {
  const r = rng(11);
  const arts: Artifact[] = [];
  const execs: Execution[] = [];
  const A = (props: Record<string, PropValue | undefined>): string => {
    const id = `art_${arts.length + 1}`;
    const p: Record<string, PropValue> = {};
    for (const [k, v] of Object.entries(props)) if (v !== undefined) p[k] = v;
    arts.push({ id, props: p });
    return id;
  };
  const X = (
    rule: string,
    inputs: Record<string, string[]>,
    outputs: string[],
    status: Status = "complete"
  ) => {
    execs.push({
      id: `re_${execs.length + 1}`,
      rule_name: rule,
      inputs,
      outputs,
      status,
    });
  };
  const file = (name: string): PropValue => ({
    $filename: `/runs/sample/files/${name}`,
  });

  const sources = ["clickstream", "orders", "catalog"];
  const dates = [
    "2026-11-18",
    "2026-11-19",
    "2026-11-20",
    "2026-11-21",
    "2026-11-22",
    "2026-11-23",
  ];
  const splits = ["train", "val", "test"];
  const shards: Record<string, string[]> = {};
  for (const s of sources) {
    shards[s] = [];
    for (const d of dates) {
      const id = A({
        type: "raw_shard",
        source: s,
        date: d,
        rows: String(40000 + Math.floor(r() * 60000)),
        file: file(`${s}-${d}.parquet`),
      });
      shards[s].push(id);
      X("ingest", {}, [id]);
    }
  }
  const ds: Record<string, Record<string, string[]>> = {};
  for (const [v, nShards] of [
    ["v2", 4],
    ["v3", 6],
  ] as const) {
    ds[v] = { train: [], val: [], test: [] };
    for (const s of sources) {
      const outs = splits.map((sp) => {
        const id = A({
          type: "dataset",
          source: s,
          split: sp,
          version: v,
          n_rows: String(
            Math.floor(
              (((sp === "train" ? 180000 : 30000) * nShards) / 6) *
                (0.8 + r() * 0.4)
            )
          ),
          dedup: v === "v3" ? "minhash" : undefined,
          file: file(`${s}_${sp}_${v}.arrow`),
        });
        ds[v][sp].push(id);
        return id;
      });
      X("clean", { shards: shards[s].slice(0, nShards) }, outs);
    }
  }
  const models: {
    id: string;
    v: string;
    diverged: boolean;
    arch: string;
  }[] = [];
  for (const v of ["v2", "v3"]) {
    for (const arch of ["gbdt", "mlp"]) {
      for (const lr of ["1e-3", "3e-4"]) {
        for (const seed of ["0", "1"]) {
          const diverged =
            arch === "mlp" && lr === "1e-3" && seed === "1" && v === "v2";
          const id = A({
            type: "model",
            arch,
            lr,
            seed,
            dataset_version: v,
            status: diverged ? "diverged" : "ok",
            max_depth: arch === "gbdt" ? "8" : undefined,
            epochs:
              arch === "mlp"
                ? String(diverged ? 3 : 18 + Math.floor(r() * 10))
                : undefined,
            checkpoint: file(`${arch}-lr${lr}-s${seed}-${v}.ckpt`),
          });
          X("train", { train: ds[v].train.slice(), val: ds[v].val.slice() }, [
            id,
          ]);
          models.push({ id, v, diverged, arch });
        }
      }
    }
  }
  const evalsByV: Record<string, string[]> = { v2: [], v3: [] };
  const meanAuc: Record<string, number> = {};
  for (const m of models) {
    if (m.diverged) {
      X(
        "evaluate",
        { model: [m.id], data: ds[m.v].test.slice() },
        [],
        "failed"
      );
      continue;
    }
    let tot = 0;
    for (const b of ["holdout", "drift_nov", "cold_start"]) {
      let base = m.arch === "gbdt" ? 0.82 : 0.84;
      if (m.v === "v3") base += 0.015;
      if (b === "cold_start") base -= 0.06;
      if (b === "drift_nov") base -= 0.025;
      const auc = base + (r() - 0.5) * 0.02;
      tot += auc;
      const id = A({
        type: "eval",
        benchmark: b,
        model: m.id,
        dataset_version: m.v,
        auc: auc.toFixed(3),
        n: String(b === "holdout" ? 90000 : 25000 + Math.floor(r() * 5000)),
      });
      X("evaluate", { model: [m.id], data: ds[m.v].test.slice() }, [id]);
      evalsByV[m.v].push(id);
    }
    meanAuc[m.id] = tot / 3;
  }
  for (const v of ["v2", "v3"]) {
    const best = models
      .filter((m) => m.v === v && !m.diverged)
      .sort((a, b) => meanAuc[b.id] - meanAuc[a.id])[0];
    const id = A({
      type: "report",
      dataset_version: v,
      best_model: best.id,
      n_models: "8",
      file: file(`report_${v}.html`),
    });
    X("summarize", { evals: evalsByV[v].slice() }, [id]);
  }

  // in-flight work: a re-clean that is running, and two queued executions
  X("clean", { shards: shards.clickstream.slice() }, [], "started");
  const v3gbdt = models.find((m) => m.v === "v3" && m.arch === "gbdt")!;
  X(
    "evaluate",
    { model: [v3gbdt.id], data: ds.v3.test.slice() },
    [],
    "pending"
  );
  X("summarize", { evals: evalsByV.v3.slice() }, [], "pending");

  // timing: each rule runs as a phase on 4 parallel workers, ending shortly before `now`
  const iso = (ms: number) =>
    new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const finished = execs.filter(
    (x) => x.status === "complete" || x.status === "failed"
  );
  const durations = finished.map((x) => {
    const [lo, hi] = DURATIONS[x.rule_name];
    const d = Math.round(((lo + r() * (hi - lo)) * MIN) / 1000) * 1000;
    return x.status === "failed" ? Math.round((d * 0.3) / 1000) * 1000 : d;
  });
  let clock = 0;
  let phase: string | null = null;
  let lanes: number[] = [];
  const starts: number[] = [];
  finished.forEach((x, i) => {
    if (x.rule_name !== phase) {
      clock = lanes.length ? Math.max(...lanes) + 2 * MIN : 0;
      lanes = [clock, clock, clock, clock];
      phase = x.rule_name;
    }
    const li = lanes.indexOf(Math.min(...lanes));
    starts.push(lanes[li]);
    lanes[li] += durations[i] + 20000;
  });
  const total = Math.max(...lanes) + 20 * MIN;
  const origin = now - total;
  finished.forEach((x, i) => {
    x.start_time = iso(origin + starts[i]);
    x.end_time = iso(origin + starts[i] + durations[i]);
  });
  for (const x of execs) {
    if (x.status === "started") x.start_time = iso(now - 14 * MIN - 32000);
    if (x.status !== "pending")
      x.work_dir = `/runs/sample/${x.rule_name}/${x.id}`;
  }

  return {
    format: "conseq-exec-report",
    format_version: 1,
    generated_at: iso(now),
    report_path: "/runs/sample/exec-report.json",
    pipeline: { name: "sample.conseq", run_id: "/runs/sample" },
    rules: SAMPLE_PLAN.map((p) => ({ name: p.rule_name })),
    artifacts: arts,
    executions: execs,
    plan: SAMPLE_PLAN,
  };
}
