import { useMemo } from "react";
import { Canvas } from "../components/Canvas";
import { GearGlyph } from "../components/icons";
import { curve } from "../graph/layered";
import { buildPlan, PLAN_H, PLAN_W, statusText } from "../plan/layout";
import type { EdgeKind } from "../plan/layout";
import { STATUS_DARK } from "../format";
import type { Model } from "../report/model";

export interface PlanState {
  sel: string | null;
  edges: Record<EdgeKind, boolean>;
}

export const initialPlanState = (): PlanState => ({
  sel: null,
  edges: { blocked_by: true, after: true },
});

interface Props {
  model: Model;
  state: PlanState;
  patch: (p: Partial<PlanState>) => void;
  zoom: number;
  setZoom: (z: number) => void;
  /** add a rule's executions to the graph and switch to it */
  toGraph: (rule: string) => void;
}

const KIND: Record<
  EdgeKind,
  { color: string; sw: number; dash: string; label: string }
> = {
  blocked_by: {
    color: "#2B2B27",
    sw: 2,
    dash: "none",
    label: "waits for all executions",
  },
  after: {
    color: "#2F55D4",
    sw: 1.75,
    dash: "6 5",
    label: "can start after each execution",
  },
};

export function PlanView({
  model: m,
  state: st,
  patch,
  zoom,
  setZoom,
  toGraph,
}: Props) {
  const plan = useMemo(() => buildPlan(m), [m]);
  const { rules, edges, pos, nb, stats, entry } = plan;
  const sel = st.sel && pos.has(st.sel) ? st.sel : null;

  const related = new Set<string>();
  if (sel) {
    related.add(sel);
    for (const r of nb.get(sel)!) related.add(r);
  }
  const touches = (e: { f: string; t: string }) =>
    !!sel && (e.f === sel || e.t === sel);
  const visible = edges
    .filter((e) => st.edges[e.kind])
    .sort((a, b) => Number(touches(a)) - Number(touches(b)));
  const nBlocked = edges.filter((e) => e.kind === "blocked_by").length;
  const counts: Record<EdgeKind, number> = {
    blocked_by: nBlocked,
    after: edges.length - nBlocked,
  };

  return (
    <div className="workspace">
      <div className="toolbar">
        <span style={{ fontSize: 13, fontWeight: 600 }}>Execution plan</span>
        <span className="stats">
          {rules.length} rules · {edges.length} edges
        </span>
        <div className="group" role="group" aria-label="Edge types">
          {(Object.keys(KIND) as EdgeKind[]).map((kind) => {
            const k = KIND[kind];
            const on = st.edges[kind];
            return (
              <button
                type="button"
                key={kind}
                className={"pill" + (on ? "" : " pill--off")}
                style={{ height: 30, borderRadius: 15, gap: 8 }}
                aria-pressed={on}
                title={`${on ? "Hide" : "Show"} ${kind} edges`}
                onClick={() => patch({ edges: { ...st.edges, [kind]: !on } })}
              >
                <svg
                  width="34"
                  height="12"
                  viewBox="0 0 34 12"
                  aria-hidden="true"
                  style={{ opacity: on ? 1 : 0.35 }}
                >
                  <path
                    d={kind === "blocked_by" ? "M1 6 L21 6" : "M1 6 L25 6"}
                    fill="none"
                    stroke={k.color}
                    strokeWidth={k.sw}
                    strokeDasharray={k.dash === "none" ? "none" : "5 4"}
                  />
                  {kind === "blocked_by" && (
                    <path
                      d="M23 1 L23 11"
                      fill="none"
                      stroke={k.color}
                      strokeWidth="2"
                    />
                  )}
                  <path d="M26 2 L33 6 L26 10 Z" fill={k.color} />
                </svg>
                <span>
                  <span style={{ fontFamily: "var(--mono)" }}>{kind}</span> ·{" "}
                  {k.label} ({counts[kind]})
                </span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="split">
        <Canvas
          width={plan.width}
          height={plan.height}
          zoom={zoom}
          onZoom={setZoom}
          label="Execution plan"
        >
          {visible.map((e) => {
            const k = KIND[e.kind];
            const s = pos.get(e.f)!;
            const t = pos.get(e.t)!;
            const hl = touches(e);
            const c = curve(
              s.x + PLAN_W,
              s.y + PLAN_H / 2,
              t.x,
              t.y + PLAN_H / 2,
              36
            );
            return (
              <svg
                key={`${e.kind}:${e.f}>${e.t}`}
                className="edge"
                width={plan.width}
                height={plan.height}
                aria-hidden="true"
                style={{ opacity: sel && !hl ? 0.25 : 1 }}
              >
                <path
                  d={c.d}
                  fill="none"
                  stroke={k.color}
                  strokeWidth={hl ? k.sw + 1 : k.sw}
                  strokeDasharray={k.dash}
                />
                {e.kind === "blocked_by" && (
                  <path
                    d={c.bar}
                    fill="none"
                    stroke={k.color}
                    strokeWidth="2.25"
                  />
                )}
                <path d={c.arrow} fill={k.color} />
              </svg>
            );
          })}
          {rules.map((r) => {
            const s2 = stats.get(r);
            const p = entry.get(r);
            const on = sel === r;
            const flag = !p
              ? "not in plan"
              : !s2
              ? "no execs"
              : s2.by.failed
              ? "failed"
              : s2.by.started
              ? "started"
              : s2.by.pending
              ? "pending"
              : null;
            const fs =
              flag === "failed"
                ? STATUS_DARK.failed
                : flag === "started"
                ? STATUS_DARK.started
                : STATUS_DARK.pending;
            const cls = [
              "node",
              "node--dark",
              flag === "failed" && "node--failed",
              on && "node--selected",
              sel && !related.has(r) && "node--dim",
            ]
              .filter(Boolean)
              .join(" ");
            const { x, y } = pos.get(r)!;
            return (
              <div
                key={r}
                className={cls}
                style={{ left: x, top: y, height: PLAN_H, borderRadius: 5 }}
              >
                <div className="node-actions">
                  <button
                    type="button"
                    disabled={!s2}
                    title={
                      s2
                        ? "Add this rule’s executions to the Graph view"
                        : "This rule has no executions yet"
                    }
                    onClick={() => toGraph(r)}
                  >
                    {s2
                      ? `Show ${s2.n} rule execs in Graph →`
                      : "No rule execs in this run"}
                  </button>
                </div>
                <button
                  type="button"
                  className="node-body"
                  aria-pressed={on}
                  aria-label={`Select rule ${r}`}
                  onClick={() => patch({ sel: on ? null : r })}
                >
                  <span className="node-kind">
                    <span className="word">Rule</span>
                    {flag && (
                      <span
                        className="flag"
                        style={{
                          color: fs.fg,
                          background: fs.bg,
                          borderColor: fs.border,
                          borderStyle: fs.line,
                        }}
                      >
                        {flag}
                      </span>
                    )}
                  </span>
                  <span className="node-title">
                    <GearGlyph />
                    <span>{r}</span>
                  </span>
                  <span className="node-line">
                    <span className="k">executions</span>
                    <span className="v">{s2?.n ?? 0}</span>
                  </span>
                  <span className="node-line">
                    <span className="k">status</span>
                    <span className="v">{statusText(s2)}</span>
                  </span>
                  <span className="node-line">
                    <span className="k">waits on · after</span>
                    <span className="v">
                      {p ? p.blocked_by.length : 0} · {p ? p.after.length : 0}
                    </span>
                  </span>
                </button>
              </div>
            );
          })}
        </Canvas>
        <PlanDetails plan={plan} sel={sel} patch={patch} toGraph={toGraph} />
      </div>
    </div>
  );
}

function PlanDetails({
  plan,
  sel,
  patch,
  toGraph,
}: {
  plan: ReturnType<typeof buildPlan>;
  sel: string | null;
  patch: (p: Partial<PlanState>) => void;
  toGraph: (rule: string) => void;
}) {
  if (!sel) {
    return (
      <aside className="details" aria-label="Rule details">
        <div className="none">
          <p style={{ fontWeight: 600, color: "var(--ink)" }}>
            Reading the plan
          </p>
          <p>
            Arrows point from the rule that runs first to the rule that runs
            after it.
          </p>
          <p>
            <strong>Solid with a bar</strong>:{" "}
            <span className="mono">blocked_by</span>. The next rule waits until
            every execution of the first has finished.
          </p>
          <p>
            <strong>Dashed</strong>: <span className="mono">after</span>. The
            next rule can start as soon as any one execution of the first
            finishes.
          </p>
        </div>
      </aside>
    );
  }
  const { stats, entry, edges } = plan;
  const s3 = stats.get(sel);
  const p2 = entry.get(sel) ?? { blocked_by: [], after: [] };
  const execCount = (r: string) => {
    const s = stats.get(r);
    return s ? `${s.n} execs` : "no execs";
  };
  const section = (title: string, hint: string, list: string[]) => ({
    title,
    hint,
    list,
  });
  const sections = [
    section(
      "Blocked by",
      "Starts only once every execution of these has finished",
      p2.blocked_by
    ),
    section(
      "After",
      "Can start as soon as any one execution of these finishes",
      p2.after
    ),
    section(
      "Unblocks",
      "These wait for all of this rule’s executions",
      edges
        .filter((e) => e.kind === "blocked_by" && e.f === sel)
        .map((e) => e.t)
    ),
    section(
      "Runs before",
      "These can start after each execution of this rule",
      edges.filter((e) => e.kind === "after" && e.f === sel).map((e) => e.t)
    ),
  ];
  return (
    <aside className="details" aria-label="Rule details">
      <div className="title-block">
        <span className="eyebrow">Rule</span>
        <h2>{sel}</h2>
        <span className="sub-line">
          {entry.has(sel) ? "" : "Not listed in the plan · "}
          {s3
            ? `${s3.n} executions in this run · ${statusText(s3)}`
            : "No executions in this run"}
        </span>
      </div>
      <button
        type="button"
        className="nact"
        style={{
          alignSelf: "flex-start",
          height: 32,
          padding: "0 12px",
          flexDirection: "row",
          alignItems: "center",
          fontSize: 12,
        }}
        disabled={!s3}
        onClick={() => toGraph(sel)}
      >
        {s3 ? `Show its ${s3.n} rule execs in Graph` : "No rule execs to show"}
      </button>
      {sections.map((s) => (
        <div key={s.title}>
          <h3 style={{ marginBottom: 2 }}>{s.title}</h3>
          <p className="hint">{s.hint}</p>
          {s.list.map((r) => (
            <div className="listrow" key={r}>
              <span className="main" style={{ flex: "1 1 auto", minWidth: 0 }}>
                {r}
              </span>
              <span
                style={{ flex: "none", fontSize: 11, color: "var(--muted)" }}
              >
                {execCount(r)}
              </span>
              <button
                type="button"
                className="btn"
                onClick={() => patch({ sel: r })}
              >
                Select
              </button>
            </div>
          ))}
          {s.list.length === 0 && (
            <p className="note" style={{ margin: 0 }}>
              None
            </p>
          )}
        </div>
      ))}
    </aside>
  );
}
