import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import { Canvas } from "../components/Canvas";
import { FileChip } from "../components/Card";
import { GearGlyph } from "../components/icons";
import { artDesc, artLines, buildGraph, NODE_W } from "../graph/build";
import type { GraphNode } from "../graph/build";
import { curve } from "../graph/layered";
import {
  addArt,
  addExec,
  emptySet,
  isOn,
  lineage,
  place,
  removeNode,
  showConsumers,
  showInputs,
  showOutputs,
  showProducer,
  typeOfList,
} from "../graph/workingSet";
import type { WorkingSet } from "../graph/workingSet";
import { execTiming, plural, STATUS_DARK, STATUS_LIGHT } from "../format";
import type { Resolver } from "../report/fileUrl";
import type { Model } from "../report/model";
import { filePath, isFile, propText } from "../report/values";

export interface GraphProps {
  model: Model;
  ws: WorkingSet;
  /** change the working set. `selected` optionally changes the selection in the same update. */
  edit: (fn: (g: WorkingSet) => void, selected?: string | null) => void;
  setWs: (g: WorkingSet) => void;
  selected: string | null;
  setSelected: (key: string | null) => void;
  hidden: Record<string, boolean>;
  setHidden: (h: Record<string, boolean>) => void;
  zoom: number;
  setZoom: (z: number) => void;
  resolve: Resolver;
  goArtifacts: () => void;
}

interface Action {
  label: string;
  title: string;
  run: () => void;
  disabled?: boolean;
  remove?: boolean;
}

export function GraphView(p: GraphProps) {
  const { model: m, ws: g, edit, selected, setSelected, hidden, setHidden } = p;
  const graph = useMemo(() => buildGraph(m, g, hidden), [m, g, hidden]);
  const [addText, setAddText] = useState("");
  const [addErr, setAddErr] = useState("");

  const total = g.arts.length + g.execs.length + g.groups.length;
  const sel =
    selected && graph.byKey.has(selected)
      ? selected
      : selected && stillOnSet(g, selected)
      ? selected
      : null;

  // ---- chips for showing and hiding types and rules ----
  const typeN = new Map<string, number>();
  const ruleN = new Map<string, number>();
  const bump = (mp: Map<string, number>, k: string, n = 1) =>
    mp.set(k, (mp.get(k) ?? 0) + n);
  for (const a of g.arts) bump(typeN, m.artById.get(a)!.props.type as string);
  for (const x of g.execs) bump(ruleN, m.execById.get(x)!.rule_name);
  for (const gr of g.groups) {
    if (gr.kind === "arts")
      bump(
        typeN,
        m.artById.get(gr.items[0])!.props.type as string,
        gr.items.length
      );
    else bump(ruleN, m.execById.get(gr.items[0])!.rule_name, gr.items.length);
  }
  const visChips = [
    ...m.typeOrder
      .filter((t) => typeN.has(t))
      .map((t) => ({
        key: t,
        label: t,
        count: typeN.get(t)!,
        what: "artifact type",
      })),
    ...m.ruleOrder
      .filter((r) => ruleN.has(r))
      .map((r) => ({
        key: `rule:${r}`,
        label: r,
        count: ruleN.get(r)!,
        what: "rule",
      })),
  ];

  // ---- add by status ----
  const statusAdd = (
    statuses: string[],
    label: string,
    ui: { fg: string; bg: string; border: string; line: string },
    weight = 500
  ) => {
    const all = m.execs
      .filter((x) => statuses.includes(x.status))
      .map((x) => x.id);
    const rem = all.filter((x) => !isOn(g, "execs", x));
    return { label, ui, weight, count: all.length, rem, all };
  };
  const statusAdds = [
    statusAdd(["failed"], "failed", STATUS_LIGHT.failed),
    statusAdd(["started"], "started", STATUS_LIGHT.started),
    statusAdd(["pending"], "pending", STATUS_LIGHT.pending),
    statusAdd(
      ["failed", "started", "pending"],
      "all not complete",
      { fg: "#1C1C1A", bg: "#FFFFFF", border: "#D6D5CF", line: "solid" },
      600
    ),
  ];

  const submitAdd = () => {
    const id = addText.trim();
    if (m.artById.has(id)) {
      edit((g2) => addArt(g2, id), `a:${id}`);
    } else if (m.execById.has(id)) {
      edit((g2) => addExec(g2, id), `x:${id}`);
    } else {
      setAddErr(id ? `No artifact or rule exec “${id}”` : "Type an id first");
      return;
    }
    setAddText("");
    setAddErr("");
  };

  // ---- edges ----
  const labels: { text: string; x: number; y: number; hl: boolean }[] = [];
  const touches = (e: { f: string; t: string }) =>
    !!sel && (e.f === sel || e.t === sel);
  const edges = graph.edges
    .slice()
    .sort((a, b) => Number(touches(a)) - Number(touches(b)));
  const edgeShapes = edges.map((e) => {
    const s = graph.byKey.get(e.f)!;
    const t = graph.byKey.get(e.t)!;
    const sx = s.x + NODE_W;
    const sy = s.y + s.h / 2;
    const tx = t.x;
    const ty = t.y + t.h / 2;
    const hl = touches(e);
    if (e.label)
      labels.push({
        text: e.label,
        x: Math.round(sx + (tx - sx) * 0.42),
        y: Math.round(sy + (ty - sy) * 0.42),
        hl,
      });
    return { e, hl, ...curve(sx, sy, tx, ty, 30) };
  });

  return (
    <div className="workspace">
      <div className="toolbar">
        <div className="group">
          <label className="visually-hidden" htmlFor="add-id">
            Add an artifact or execution by id
          </label>
          <input
            id="add-id"
            className="input input--sm input--mono"
            style={{ width: 210 }}
            type="text"
            placeholder="Add by id, e.g. art_42 or re_7"
            value={addText}
            onChange={(e) => {
              setAddText(e.target.value);
              setAddErr("");
            }}
            onKeyDown={(e) => e.key === "Enter" && submitAdd()}
          />
          <button type="button" className="btn" onClick={submitAdd}>
            Add
          </button>
          {addErr && (
            <span role="alert" style={{ color: "var(--danger)", fontSize: 12 }}>
              {addErr}
            </span>
          )}
        </div>
        <div
          className="group"
          role="group"
          aria-label="Add rule execs by status"
        >
          <span className="eyebrow" style={{ marginRight: 2 }}>
            Add by status
          </span>
          {statusAdds.map((s) => {
            const disabled = s.rem.length === 0;
            return (
              <button
                type="button"
                key={s.label}
                className="pill"
                disabled={disabled}
                title={
                  s.rem.length
                    ? `Add ${s.rem.length} ${s.label} rule execs (more than 8 come in as a group)`
                    : s.all.length
                    ? "All on the graph already"
                    : "None"
                }
                style={
                  disabled
                    ? undefined
                    : {
                        color: s.ui.fg,
                        background: s.ui.bg,
                        borderStyle: s.ui.line,
                        borderColor: s.ui.border,
                        fontWeight: s.weight,
                      }
                }
                onClick={() =>
                  edit((g2) =>
                    place(
                      g2,
                      "execs",
                      s.rem,
                      null,
                      "out",
                      (ids) => `${s.label} rule execs × ${ids.length}`,
                      "",
                      8
                    )
                  )
                }
              >
                {s.label}
                <span
                  style={{ fontVariantNumeric: "tabular-nums", opacity: 0.8 }}
                >
                  {s.count}
                </span>
              </button>
            );
          })}
        </div>
        <div
          className="group"
          role="group"
          aria-label="Show or hide by type and rule"
        >
          {visChips.length > 0 && (
            <span className="eyebrow" style={{ marginRight: 2 }}>
              Show
            </span>
          )}
          {visChips.map((c) => {
            const shown = !hidden[c.key];
            return (
              <button
                type="button"
                key={c.key}
                className={"pill pill--mono" + (shown ? "" : " pill--off")}
                aria-pressed={shown}
                title={`${shown ? "Hide" : "Show"} ${c.what} ${c.label}`}
                onClick={() => {
                  const h = { ...hidden };
                  if (shown) h[c.key] = true;
                  else delete h[c.key];
                  setHidden(h);
                }}
              >
                {c.label}
                <span className="n">{c.count}</span>
              </button>
            );
          })}
        </div>
        <div
          style={{
            marginLeft: "auto",
            display: "flex",
            alignItems: "center",
            gap: 12,
          }}
        >
          <span className="stats">
            {graph.nodes.length} nodes · {graph.edges.length} edges
            {graph.hiddenCount ? ` · ${graph.hiddenCount} hidden` : ""}
          </span>
          <button
            type="button"
            className="ghost ghost--muted"
            style={{ height: 32 }}
            onClick={() => {
              p.setWs(emptySet());
              setSelected(null);
            }}
          >
            Clear graph
          </button>
        </div>
      </div>

      <div className="split">
        <Canvas
          width={graph.width}
          height={graph.height}
          zoom={p.zoom}
          onZoom={p.setZoom}
          label="Graph"
          overlay={
            total === 0 ? (
              <div className="canvas-empty">
                <p style={{ fontWeight: 600, color: "var(--ink)" }}>
                  Nothing on the graph yet
                </p>
                <p style={{ marginBottom: 16 }}>
                  Click an artifact id in the Artifacts tables, or add one by id
                  above. Then grow the graph from there.
                </p>
                <button
                  type="button"
                  className="btn btn--primary"
                  style={{ height: 36, padding: "0 16px", borderRadius: 8 }}
                  onClick={p.goArtifacts}
                >
                  Go to Artifacts
                </button>
              </div>
            ) : null
          }
        >
          {edgeShapes.map(({ e, hl, d, arrow }) => {
            const color = hl ? "#2F55D4" : "#A9A8A2";
            return (
              <svg
                key={e.f + ">" + e.t}
                className="edge"
                width={graph.width}
                height={graph.height}
                aria-hidden="true"
              >
                <path
                  d={d}
                  fill="none"
                  stroke={color}
                  strokeWidth={hl ? 2 : 1.25}
                />
                <path d={arrow} fill={color} />
              </svg>
            );
          })}
          {labels.map((l, i) => (
            <span
              key={i}
              className="edge-label"
              style={{
                left: l.x,
                top: l.y,
                color: l.hl ? "#1F3FA8" : "#4A4A45",
              }}
            >
              {l.text}
            </span>
          ))}
          {graph.nodes.map((n) => (
            <NodeCard key={n.key} node={n} p={p} selected={sel === n.key} />
          ))}
        </Canvas>
        <Details p={p} sel={sel} />
      </div>
    </div>
  );
}

function stillOnSet(g: WorkingSet, key: string): boolean {
  const id = key.slice(2);
  if (key.startsWith("a:")) return g.arts.includes(id);
  if (key.startsWith("x:")) return g.execs.includes(id);
  return g.groups.some((x) => x.id === id);
}

// ---- nodes ----

function NodeCard({
  node: n,
  p,
  selected,
}: {
  node: GraphNode;
  p: GraphProps;
  selected: boolean;
}) {
  const { model: m, ws: g, edit } = p;
  const key = n.key;
  const remove: Action = {
    label: "×",
    title: "Remove from graph",
    remove: true,
    run: () => {
      edit((g2) => removeNode(g2, key), p.selected === key ? null : undefined);
    },
  };

  let actions: Action[];
  let kindWord: string;
  let title: string;
  let idText = "";
  let lines: { k: string; v: string }[] = [];
  let status: {
    text: string;
    style: typeof STATUS_DARK[keyof typeof STATUS_DARK];
  } | null = null;
  let dark = false;
  let failed = false;
  let aria: string;

  if (n.kind === "a") {
    const a = m.artById.get(n.id)!;
    const prod = m.prov.get(n.id);
    const cons = m.consumers.get(n.id) ?? [];
    const rem = cons.filter((x) => !isOn(g, "execs", x));
    const prodOn = !!prod && g.execs.includes(prod.exec);
    kindWord = "Artifact";
    title = a.props.type as string;
    idText = n.id;
    lines = artLines(m, n.id, 3);
    aria = `Select artifact ${n.id}`;
    actions = [
      {
        label: "← producer",
        title: prod
          ? prodOn
            ? `Producer ${prod.rule} is on the graph`
            : `Show producing rule exec: ${prod.rule}`
          : "No producing rule exec",
        disabled: !prod || prodOn,
        run: () => edit((g2) => showProducer(m, g2, n.id)),
      },
      {
        label: cons.length
          ? rem.length
            ? `consumers ${cons.length} →`
            : "consumers shown"
          : "no consumers",
        title: rem.length
          ? `Show the ${rem.length} rule execs that consume this`
          : "Nothing more to show",
        disabled: !rem.length,
        run: () => edit((g2) => showConsumers(m, g2, n.id)),
      },
      remove,
    ];
  } else if (n.kind === "x") {
    const ex = m.execById.get(n.id)!;
    dark = true;
    failed = ex.status === "failed";
    const vars = Object.keys(ex.inputs);
    kindWord = "Rule exec";
    title = ex.rule_name;
    idText = n.id;
    aria = `Select rule exec ${ex.rule_name} ${n.id}`;
    status = { text: ex.status, style: STATUS_DARK[ex.status] };
    vars.slice(0, 2).forEach((v) =>
      lines.push({
        k: v,
        v: `${ex.inputs[v].length} ${typeOfList(m, ex.inputs[v])}`,
      })
    );
    if (vars.length > 2)
      lines[1] = { k: `+${vars.length - 1} more inputs`, v: "" };
    if (!vars.length) lines.push({ k: "no inputs", v: "" });
    lines.push(execTiming(m, ex));
    const nIn = vars.reduce((s, v) => s + ex.inputs[v].length, 0);
    const remIn = Object.values(ex.inputs)
      .flat()
      .filter((a) => !isOn(g, "arts", a));
    const remOut = ex.outputs.filter((o) => !isOn(g, "arts", o));
    actions = [
      {
        label: nIn
          ? remIn.length
            ? `← inputs ${nIn}`
            : "inputs shown"
          : "no inputs",
        title: remIn.length
          ? `Show the ${remIn.length} input artifacts`
          : "Nothing more to show",
        disabled: !remIn.length,
        run: () => edit((g2) => showInputs(m, g2, n.id)),
      },
      {
        label: remOut.length
          ? `outputs ${ex.outputs.length} →`
          : ex.outputs.length
          ? "outputs shown"
          : "no outputs",
        title: remOut.length
          ? `Show the ${remOut.length} output artifacts`
          : "Nothing more to show",
        disabled: !remOut.length,
        run: () => edit((g2) => showOutputs(m, g2, n.id)),
      },
      remove,
    ];
  } else {
    const gr = g.groups.find((x) => x.id === n.id)!;
    const isX = gr.kind === "execs";
    dark = isX;
    kindWord = isX ? "Group of rule execs" : "Group of artifacts";
    title = gr.label;
    aria = `Select group ${gr.label}`;
    const counts: Record<string, number> = {};
    if (isX)
      for (const i of gr.items) {
        const s = m.execById.get(i)!.status;
        if (s !== "complete") counts[s] = (counts[s] ?? 0) + 1;
      }
    lines = [
      {
        k: "collapsed group",
        v: `${gr.items.length} ${
          isX ? "rule execs" : "artifacts"
        }${Object.entries(counts)
          .map(([k, c]) => ` · ${c} ${k}`)
          .join("")}`,
      },
    ];
    actions = [
      {
        label: "Pick from list",
        title: "Choose items in the details panel",
        run: () => p.setSelected(key),
      },
      {
        label: `Expand all ${gr.items.length}`,
        title: "Put every item on the graph",
        run: () =>
          edit((g2) => {
            removeNode(g2, key);
            for (const i of gr.items) (isX ? addExec : addArt)(g2, i);
          }),
      },
      remove,
    ];
  }

  const cls = [
    "node",
    dark && "node--dark",
    n.grouped && "node--group",
    failed && "node--failed",
    selected && "node--selected",
  ]
    .filter(Boolean)
    .join(" ");
  return (
    <div className={cls} style={{ left: n.x, top: n.y, height: n.h }}>
      <div className="node-actions">
        {actions.map((a) => (
          <button
            type="button"
            key={a.label}
            className={a.remove ? "x" : undefined}
            title={a.title}
            aria-label={a.title}
            disabled={a.disabled}
            onClick={a.run}
          >
            {a.label}
          </button>
        ))}
      </div>
      <button
        type="button"
        className="node-body"
        onClick={() => p.setSelected(key)}
        aria-label={aria}
        aria-pressed={selected}
      >
        <span className="node-kind">
          <span className="word">{kindWord}</span>
          <span className="id">{idText}</span>
          {status && (
            <span
              className="flag"
              style={{
                color: status.style.fg,
                background: status.style.bg,
                borderColor: status.style.border,
                borderStyle: status.style.line,
              }}
            >
              {status.text}
            </span>
          )}
        </span>
        <span className="node-title">
          {dark && <GearGlyph />}
          <span>{title}</span>
        </span>
        {lines.map((ln, i) => (
          <span className="node-line" key={i}>
            <span className="k">{ln.k}</span>
            <span className="v">{ln.v}</span>
          </span>
        ))}
      </button>
    </div>
  );
}

// ---- details panel ----

interface Row {
  main: string;
  sub: string;
  shown: boolean;
  btnLabel: string;
  run: () => void;
}
interface Sec {
  title: string;
  rows: Row[];
  emptyText: string;
  action?: () => void;
  actionLabel?: string;
}

const CAP = 40;

function Details({ p, sel }: { p: GraphProps; sel: string | null }) {
  const { model: m, ws: g, edit, resolve } = p;

  if (!sel) {
    return (
      <aside className="details" aria-label="Details">
        <div className="none">
          <p style={{ fontWeight: 600, color: "var(--ink)" }}>Details</p>
          <p>
            Click a node's title to see all of its properties, inputs and
            consumers, and add just the ones you want.
          </p>
        </div>
      </aside>
    );
  }

  const artRow = (id: string): Row => {
    const a = m.artById.get(id)!;
    const on = g.arts.includes(id);
    const desc = artDesc(m, id);
    return {
      main: id,
      sub: `${a.props.type as string}${desc ? " · " + desc : ""}`,
      shown: on,
      btnLabel: on ? "On graph" : "Add",
      run: () => edit((g2) => addArt(g2, id)),
    };
  };
  const execRow = (id: string): Row => {
    const ex = m.execById.get(id)!;
    const on = g.execs.includes(id);
    const ins = Object.keys(ex.inputs)
      .map((v) => `${v} ×${ex.inputs[v].length}`)
      .join(", ");
    return {
      main: `${ex.rule_name} · ${id}`,
      sub:
        (ex.status !== "complete" ? ex.status + " · " : "") +
        (ins || "no inputs"),
      shown: on,
      btnLabel: on ? "On graph" : "Add",
      run: () => edit((g2) => addExec(g2, id)),
    };
  };

  const lineageButtons = (dir: "up" | "down", word: string) => {
    const L = lineage(m, sel, dir);
    const total = L.arts.length + L.execs.length;
    const fresh =
      L.arts.filter((a) => !g.arts.includes(a)).length +
      L.execs.filter((x) => !g.execs.includes(x)).length;
    return {
      dir,
      label: fresh
        ? `Add all ${word} (${fresh})`
        : total
        ? `All ${word} on graph`
        : `Nothing ${word}`,
      sub: total
        ? `${plural(L.execs.length, "rule exec")} · ${plural(
            L.arts.length,
            "artifact"
          )}`
        : dir === "up"
        ? "No inputs feed into this"
        : "Nothing consumes this",
      disabled: !fresh,
      run: () =>
        edit((g2) => {
          for (const x of L.execs) addExec(g2, x);
          for (const a of L.arts) addArt(g2, a);
        }),
    };
  };

  let kind: string;
  let title: string;
  let sub: string;
  let props: { k: string; v: ReactNode }[] = [];
  let sections: Sec[] = [];
  let hasLineage = true;

  if (sel.startsWith("a:")) {
    const id = sel.slice(2);
    const A = m.artById.get(id)!;
    const prod = m.prov.get(id);
    const byRule = new Map<string, string[]>();
    for (const x of m.consumers.get(id) ?? []) {
      const r = m.execById.get(x)!.rule_name;
      byRule.set(r, [...(byRule.get(r) ?? []), x]);
    }
    const consRows: Row[] = [...byRule].map(([r, xs]) => {
      const on = xs.every((x) => isOn(g, "execs", x));
      return {
        main: r,
        sub: `${plural(xs.length, "rule exec")}${
          xs.length > 4 ? " · added as a group" : ""
        }`,
        shown: on,
        btnLabel: on ? "On graph" : "Show",
        run: () => edit((g2) => showConsumers(m, g2, id, r)),
      };
    });
    kind = "Artifact";
    title = A.props.type as string;
    sub = id;
    props = Object.entries(A.props)
      .filter(([k]) => k !== "type")
      .map(([k, v]) => ({
        k,
        v: isFile(v) ? (
          <FileChip name={propText(v)} path={filePath(v)} resolve={resolve} />
        ) : (
          v
        ),
      }));
    sections = [
      {
        title: "Produced by",
        rows: prod ? [execRow(prod.exec)] : [],
        emptyText: "No producing rule exec",
      },
      {
        title: "Consumed by",
        rows: consRows,
        emptyText: "Not consumed by any rule exec",
      },
    ];
  } else if (sel.startsWith("x:")) {
    const id = sel.slice(2);
    const X = m.execById.get(id)!;
    kind = "Rule exec";
    title = X.rule_name;
    sub = id;
    const t = execTiming(m, X);
    props = [
      { k: "status", v: X.status },
      { k: "start_time", v: X.start_time ?? "—" },
      { k: "end_time", v: X.end_time ?? "—" },
      { k: t.k, v: t.v || "—" },
      {
        k: "work_dir",
        v: X.work_dir ? (
          <FileChip name={X.work_dir} path={X.work_dir} resolve={resolve} dir />
        ) : (
          "—"
        ),
      },
    ];
    sections = Object.entries(X.inputs).map(([v, ids]) => ({
      title: `Input · ${v} (${ids.length})`,
      rows: ids.map(artRow),
      emptyText: "None",
      ...(ids.some((a) => !g.arts.includes(a))
        ? {
            action: () => edit((g2) => ids.forEach((a) => addArt(g2, a))),
            actionLabel: "Add all",
          }
        : {}),
    }));
    if (!sections.length)
      sections.push({
        title: "Inputs",
        rows: [],
        emptyText: "This rule exec has no inputs",
      });
    sections.push({
      title: `Outputs (${X.outputs.length})`,
      rows: X.outputs.map(artRow),
      emptyText: "None",
      ...(X.outputs.some((a) => !g.arts.includes(a))
        ? {
            action: () => edit((g2) => X.outputs.forEach((a) => addArt(g2, a))),
            actionLabel: "Add all",
          }
        : {}),
    });
  } else {
    const GR = g.groups.find((x) => `g:${x.id}` === sel)!;
    const isX = GR.kind === "execs";
    hasLineage = false;
    kind = "Collapsed group";
    title = GR.label;
    sub = `${GR.items.length} ${
      isX ? "rule execs" : "artifacts"
    } not yet on the graph`;
    sections = [
      {
        title: "Items",
        rows: GR.items.map(isX ? execRow : artRow),
        emptyText: "None",
        action: () =>
          edit((g2) => {
            removeNode(g2, sel);
            for (const i of GR.items) (isX ? addExec : addArt)(g2, i);
          }, null),
        actionLabel: "Add all",
      },
    ];
  }

  const up = hasLineage ? lineageButtons("up", "upstream") : null;
  const down = hasLineage ? lineageButtons("down", "downstream") : null;

  return (
    <aside className="details" aria-label="Details">
      <div className="title-block">
        <span className="eyebrow">{kind}</span>
        <h2>{title}</h2>
        <span className="sub-line mono">{sub}</span>
      </div>
      {up && down && (
        <div className="lineage">
          <button
            type="button"
            className="nact"
            disabled={up.disabled}
            onClick={up.run}
          >
            <span className="big">← {up.label}</span>
            <span className="small">{up.sub}</span>
          </button>
          <button
            type="button"
            className="nact"
            disabled={down.disabled}
            onClick={down.run}
          >
            <span className="big">{down.label} →</span>
            <span className="small">{down.sub}</span>
          </button>
        </div>
      )}
      {props.length > 0 && (
        <div>
          <h3>Properties</h3>
          {props.map((r) => (
            <div className="kv" key={r.k}>
              <span className="k">{r.k}</span>
              <span className="v">{r.v}</span>
            </div>
          ))}
        </div>
      )}
      {sections.map((s) => (
        <div key={s.title}>
          <div className="section-title">
            <h3>{s.title}</h3>
            {s.action && (
              <button type="button" className="ghost" onClick={s.action}>
                {s.actionLabel}
              </button>
            )}
          </div>
          {s.rows.slice(0, CAP).map((r) => (
            <div className="listrow" key={r.main}>
              <span className="text">
                <span className="main">{r.main}</span>
                <span className="sub2">{r.sub}</span>
              </span>
              <button
                type="button"
                className="btn"
                disabled={r.shown}
                onClick={r.run}
              >
                {r.btnLabel}
              </button>
            </div>
          ))}
          {s.rows.length === 0 && <p className="note">{s.emptyText}</p>}
          {s.rows.length > CAP && (
            <p className="note">+{s.rows.length - CAP} more not listed</p>
          )}
        </div>
      ))}
    </aside>
  );
}
