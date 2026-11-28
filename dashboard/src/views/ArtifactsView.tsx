import { useEffect, useMemo, useRef } from "react";
import type { Model } from "../report/model";
import type { Resolver } from "../report/fileUrl";
import { filePath, isFile, isNumeric, propText } from "../report/values";
import type { Artifact } from "../types";
import { FileChip } from "../components/Card";
import {
  ColumnsGlyph,
  Chevron,
  Cross,
  Dash,
  GraphGlyph,
  Tick,
} from "../components/icons";
import { plural } from "../format";

export interface ArtState {
  /** key -> the values selected for it ("@rule" is "produced by") */
  filters: Record<string, string[]>;
  query: string;
  moreKeys: Record<string, boolean>;
  collapsed: Record<string, boolean>;
  sort: Record<string, { k: string; dir: 1 | -1 }>;
  limits: Record<string, number>;
  /** columns which are hidden. (They can still be filtered on.) */
  hidden: Record<string, boolean>;
  colsOpen: boolean;
  colQuery: string;
  colTypeOpen: Record<string, boolean>;
  colOnlyResults: boolean;
}

export const initialArtState = (): ArtState => ({
  filters: {},
  query: "",
  moreKeys: {},
  collapsed: {},
  sort: {},
  limits: {},
  hidden: {},
  colsOpen: false,
  colQuery: "",
  colTypeOpen: {},
  colOnlyResults: true,
});

interface Props {
  model: Model;
  state: ArtState;
  patch: (p: Partial<ArtState>) => void;
  onGraph: (artId: string) => void;
  onGraphIds: Set<string>;
  resolve: Resolver;
  pageSize?: number;
  valuesPerKey?: number;
}

const RULE_KEY = "@rule";
const keyLabel = (k: string) => (k === RULE_KEY ? "produced by" : k);

function cellValue(m: Model, a: Artifact, k: string): string | undefined {
  if (k === RULE_KEY) return m.prov.get(a.id)?.rule;
  const v = a.props[k];
  return typeof v === "string" ? v : undefined;
}

export function ArtifactsView({
  model: m,
  state: st,
  patch,
  onGraph,
  onGraphIds,
  resolve,
  pageSize = 12,
  valuesPerKey = 6,
}: Props) {
  const F = st.filters;
  const H = st.hidden;

  const setFilter = (k: string, v: string, on: boolean) => {
    const list = (F[k] ?? []).filter((x) => x !== v);
    if (on) list.push(v);
    const f = { ...F };
    if (list.length) f[k] = list;
    else delete f[k];
    patch({ filters: f, limits: {} });
  };

  const match = (a: Artifact, skip: string | null) =>
    Object.keys(F).every(
      (k) => k === skip || F[k].includes(cellValue(m, a, k) as string)
    );
  const filtered = useMemo(() => m.arts.filter((a) => match(a, null)), [m, F]); // eslint-disable-line react-hooks/exhaustive-deps

  // Facets: counts for each key ignore that key's own filter, so sibling values stay visible.
  const q = st.query.trim().toLowerCase();
  const facets = useMemo(() => {
    const out: {
      key: string;
      distinct: number;
      values: { v: string; count: number; on: boolean }[];
      hasMore: boolean;
      expanded: boolean;
    }[] = [];
    for (const k of [...m.facetKeys, RULE_KEY]) {
      const counts = new Map<string, number>();
      for (const a of m.arts) {
        if (!match(a, k)) continue;
        const v = cellValue(m, a, k);
        if (v !== undefined) counts.set(v, (counts.get(v) ?? 0) + 1);
      }
      const active = F[k] ?? [];
      for (const v of active) if (!counts.has(v)) counts.set(v, 0);
      let vals = [...counts.keys()].sort(
        (a, b) => counts.get(b)! - counts.get(a)! || (a < b ? -1 : 1)
      );
      if (!vals.length) continue;
      const keyHit = !q || keyLabel(k).toLowerCase().includes(q);
      if (!keyHit) {
        vals = vals.filter(
          (v) => v.toLowerCase().includes(q) || active.includes(v)
        );
        if (!vals.length) continue;
      }
      const expanded = !!st.moreKeys[k] || (!!q && !keyHit);
      const shown = expanded ? vals : vals.slice(0, valuesPerKey);
      for (const v of active) if (!shown.includes(v)) shown.push(v);
      out.push({
        key: k,
        distinct: counts.size,
        values: shown.map((v) => ({
          v,
          count: counts.get(v)!,
          on: active.includes(v),
        })),
        hasMore: vals.length > valuesPerKey && !(q && !keyHit),
        expanded: !!st.moreKeys[k],
      });
    }
    return out;
  }, [m, F, q, st.moreKeys, valuesPerKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const typesInResults = useMemo(
    () => new Set(filtered.map((a) => a.props.type as string)),
    [filtered]
  );
  const sections = useMemo(
    () =>
      m.typeOrder
        .map((t) => ({
          type: t,
          rows: filtered.filter((a) => a.props.type === t),
        }))
        .filter((s) => s.rows.length),
    [m, filtered]
  );

  const chips = Object.entries(F).flatMap(([k, vs]) =>
    vs.map((v) => ({ k, v }))
  );
  const hiddenTotal = Object.keys(H).length;

  return (
    <div className="artifacts">
      <aside className="facets" aria-label="Filter by property">
        <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <span className="eyebrow">Filter by property</span>
          <input
            className="input"
            type="search"
            placeholder="Find a key or value…"
            value={st.query}
            onChange={(e) => patch({ query: e.target.value })}
          />
        </label>
        {facets.map((f) => (
          <section className="facet" key={f.key}>
            <div className="facet-head">
              <span className="name">{keyLabel(f.key)}</span>
              <span className="distinct">{plural(f.distinct, "value")}</span>
            </div>
            {f.values.map(({ v, count, on }) => (
              <button
                type="button"
                className="opt"
                key={v}
                aria-pressed={on}
                onClick={() => setFilter(f.key, v, !on)}
              >
                <span className={"check" + (on ? " check--on" : "")}>
                  {on && <Tick />}
                </span>
                <span className="label">{v}</span>
                <span className="count">{count}</span>
              </button>
            ))}
            {f.hasMore && (
              <button
                type="button"
                className="ghost"
                style={{ alignSelf: "flex-start" }}
                onClick={() =>
                  patch({ moreKeys: { ...st.moreKeys, [f.key]: !f.expanded } })
                }
              >
                {f.expanded ? "Show fewer" : `Show all ${f.distinct}`}
              </button>
            )}
          </section>
        ))}
        {facets.length === 0 && (
          <p style={{ margin: 0, padding: "0 8px", color: "var(--muted)" }}>
            {st.query ? (
              <>No keys or values match “{st.query}”.</>
            ) : (
              "No properties to filter on."
            )}
          </p>
        )}
      </aside>

      <main className="results">
        <div className="card filter-bar">
          <div className="chips">
            {chips.map(({ k, v }) => (
              <span className="chip" key={k + "\0" + v}>
                <span>{keyLabel(k)}</span>
                <span className="eq">=</span>
                <span style={{ fontWeight: 500 }}>{v}</span>
                <button
                  type="button"
                  aria-label={`Remove filter ${keyLabel(k)} = ${v}`}
                  onClick={() => setFilter(k, v, false)}
                >
                  <Cross stroke="#1F3FA8" />
                </button>
              </span>
            ))}
            {chips.length === 0 && (
              <span style={{ color: "var(--muted)" }}>
                No filters. Pick a value on the left, or click any value in a
                table.
              </span>
            )}
            {chips.length > 0 && (
              <button
                type="button"
                className="ghost ghost--muted"
                style={{ marginLeft: "auto", padding: "6px 10px" }}
                onClick={() => patch({ filters: {}, limits: {} })}
              >
                Clear all
              </button>
            )}
          </div>
          <div className="summary-line">
            <span>
              <strong>{filtered.length}</strong> of {m.arts.length} artifacts
              match, in {plural(sections.length, "type")}
            </span>
            <span>
              Same key: any value matches · Different keys: all must match
            </span>
            <ColumnsPicker
              model={m}
              state={st}
              patch={patch}
              typesInResults={typesInResults}
              hiddenTotal={hiddenTotal}
            />
          </div>
        </div>

        {sections.map(({ type, rows }) => (
          <TypeSection
            key={type}
            model={m}
            type={type}
            rows={rows}
            state={st}
            patch={patch}
            setFilter={setFilter}
            onGraph={onGraph}
            onGraphIds={onGraphIds}
            resolve={resolve}
            pageSize={pageSize}
          />
        ))}

        {filtered.length === 0 && (
          <div className="empty">
            <p>
              {m.arts.length === 0
                ? "This report has no artifacts yet."
                : "No artifact matches all of these filters."}
            </p>
            {m.arts.length > 0 && (
              <button
                type="button"
                className="btn"
                style={{ height: 36, padding: "0 16px", borderRadius: 8 }}
                onClick={() => patch({ filters: {}, limits: {} })}
              >
                Clear filters
              </button>
            )}
          </div>
        )}
      </main>
    </div>
  );
}

function TypeSection({
  model: m,
  type: t,
  rows: allRows,
  state: st,
  patch,
  setFilter,
  onGraph,
  onGraphIds,
  resolve,
  pageSize,
}: {
  model: Model;
  type: string;
  rows: Artifact[];
  state: ArtState;
  patch: (p: Partial<ArtState>) => void;
  setFilter: (k: string, v: string, on: boolean) => void;
  onGraph: (id: string) => void;
  onGraphIds: Set<string>;
  resolve: Resolver;
  pageSize: number;
}) {
  const H = st.hidden;
  const F = st.filters;
  const isActive = (k: string, v: string) => (F[k] ?? []).includes(v);

  // columns whose value is the same on every row are shown once, in the header
  const constants: { key: string; value: string }[] = [];
  const cols: string[] = [];
  let hiddenHere = 0;
  for (const k of m.typeKeys.get(t)!) {
    if (H[k]) {
      hiddenHere++;
      continue;
    }
    const first = allRows[0].props[k];
    const same =
      allRows.length > 1 &&
      typeof first === "string" &&
      allRows.every((a) => a.props[k] === first);
    if (same) constants.push({ key: k, value: first as string });
    else cols.push(k);
  }

  const srt = st.sort[t];
  const rows = useMemo(() => {
    if (!srt) return allRows;
    const get = (a: Artifact): string | undefined => {
      if (srt.k === "@id") return a.id;
      if (srt.k === "@used") return String(m.used.get(a.id) ?? 0);
      if (srt.k === RULE_KEY) return m.prov.get(a.id)?.rule;
      const v = a.props[srt.k];
      return v === undefined ? undefined : propText(v);
    };
    return allRows.slice().sort((a, b) => {
      const x = get(a);
      const y = get(b);
      if (x === undefined) return y === undefined ? 0 : 1;
      if (y === undefined) return -1;
      const c =
        isNumeric(x) && isNumeric(y)
          ? parseFloat(x) - parseFloat(y)
          : x < y
          ? -1
          : x > y
          ? 1
          : 0;
      return srt.dir * c;
    });
  }, [allRows, srt, m]);

  const limit = st.limits[t] ?? pageSize;
  let showId = !H["@id"];
  const showRule = !H[RULE_KEY];
  const showUsed = !H["@used"];
  if (!showId && !showRule && !showUsed && !cols.length) showId = true;
  const tracks: string[] = [];
  let minWidth = 0;
  if (showId) tracks.push("112px"), (minWidth += 112);
  for (let i = 0; i < cols.length; i++)
    tracks.push("minmax(130px, 1fr)"), (minWidth += 130);
  if (showRule) tracks.push("190px"), (minWidth += 190);
  if (showUsed) tracks.push("112px"), (minWidth += 112);
  const gridCols = tracks.join(" ");

  const numericCol = new Map(
    cols.map((k) => [
      k,
      allRows.every((a) => {
        const v = a.props[k];
        return v === undefined || (typeof v === "string" && isNumeric(v));
      }),
    ])
  );

  const header = (key: string, label: string, right = false) => {
    const on = srt?.k === key;
    return (
      <button
        type="button"
        key={key}
        className={"th" + (right ? " th--end" : "")}
        aria-label={`Sort by ${label}`}
        aria-sort={on ? (srt!.dir > 0 ? "ascending" : "descending") : undefined}
        onClick={() => {
          const s = { ...st.sort };
          if (on && srt!.dir > 0) s[t] = { k: key, dir: -1 };
          else if (on) delete s[t];
          else s[t] = { k: key, dir: 1 };
          patch({ sort: s });
        }}
      >
        <span>{label}</span>
        <span aria-hidden="true" style={{ fontSize: 12 }}>
          {on ? (srt!.dir > 0 ? "↑" : "↓") : ""}
        </span>
      </button>
    );
  };

  const open = !st.collapsed[t];
  return (
    <section className="card section">
      <div className={"section-head" + (open ? " section-head--open" : "")}>
        <button
          type="button"
          className="icon-btn"
          aria-expanded={open}
          aria-label={`${open ? "Collapse" : "Expand"} ${t}`}
          onClick={() => patch({ collapsed: { ...st.collapsed, [t]: open } })}
        >
          <Chevron rotate={open ? 90 : 0} />
        </button>
        <h2>{t}</h2>
        <span className="count">{plural(allRows.length, "artifact")}</span>
        {constants.map((c) => (
          <span
            className="const"
            key={c.key}
            title="Same value in every row shown"
          >
            {c.key} = {c.value}
          </span>
        ))}
        {hiddenHere > 0 && (
          <button
            type="button"
            className="ghost ghost--muted"
            style={{ marginLeft: "auto" }}
            onClick={() => patch({ colsOpen: true })}
          >
            {hiddenHere === 1
              ? "1 column hidden"
              : `${hiddenHere} columns hidden`}
          </button>
        )}
      </div>
      {open && (
        <>
          <div className="table-scroll">
            <div style={{ minWidth }}>
              <div
                className="trow trow--head"
                style={{ gridTemplateColumns: gridCols }}
              >
                {showId && header("@id", "id")}
                {cols.map((k) => header(k, k, numericCol.get(k)))}
                {showRule && header(RULE_KEY, "produced by")}
                {showUsed && header("@used", "used by", true)}
              </div>
              {rows.slice(0, limit).map((a) => {
                const onG = onGraphIds.has(a.id);
                const p = m.prov.get(a.id);
                const used = m.used.get(a.id) ?? 0;
                return (
                  <div
                    className="trow"
                    key={a.id}
                    style={{ gridTemplateColumns: gridCols }}
                  >
                    {showId && (
                      <div className="td">
                        <button
                          type="button"
                          className={"cell cell--id" + (onG ? " cell--on" : "")}
                          title={
                            onG
                              ? "On the graph: open it there"
                              : "Show on the graph"
                          }
                          onClick={() => onGraph(a.id)}
                        >
                          <GraphGlyph />
                          {a.id}
                        </button>
                      </div>
                    )}
                    {cols.map((k) => {
                      const v = a.props[k];
                      const right = numericCol.get(k);
                      return (
                        <div
                          className={"td" + (right ? " td--end" : "")}
                          key={k}
                        >
                          {v === undefined ? (
                            <span
                              aria-label="no value"
                              style={{
                                padding: "0 6px",
                                color: "var(--faint)",
                              }}
                            >
                              —
                            </span>
                          ) : isFile(v) ? (
                            <FileChip
                              name={propText(v)}
                              path={filePath(v)}
                              resolve={resolve}
                            />
                          ) : (
                            <button
                              type="button"
                              className={
                                "cell" + (isActive(k, v) ? " cell--on" : "")
                              }
                              title={`Filter ${k} = ${v}`}
                              onClick={() => setFilter(k, v, true)}
                            >
                              {v}
                            </button>
                          )}
                        </div>
                      );
                    })}
                    {showRule && (
                      <div className="td">
                        {p ? (
                          <span
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: 6,
                              minWidth: 0,
                            }}
                          >
                            <button
                              type="button"
                              className={
                                "cell cell--rule" +
                                (isActive(RULE_KEY, p.rule) ? " cell--on" : "")
                              }
                              title={`Filter produced by = ${p.rule}`}
                              onClick={() => setFilter(RULE_KEY, p.rule, true)}
                            >
                              {p.rule}
                            </button>
                            <span className="sub" style={{ padding: 0 }}>
                              {p.exec}
                            </span>
                          </span>
                        ) : (
                          <span
                            aria-label="no value"
                            style={{ padding: "0 6px", color: "var(--faint)" }}
                          >
                            —
                          </span>
                        )}
                      </div>
                    )}
                    {showUsed && (
                      <div className="td td--end">
                        {used ? (
                          <span className="plain">
                            {plural(used, "rule exec")}
                          </span>
                        ) : (
                          <span
                            aria-label="no value"
                            style={{ padding: "0 6px", color: "var(--faint)" }}
                          >
                            —
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
          {rows.length > limit && (
            <div style={{ padding: "8px 12px" }}>
              <button
                type="button"
                className="ghost"
                style={{ padding: "6px 10px", fontSize: 13 }}
                onClick={() =>
                  patch({ limits: { ...st.limits, [t]: limit + pageSize * 4 } })
                }
              >
                Show {Math.min(pageSize * 4, rows.length - limit)} more of{" "}
                {rows.length - limit} remaining
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function SwitchRow({
  model: m,
  hidden,
  setHidden,
  k,
  label,
  meta,
  metaTitle,
}: {
  model: Model;
  hidden: Record<string, boolean>;
  setHidden: (k: string, hide: boolean) => void;
  k: string;
  label: string;
  meta?: string;
  metaTitle?: string;
}) {
  const shown = !hidden[k];
  return (
    <button
      type="button"
      className="opt"
      role="switch"
      aria-checked={shown}
      onClick={() => setHidden(k, shown)}
    >
      <span className={"check" + (shown ? " check--on" : "")}>
        {shown && <Tick />}
      </span>
      <span className="label">{label}</span>
      {m.fileKeys.has(k) && <span className="file-tag">file</span>}
      {meta && (
        <span className="meta" title={metaTitle}>
          {meta}
        </span>
      )}
    </button>
  );
}

function ColumnsPicker({
  model: m,
  state: st,
  patch,
  typesInResults,
  hiddenTotal,
}: {
  model: Model;
  state: ArtState;
  patch: (p: Partial<ArtState>) => void;
  typesInResults: Set<string>;
  hiddenTotal: number;
}) {
  const H = st.hidden;
  const wrap = useRef<HTMLDivElement>(null);

  // close on Escape or a click elsewhere
  useEffect(() => {
    if (!st.colsOpen) return;
    const onKey = (e: KeyboardEvent) =>
      e.key === "Escape" && patch({ colsOpen: false });
    const onDown = (e: MouseEvent) => {
      if (wrap.current && !wrap.current.contains(e.target as Node))
        patch({ colsOpen: false });
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDown);
    };
  }, [st.colsOpen, patch]);

  const setHidden = (k: string, hide: boolean) => {
    const h = { ...H };
    if (hide) h[k] = true;
    else delete h[k];
    patch({ hidden: h });
  };

  const cq = st.colQuery.trim().toLowerCase();
  const listed = m.typeOrder.filter(
    (t) => !st.colOnlyResults || typesInResults.has(t)
  );
  const groups = listed
    .map((t) => {
      const all = m.typeKeys.get(t)!;
      const typeHit = !cq || t.toLowerCase().includes(cq);
      const keys = typeHit
        ? all
        : all.filter((k) => k.toLowerCase().includes(cq));
      return { t, all, keys };
    })
    .filter((g) => g.keys.length);
  const anyOpen = groups.some((g) => (cq ? true : !!st.colTypeOpen[g.t]));
  const builtins = [
    ["@id", "id", "artifact id"],
    [RULE_KEY, "produced by", "rule · execution"],
    ["@used", "used by", "consuming rule execs"],
  ].filter((b) => !cq || b[1].includes(cq));

  return (
    <div className="cols-wrap" ref={wrap}>
      <button
        type="button"
        className="cols-btn"
        aria-expanded={st.colsOpen}
        aria-controls="cols-panel"
        onClick={() => patch({ colsOpen: !st.colsOpen })}
      >
        <ColumnsGlyph />
        <span>Columns</span>
        {hiddenTotal > 0 && (
          <span
            className="badge"
            style={{ padding: "1px 7px", borderRadius: 10 }}
          >
            {hiddenTotal} hidden
          </span>
        )}
      </button>
      {st.colsOpen && (
        <div
          id="cols-panel"
          className="cols-panel"
          role="dialog"
          aria-label="Choose columns"
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              padding: "12px 12px 8px 16px",
            }}
          >
            <span style={{ fontWeight: 600, fontSize: 13, flexGrow: 1 }}>
              Columns
            </span>
            <button
              type="button"
              className="ghost"
              onClick={() => patch({ hidden: {} })}
            >
              Show all
            </button>
            <button
              type="button"
              className="ghost"
              onClick={() =>
                patch({
                  hidden: Object.fromEntries(m.colKeys.map((k) => [k, true])),
                })
              }
            >
              Hide all
            </button>
          </div>
          <div
            style={{
              padding: "0 12px 8px",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <label className="visually-hidden" htmlFor="col-q">
              Find a type or column
            </label>
            <input
              id="col-q"
              className="input input--sm"
              type="search"
              placeholder="Find a type or column…"
              value={st.colQuery}
              onChange={(e) => patch({ colQuery: e.target.value })}
            />
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
                fontSize: 12,
                color: "var(--ink-2)",
              }}
            >
              <label
                style={{
                  display: "flex",
                  flexDirection: "row",
                  alignItems: "center",
                  gap: 6,
                  cursor: "pointer",
                  minHeight: 28,
                }}
              >
                <input
                  type="checkbox"
                  checked={st.colOnlyResults}
                  onChange={() => patch({ colOnlyResults: !st.colOnlyResults })}
                  style={{
                    margin: 0,
                    width: 14,
                    height: 14,
                    accentColor: "var(--accent)",
                  }}
                />
                <span>Only types in results</span>
              </label>
              <button
                type="button"
                className="ghost"
                onClick={() =>
                  patch({
                    colTypeOpen: anyOpen
                      ? {}
                      : Object.fromEntries(listed.map((t) => [t, true])),
                    colQuery: anyOpen ? "" : st.colQuery,
                  })
                }
              >
                {anyOpen ? "Collapse all" : "Expand all"}
              </button>
            </div>
          </div>
          <div className="cols-list">
            {groups.map(({ t, all, keys }) => {
              const shownN = all.filter((k) => !H[k]).length;
              const isAll = shownN === all.length;
              const isNone = shownN === 0;
              const open = cq ? true : !!st.colTypeOpen[t];
              const total = m.typeTotals.get(t)!;
              const allLabel = `${
                isAll ? "Hide all" : "Show all"
              } ${t} columns`;
              return (
                <div className="type-group" key={t}>
                  <div className="type-group-head">
                    <button
                      type="button"
                      className="opt"
                      aria-expanded={open}
                      onClick={() =>
                        patch({
                          colTypeOpen: { ...st.colTypeOpen, [t]: !open },
                        })
                      }
                    >
                      <Chevron rotate={open ? 90 : 0} />
                      <span
                        className="label"
                        style={{
                          color: typesInResults.has(t)
                            ? "var(--ink)"
                            : "#8a8984",
                        }}
                      >
                        {t}
                      </span>
                      <span className="meta">
                        {isAll
                          ? `${all.length} columns`
                          : `${shownN} of ${all.length} shown`}
                      </span>
                    </button>
                    <button
                      type="button"
                      className="opt tick"
                      role="checkbox"
                      aria-checked={isAll ? "true" : isNone ? "false" : "mixed"}
                      aria-label={allLabel}
                      title={allLabel}
                      onClick={() => {
                        const h = { ...H };
                        for (const k of all)
                          if (isAll) h[k] = true;
                          else delete h[k];
                        patch({ hidden: h });
                      }}
                    >
                      <span className={"check" + (isNone ? "" : " check--on")}>
                        {isAll ? <Tick /> : !isNone ? <Dash /> : null}
                      </span>
                    </button>
                  </div>
                  {open && (
                    <div className="type-group-items">
                      {keys.map((k) => {
                        const c = m.coverage.get(t)!.get(k) ?? 0;
                        const others = m.keyTypes
                          .get(k)!
                          .filter((x) => x !== t);
                        const bits: string[] = [];
                        const titles: string[] = [];
                        if (c < total) {
                          bits.push(`${Math.round((100 * c) / total)}%`);
                          titles.push(`On ${c} of ${total} ${t} artifacts`);
                        }
                        if (others.length) {
                          bits.push(
                            `+${others.length} ${
                              others.length === 1 ? "type" : "types"
                            }`
                          );
                          titles.push(
                            `Also on ${others.join(
                              ", "
                            )}; hiding it hides it there too`
                          );
                        }
                        return (
                          <SwitchRow
                            key={k}
                            model={m}
                            hidden={H}
                            setHidden={setHidden}
                            k={k}
                            label={k}
                            meta={bits.join(" · ")}
                            metaTitle={titles.join(". ")}
                          />
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
            {builtins.length > 0 && (
              <div
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 1,
                  paddingTop: 8,
                }}
              >
                <span className="eyebrow" style={{ padding: "4px 8px" }}>
                  On every table
                </span>
                {builtins.map(([k, label, meta]) => (
                  <SwitchRow
                    key={k}
                    model={m}
                    hidden={H}
                    setHidden={setHidden}
                    k={k}
                    label={label}
                    meta={meta}
                  />
                ))}
              </div>
            )}
            {groups.length === 0 && builtins.length === 0 && (
              <p
                style={{
                  margin: 0,
                  padding: "12px 8px",
                  color: "var(--muted)",
                  fontSize: 12,
                }}
              >
                {cq
                  ? `No type or column matches “${st.colQuery}”.`
                  : "No types in the current results."}
              </p>
            )}
          </div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              padding: "10px 12px 12px 16px",
              borderTop: "1px solid var(--rule)",
            }}
          >
            <span style={{ fontSize: 11, color: "var(--muted)" }}>
              Hidden columns can still be filtered on.
            </span>
            <button
              type="button"
              className="btn btn--primary"
              style={{ padding: "0 14px", fontWeight: 500 }}
              onClick={() => patch({ colsOpen: false })}
            >
              Done
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
