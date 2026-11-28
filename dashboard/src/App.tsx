import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Logo } from "./components/icons";
import { SourceMenu } from "./components/SourceMenu";
import {
  cloneSet,
  addArt,
  emptySet,
  place,
  prune,
  seedSet,
} from "./graph/workingSet";
import type { WorkingSet } from "./graph/workingSet";
import { makeResolver } from "./report/fileUrl";
import { defaultInterval, demoSource, useReport } from "./report/useReport";
import type { Source } from "./report/useReport";
import { ArtifactsView, initialArtState } from "./views/ArtifactsView";
import type { ArtState } from "./views/ArtifactsView";
import { GraphView } from "./views/GraphView";
import { initialPlanState, PlanView } from "./views/PlanView";
import type { PlanState } from "./views/PlanView";

type View = "artifacts" | "graph" | "plan";
const VIEWS: { id: View; label: string }[] = [
  { id: "graph", label: "Graph" },
  { id: "artifacts", label: "Artifacts" },
  { id: "plan", label: "Plan" },
];

function initialView(): View {
  const h = window.location.hash.slice(1);
  return h === "graph" || h === "plan" ? h : "artifacts";
}

function loadSavedInterval(): number {
  try {
    const v = Number(window.localStorage.getItem("dashboard.intervalMs"));
    return Number.isFinite(v) &&
      window.localStorage.getItem("dashboard.intervalMs") !== null
      ? v
      : defaultInterval();
  } catch {
    return defaultInterval();
  }
}

function saveInterval(ms: number) {
  try {
    window.localStorage.setItem("dashboard.intervalMs", String(ms));
  } catch {
    /* storage can be unavailable */
  }
}

/** The first source: ?report=<url>, ?demo, or whatever the dev server says it is serving. */
async function discoverSource(): Promise<Source | null> {
  const params = new URLSearchParams(window.location.search);
  const intervalMs = params.has("interval")
    ? Number(params.get("interval")) * 1000
    : loadSavedInterval();
  if (params.has("demo")) return demoSource();
  const url = params.get("report");
  if (url) return { kind: "url", url, intervalMs };
  try {
    const resp = await fetch("/api/config", { cache: "no-cache" });
    if (resp.ok && (resp.headers.get("content-type") ?? "").includes("json")) {
      const cfg = (await resp.json()) as { reportUrl?: string };
      if (cfg.reportUrl) return { kind: "url", url: cfg.reportUrl, intervalMs };
    }
  } catch {
    /* no dev server */
  }
  return null;
}

export function App() {
  const [source, setSourceRaw] = useState<Source | null>(null);
  const [discovering, setDiscovering] = useState(true);
  const { model, reportUrl, error, fetchedAt, loading, refresh } = useReport(
    source
  );

  const [view, setView] = useState<View>(initialView);
  const [art, setArt] = useState<ArtState>(initialArtState);
  const [ws, setWs] = useState<WorkingSet>(emptySet);
  const [selected, setSelected] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Record<string, boolean>>({});
  const [zoomG, setZoomG] = useState(1);
  const [zoomP, setZoomP] = useState(1);
  const [plan, setPlan] = useState<PlanState>(initialPlanState);
  const seeded = useRef(false);

  useEffect(() => {
    let cancelled = false;
    void discoverSource().then((s) => {
      if (cancelled) return;
      setSourceRaw(s);
      setDiscovering(false);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    try {
      window.history.replaceState(null, "", `#${view}`);
    } catch {
      /* ignore */
    }
  }, [view]);

  // Choosing a source starts over: the ids in one report mean nothing in another.
  const setSource = useCallback((s: Source) => {
    if (s.kind === "url") saveInterval(s.intervalMs);
    setSourceRaw((prev) => {
      const sameLive =
        prev?.kind === "url" && s.kind === "url" && prev.url === s.url;
      if (!sameLive) {
        seeded.current = false;
        setArt(initialArtState());
        setWs(emptySet());
        setSelected(null);
        setHidden({});
        setPlan(initialPlanState());
      }
      return s;
    });
  }, []);

  // Seed the graph from the first report. Later reports only prune what has gone away.
  useEffect(() => {
    if (!model) return;
    if (!seeded.current) {
      seeded.current = true;
      const s = seedSet(model);
      setWs(s);
      setSelected(s.arts[0] ? `a:${s.arts[0]}` : null);
    } else {
      setWs((g) => prune(g, model));
    }
  }, [model]);

  const patchArt = useCallback(
    (p: Partial<ArtState>) => setArt((s) => ({ ...s, ...p })),
    []
  );
  const patchPlan = useCallback(
    (p: Partial<PlanState>) => setPlan((s) => ({ ...s, ...p })),
    []
  );
  const edit = useCallback(
    (fn: (g: WorkingSet) => void, sel?: string | null) => {
      setWs((prev) => {
        const g = cloneSet(prev);
        fn(g);
        return g;
      });
      if (sel !== undefined) setSelected(sel);
    },
    []
  );

  const resolve = useMemo(
    () => makeResolver(reportUrl, model?.report.report_path ?? "/"),
    [reportUrl, model]
  );
  const onGraphIds = useMemo(() => new Set(ws.arts), [ws]);

  const showInGraph = (id: string) => {
    if (!model) return;
    edit((g) => addArt(g, id), `a:${id}`);
    const t = model.artById.get(id)!.props.type as string;
    setHidden((h) => {
      if (!h[t]) return h;
      const n = { ...h };
      delete n[t];
      return n;
    });
    setView("graph");
  };

  const ruleToGraph = (rule: string) => {
    if (!model) return;
    const ids = model.execs
      .filter((x) => x.rule_name === rule)
      .map((x) => x.id);
    edit((g) =>
      place(
        g,
        "execs",
        ids.filter((x) => !g.execs.includes(x)),
        null,
        "out",
        (xs) => `${rule} × ${xs.length}`,
        "",
        8
      )
    );
    setHidden((h) => {
      if (!h[`rule:${rule}`]) return h;
      const n = { ...h };
      delete n[`rule:${rule}`];
      return n;
    });
    setView("graph");
  };

  const graphCount = ws.arts.length + ws.execs.length + ws.groups.length;
  const noReport = !model;

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <Logo />
          <span>Pipeline explorer</span>
        </div>
        <nav className="tabs" aria-label="Views">
          {VIEWS.map((v) => (
            <button
              key={v.id}
              type="button"
              className="tab"
              aria-current={view === v.id ? "page" : undefined}
              onClick={() => setView(v.id)}
            >
              {v.label}
              {v.id === "graph" && graphCount > 0 && (
                <span className="badge">{graphCount}</span>
              )}
            </button>
          ))}
        </nav>
        <div className="header-right">
          {model && (
            <span>
              {model.arts.length} artifacts · {model.execs.length} executions
            </span>
          )}
          <SourceMenu
            source={source}
            reportUrl={reportUrl}
            fetchedAt={fetchedAt}
            error={error}
            loading={loading}
            generatedAt={model?.report.generated_at}
            stateName={model?.report.pipeline?.name}
            onSource={setSource}
            onDemo={() => setSource(demoSource())}
            onRefresh={refresh}
          />
        </div>
      </header>

      {error && model && (
        <div className="banner" role="alert">
          Couldn’t refresh the report. Showing the last good one. {error}
        </div>
      )}

      {noReport ? (
        <Empty
          discovering={discovering}
          error={error}
          hasSource={!!source}
          onDemo={() => setSource(demoSource())}
        />
      ) : view === "artifacts" ? (
        <ArtifactsView
          model={model}
          state={art}
          patch={patchArt}
          onGraph={showInGraph}
          onGraphIds={onGraphIds}
          resolve={resolve}
        />
      ) : view === "graph" ? (
        <GraphView
          model={model}
          ws={ws}
          setWs={setWs}
          edit={edit}
          selected={selected}
          setSelected={setSelected}
          hidden={hidden}
          setHidden={setHidden}
          zoom={zoomG}
          setZoom={setZoomG}
          resolve={resolve}
          goArtifacts={() => setView("artifacts")}
        />
      ) : (
        <PlanView
          model={model}
          state={plan}
          patch={patchPlan}
          zoom={zoomP}
          setZoom={setZoomP}
          toGraph={ruleToGraph}
        />
      )}
    </div>
  );
}

function Empty({
  discovering,
  error,
  hasSource,
  onDemo,
}: {
  discovering: boolean;
  error: string | null;
  hasSource: boolean;
  onDemo: () => void;
}) {
  if (discovering || (hasSource && !error)) {
    return (
      <div className="empty empty--center">
        <p style={{ margin: 0 }}>Loading the report…</p>
      </div>
    );
  }
  return (
    <div className="empty empty--center">
      <h1>{error ? "The report can’t be loaded" : "No report to show yet"}</h1>
      {error ? (
        <>
          <p style={{ margin: 0 }}>{error}</p>
          <p>
            conseq writes <span className="mono">exec-report.json</span> into
            its state directory while a run is in progress, when it’s started
            with <span className="mono">CONSEQ_SEQ=blockers</span>. It is
            retried automatically.
          </p>
        </>
      ) : (
        <p>
          The dashboard shows the exec-report.json which conseq writes into its
          state directory. Start a run in blockers mode, then point the
          dashboard at the state directory:
        </p>
      )}
      <pre>{`CONSEQ_SEQ=blockers conseq run pipeline.conseq
CONSEQ_STATE_DIR=/path/to/state npm run dev`}</pre>
      <p>
        You can also open a report file, or enter a URL, from the status button
        at the top right.
      </p>
      <button
        type="button"
        className="btn btn--primary"
        style={{ height: 36, padding: "0 16px", borderRadius: 8 }}
        onClick={onDemo}
      >
        Try the demo data
      </button>
    </div>
  );
}
