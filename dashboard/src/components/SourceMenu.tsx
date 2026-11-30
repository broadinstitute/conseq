import { useEffect, useRef, useState } from "react";
import { fmtAge } from "../format";
import { parseReport } from "../report/parse";
import type { Source } from "../report/useReport";
import type { Report } from "../types";

const INTERVALS = [
  { ms: 5000, label: "5 seconds" },
  { ms: 15000, label: "15 seconds" },
  { ms: 60000, label: "1 minute" },
  { ms: 0, label: "Never (manual refresh)" },
];

function useNow(ms: number) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(t);
  }, [ms]);
  return now;
}

interface Props {
  source: Source | null;
  reportUrl: string | null;
  fetchedAt: number | null;
  error: string | null;
  loading: boolean;
  generatedAt: string | undefined;
  stateName: string | undefined;
  onSource: (s: Source) => void;
  onDemo: () => void;
  onRefresh: () => void;
}

/** The status chip in the header and the popover which chooses where the report comes from. */
export function SourceMenu(p: Props) {
  const [open, setOpen] = useState(false);
  const [url, setUrl] = useState("");
  const [fileError, setFileError] = useState<string | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const now = useNow(1000);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    const onDown = (e: MouseEvent) => {
      if (wrap.current && !wrap.current.contains(e.target as Node))
        setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDown);
    };
  }, [open]);

  const src = p.source;
  const live = src?.kind === "url";
  const intervalMs = live ? src.intervalMs : 15000;

  let dot = "dot";
  let text = "No report";
  if (p.error) {
    dot = "dot dot--error";
    text = p.fetchedAt
      ? `Error · last update ${fmtAge(now - p.fetchedAt)}`
      : "Can’t load report";
  } else if (src?.kind === "static") {
    text = src.label;
  } else if (p.fetchedAt) {
    dot = p.loading ? "dot dot--busy" : "dot dot--ok";
    text = `Updated ${fmtAge(now - p.fetchedAt)}`;
  } else if (live) {
    dot = "dot dot--busy";
    text = "Loading…";
  }

  const readFile = async (file: File | undefined) => {
    if (!file) return;
    try {
      const report: Report = parseReport(await file.text());
      setFileError(null);
      p.onSource({ kind: "static", label: file.name, report });
      setOpen(false);
    } catch (e) {
      setFileError((e as Error).message);
    }
  };

  return (
    <div className="header-right" ref={wrap}>
      <button
        type="button"
        className="status-btn"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        title="Where the report comes from"
      >
        <span className={dot} />
        <span>{text}</span>
      </button>
      {open && (
        <div className="popover" role="dialog" aria-label="Report source">
          <dl>
            <dt>Source</dt>
            <dd>{live ? p.reportUrl ?? src.url : src ? src.label : "none"}</dd>
            {p.generatedAt && (
              <>
                <dt>Generated</dt>
                <dd>{p.generatedAt}</dd>
              </>
            )}
            {p.stateName && (
              <>
                <dt>Pipeline</dt>
                <dd>{p.stateName}</dd>
              </>
            )}
          </dl>
          {p.error && (
            <div
              className="banner"
              role="alert"
              style={{
                borderRadius: 6,
                border: "1px solid #f0b8b0",
                padding: "6px 10px",
              }}
            >
              {p.error}
            </div>
          )}
          <form
            style={{ display: "flex", flexDirection: "column", gap: 8 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (url.trim()) {
                p.onSource({ kind: "url", url: url.trim(), intervalMs });
                setUrl("");
              }
            }}
          >
            <label>
              <span className="eyebrow">Report URL</span>
              <span style={{ display: "flex", gap: 8 }}>
                <input
                  className="input input--sm input--mono"
                  type="url"
                  placeholder="https://host/path/exec-report.json"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                />
                <button type="submit" className="btn" disabled={!url.trim()}>
                  Load
                </button>
              </span>
            </label>
          </form>
          <label>
            <span className="eyebrow">Refresh</span>
            <select
              className="input input--sm"
              value={intervalMs}
              disabled={!live}
              onChange={(e) =>
                live &&
                p.onSource({ ...src, intervalMs: Number(e.target.value) })
              }
            >
              {INTERVALS.map((i) => (
                <option key={i.ms} value={i.ms}>
                  {i.label}
                </option>
              ))}
            </select>
          </label>
          <div className="row-actions">
            <button
              type="button"
              className="btn"
              disabled={!live}
              onClick={p.onRefresh}
            >
              Refresh now
            </button>
            <label
              className="btn"
              style={{
                display: "inline-flex",
                flexDirection: "row",
                alignItems: "center",
                cursor: "pointer",
              }}
            >
              Open file…
              <input
                type="file"
                accept="application/json,.json"
                className="visually-hidden"
                onChange={(e) => {
                  void readFile(e.target.files?.[0]);
                  e.target.value = "";
                }}
              />
            </label>
            <button
              type="button"
              className="btn"
              onClick={() => {
                p.onDemo();
                setOpen(false);
              }}
            >
              Demo data
            </button>
          </div>
          {fileError && (
            <div role="alert" style={{ color: "var(--danger)", fontSize: 12 }}>
              {fileError}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
