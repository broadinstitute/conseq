import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Report } from "../types";
import { buildModel } from "./model";
import type { Model } from "./model";
import { parseReport } from "./parse";
import { sampleReport } from "./sample";

/** Where the report comes from. */
export type Source =
  | { kind: "url"; url: string; intervalMs: number }
  | { kind: "static"; label: string; report: Report };

export interface ReportState {
  model: Model | null;
  /** the URL the current report was fetched from, if it was fetched */
  reportUrl: string | null;
  error: string | null;
  /** when the last successful fetch finished (ms since epoch) */
  fetchedAt: number | null;
  loading: boolean;
  refresh: () => void;
}

const DEFAULT_INTERVAL_MS = 15000;

export function defaultInterval(): number {
  return DEFAULT_INTERVAL_MS;
}

export function demoSource(): Source {
  return { kind: "static", label: "demo data", report: sampleReport() };
}

/**
 * Keeps the newest good report. A failed poll leaves the last good report on screen and sets
 * `error`. (The report is a full snapshot, so there is nothing to merge.)
 */
export function useReport(source: Source | null): ReportState {
  const [report, setReport] = useState<Report | null>(null);
  const [reportUrl, setReportUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fetchedAt, setFetchedAt] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const lastText = useRef<string | null>(null);
  const inFlight = useRef<AbortController | null>(null);
  const [tick, setTick] = useState(0);

  const refresh = useCallback(() => setTick((t) => t + 1), []);

  useEffect(() => {
    lastText.current = null;
    setError(null);
    if (!source) {
      setReport(null);
      setReportUrl(null);
      setFetchedAt(null);
      return;
    }
    if (source.kind === "static") {
      setReport(source.report);
      setReportUrl(null);
      setFetchedAt(Date.now());
      return;
    }
    // a new URL means a different pipeline, so don't keep showing the previous one
    setReport(null);
    setFetchedAt(null);
    setReportUrl(new URL(source.url, window.location.href).href);
  }, [source]);

  const url = source?.kind === "url" ? source.url : null;
  const intervalMs = source?.kind === "url" ? source.intervalMs : 0;

  useEffect(() => {
    if (!url) return;
    let stopped = false;
    let timer: number | undefined;

    const poll = async () => {
      inFlight.current?.abort();
      const ctl = new AbortController();
      inFlight.current = ctl;
      setLoading(true);
      try {
        const resp = await fetch(url, {
          cache: "no-cache",
          signal: ctl.signal,
        });
        if (!resp.ok)
          throw new Error(
            `${resp.status} ${resp.statusText || "error"} from ${url}`
          );
        const text = await resp.text();
        if (stopped) return;
        // an unchanged snapshot needs no re-render
        if (text !== lastText.current) {
          const parsed = parseReport(text);
          lastText.current = text;
          setReport(parsed);
        }
        setError(null);
        setFetchedAt(Date.now());
      } catch (e) {
        if (stopped || (e as Error).name === "AbortError") return;
        setError(
          e instanceof TypeError
            ? `Could not reach ${url}`
            : (e as Error).message
        );
      } finally {
        if (!stopped) setLoading(false);
      }
    };

    const schedule = () => {
      if (stopped || intervalMs <= 0) return;
      timer = window.setTimeout(async () => {
        // don't poll a tab nobody is looking at; catch up when it's shown again
        if (!document.hidden) await poll();
        schedule();
      }, intervalMs);
    };
    const onVisible = () => {
      if (!document.hidden) void poll();
    };

    void poll().then(schedule);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      inFlight.current?.abort();
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [url, intervalMs, tick]);

  const model = useMemo(() => (report ? buildModel(report) : null), [report]);
  return { model, reportUrl, error, fetchedAt, loading, refresh };
}
