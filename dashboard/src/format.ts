import type { Execution, Status } from "./types";
import type { Model } from "./report/model";

export function fmtDur(ms: number): string {
  const t = Math.max(0, Math.round(ms / 1000));
  const h = Math.floor(t / 3600);
  const m = Math.floor((t % 3600) / 60);
  const s = t % 60;
  if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
  if (m) return `${m}m ${String(s).padStart(2, "0")}s`;
  return `${s}s`;
}

export function execTiming(
  model: Model,
  x: Execution
): { k: string; v: string } {
  if (x.status === "pending" || !x.start_time)
    return { k: "not started yet", v: "" };
  const start = Date.parse(x.start_time);
  if (x.status === "started")
    return { k: "running for", v: fmtDur(model.now - start) };
  const end = x.end_time ? Date.parse(x.end_time) : start;
  return {
    k: x.status === "failed" ? "failed after" : "took",
    v: fmtDur(end - start),
  };
}

export function fmtAge(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  return `${Math.floor(m / 60)}h ${m % 60}m ago`;
}

/** Colors for a status badge on a dark (rule exec) node. */
export const STATUS_DARK: Record<
  Status,
  { fg: string; bg: string; border: string; line: string }
> = {
  complete: {
    fg: "#A6D9B8",
    bg: "transparent",
    border: "#4C6B58",
    line: "solid",
  },
  failed: { fg: "#FFB4A8", bg: "#5A2620", border: "#8C3B31", line: "solid" },
  started: { fg: "#C4D0FF", bg: "#25366B", border: "#3E56A8", line: "solid" },
  pending: {
    fg: "#CFCEC8",
    bg: "transparent",
    border: "#8A8984",
    line: "dashed",
  },
};

/** Colors for a status on a light surface. */
export const STATUS_LIGHT = {
  failed: { fg: "#A3261B", bg: "#FDEDEB", border: "#F0B8B0", line: "solid" },
  started: { fg: "#1F3FA8", bg: "#EEF2FD", border: "#C5D1F6", line: "solid" },
  pending: { fg: "#4A4A45", bg: "#FFFFFF", border: "#A9A8A2", line: "dashed" },
} as const;

export const plural = (n: number, one: string, many = one + "s") =>
  `${n} ${n === 1 ? one : many}`;
