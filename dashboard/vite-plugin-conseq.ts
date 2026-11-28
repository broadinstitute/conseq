// Serves a conseq state directory to the dashboard, following §9 of conseq-exec-report.md.
//
//   GET /api/config        -> { reportUrl, stateDir }: where the dashboard should look
//   GET /fs/<abs path>     -> a file (or a directory listing) under one of the allowed roots
//
// The report is at /fs<state_dir>/exec-report.json, so the filesystem layout is mirrored in the URL
// and the dashboard can link to every `$filename` / `work_dir` in it (§9.4).
//
//   CONSEQ_STATE_DIR        the state dir of the run to show (default: ../state)
//   CONSEQ_DASHBOARD_ROOTS  directories which may be served, separated by ":" (default: the
//                           directory containing the state dir)
import fs from "node:fs";
import path from "node:path";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";

const REPORT_FILENAME = "exec-report.json";

const TEXT_TYPES = new Set([
  ".txt",
  ".log",
  ".md",
  ".csv",
  ".tsv",
  ".conseq",
  ".py",
  ".sh",
  ".yaml",
  ".yml",
  ".toml",
  ".cfg",
  ".ini",
  ".err",
  ".out",
]);
const TYPES: Record<string, string> = {
  ".json": "application/json; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".svg": "image/svg+xml",
  ".pdf": "application/pdf",
  ".gz": "application/gzip",
};

function contentType(file: string): string {
  const ext = path.extname(file).toLowerCase();
  if (TYPES[ext]) return TYPES[ext];
  if (TEXT_TYPES.has(ext) || ext === "") return "text/plain; charset=utf-8";
  return "application/octet-stream";
}

function within(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function realpathOrNull(p: string): string | null {
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
};

function escapeHtml(s: string): string {
  return s.replace(/[&<>"]/g, (c) => HTML_ESCAPES[c]);
}

function send(
  res: ServerResponse,
  status: number,
  body: string,
  type = "text/plain; charset=utf-8"
) {
  res.statusCode = status;
  res.setHeader("Content-Type", type);
  res.setHeader("Cache-Control", "no-cache");
  res.end(body);
}

function listing(res: ServerResponse, urlPath: string, dir: string) {
  const entries = fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  const base = urlPath.endsWith("/") ? urlPath : urlPath + "/";
  const rows = entries
    .map((e) => {
      const name = e.name + (e.isDirectory() ? "/" : "");
      return `<li><a href="${base}${encodeURIComponent(e.name)}">${escapeHtml(
        name
      )}</a></li>`;
    })
    .join("\n");
  send(
    res,
    200,
    `<!doctype html><meta charset="utf-8"><title>${escapeHtml(dir)}</title>
<style>body{font:14px ui-monospace,monospace;margin:24px}li{line-height:1.7}</style>
<h1 style="font-size:16px">${escapeHtml(dir)}</h1><ul>${
      rows || "<li>(empty)</li>"
    }</ul>`,
    "text/html; charset=utf-8"
  );
}

export type Handler = (
  req: IncomingMessage,
  res: ServerResponse,
  next: () => void
) => void;

/** The request handler, for a state directory and the directories which may be served. */
export function makeHandler(stateDir: string, rootDirs: string[]): Handler {
  const roots = rootDirs
    .map((r) => realpathOrNull(path.resolve(r)))
    .filter((r): r is string => r !== null);

  return (req, res, next) => {
    const url = new URL(req.url ?? "/", "http://localhost");

    if (url.pathname === "/api/config") {
      const real = realpathOrNull(stateDir) ?? stateDir;
      send(
        res,
        200,
        JSON.stringify({
          reportUrl: "/fs" + path.join(real, REPORT_FILENAME),
          stateDir: real,
        }),
        "application/json; charset=utf-8"
      );
      return;
    }
    if (!url.pathname.startsWith("/fs/")) return next();
    if (req.method !== "GET" && req.method !== "HEAD")
      return send(res, 405, "Method not allowed");

    let requested: string;
    try {
      requested = path.resolve("/" + decodeURIComponent(url.pathname.slice(4)));
    } catch {
      return send(res, 400, "Bad path");
    }
    const real = realpathOrNull(requested);
    if (real === null) {
      // §9.3: when there is no report yet say so with a 503 rather than a 404
      const isReport = path.basename(requested) === REPORT_FILENAME;
      return send(
        res,
        isReport ? 503 : 404,
        isReport ? "No report has been written yet" : "Not found"
      );
    }
    // the check is on the real path, so a symlink can't lead out of the allowed roots
    if (!roots.some((r) => within(r, real))) return send(res, 403, "Forbidden");

    const stat = fs.statSync(real);
    if (stat.isDirectory()) return listing(res, url.pathname, real);

    const etag = `"${stat.size.toString(16)}-${Math.floor(
      stat.mtimeMs
    ).toString(16)}"`;
    res.setHeader("ETag", etag);
    res.setHeader("Cache-Control", "no-cache");
    if (req.headers["if-none-match"] === etag) {
      res.statusCode = 304;
      return res.end();
    }
    res.setHeader("Content-Type", contentType(real));
    res.setHeader("Content-Length", stat.size);
    if (req.method === "HEAD") return res.end();
    fs.createReadStream(real)
      .on("error", () => res.destroy())
      .pipe(res);
  };
}

export function conseqReport(): Plugin {
  const stateDir = path.resolve(process.env.CONSEQ_STATE_DIR ?? "../state");
  const roots = process.env.CONSEQ_DASHBOARD_ROOTS?.split(":").filter(
    Boolean
  ) ?? [path.dirname(stateDir)];
  const handler = makeHandler(stateDir, roots);

  return {
    name: "conseq-report",
    configureServer(server) {
      server.middlewares.use(handler);
    },
    configurePreviewServer(server) {
      server.middlewares.use(handler);
    },
  };
}
