// Builds URLs for the files in a report. See §9.4 of conseq-exec-report.md.

function normalize(p: string): string {
  const out: string[] = [];
  for (const s of p.split("/")) {
    if (s === "" || s === ".") continue;
    if (s === "..") out.pop();
    else out.push(s);
  }
  return "/" + out.join("/");
}

/** The URL of a file (or directory), or null if the server can't be expected to serve it. */
export function fileUrl(
  reportUrl: string,
  reportPath: string,
  filePath: string
): string | null {
  const dir = reportPath.slice(0, reportPath.lastIndexOf("/") + 1);
  const abs = normalize(filePath.startsWith("/") ? filePath : dir + filePath);
  const from = dir.split("/").filter(Boolean);
  const to = abs.split("/").filter(Boolean);
  let i = 0;
  while (i < from.length && i < to.length && from[i] === to[i]) i++;
  const ups = from.length - i;
  const rel = [...Array<string>(ups).fill(".."), ...to.slice(i)];
  const urlDepth = new URL(".", reportUrl).pathname.split("/").filter(Boolean)
    .length;
  if (ups > urlDepth) return null;
  return new URL(
    rel.map((s) => (s === ".." ? s : encodeURIComponent(s))).join("/"),
    reportUrl
  ).href;
}

export type Resolver = (path: string) => string | null;

/** Makes a function that turns a `$filename` or `work_dir` into a URL, or null. */
export function makeResolver(
  reportUrl: string | null,
  reportPath: string
): Resolver {
  if (!reportUrl) return () => null;
  const base = new URL(reportUrl, window.location.href).href;
  return (path) => {
    try {
      return fileUrl(base, reportPath, path);
    } catch {
      return null;
    }
  };
}
