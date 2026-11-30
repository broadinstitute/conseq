import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { makeHandler } from "../vite-plugin-conseq";

let tmp: string;
let server: http.Server;
let base: string;

beforeAll(async () => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "dashboard-")));
  fs.mkdirSync(path.join(tmp, "project", "state", "r1"), { recursive: true });
  fs.mkdirSync(path.join(tmp, "secret"));
  fs.writeFileSync(
    path.join(tmp, "project", "state", "exec-report.json"),
    '{"hello":"world"}'
  );
  fs.writeFileSync(
    path.join(tmp, "project", "state", "r1", "stdout.txt"),
    "out"
  );
  fs.writeFileSync(
    path.join(tmp, "project", "state", "r1", "my file.csv"),
    "a,b"
  );
  fs.writeFileSync(path.join(tmp, "secret", "key.txt"), "secret");
  fs.symlinkSync(
    path.join(tmp, "secret"),
    path.join(tmp, "project", "state", "link")
  );
  const handler = makeHandler(path.join(tmp, "project", "state"), [
    path.join(tmp, "project"),
  ]);
  server = http.createServer((req, res) =>
    handler(req, res, () => {
      res.statusCode = 418;
      res.end("next");
    })
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => {
  server.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const get = (p: string, headers: Record<string, string> = {}) =>
  fetch(base + p, { headers });

describe("state directory server", () => {
  it("says where the report is", async () => {
    const cfg = await (await get("/api/config")).json();
    expect(cfg.reportUrl).toBe(
      "/fs" + path.join(tmp, "project", "state", "exec-report.json")
    );
  });

  it("serves the report with an ETag, and answers 304", async () => {
    const url = "/fs" + path.join(tmp, "project", "state", "exec-report.json");
    const r = await get(url);
    expect(r.status).toBe(200);
    expect(r.headers.get("content-type")).toContain("application/json");
    expect(r.headers.get("cache-control")).toBe("no-cache");
    expect(await r.json()).toEqual({ hello: "world" });
    const etag = r.headers.get("etag")!;
    expect((await get(url, { "If-None-Match": etag })).status).toBe(304);
  });

  it("serves files with escaped names, and lists directories", async () => {
    const dir = "/fs" + path.join(tmp, "project", "state", "r1");
    expect(await (await get(dir + "/stdout.txt")).text()).toBe("out");
    expect(await (await get(dir + "/my%20file.csv")).text()).toBe("a,b");
    const listing = await (await get(dir)).text();
    expect(listing).toContain('href="' + dir + '/stdout.txt"');
    expect(listing).toContain("my%20file.csv");
  });

  it("answers 503 for a report which hasn't been written", async () => {
    const r = await get(
      "/fs" + path.join(tmp, "project", "state", "nope", "exec-report.json")
    );
    expect(r.status).toBe(503);
    expect(
      (await get("/fs" + path.join(tmp, "project", "state", "nope.txt"))).status
    ).toBe(404);
  });

  it("won't leave the allowed roots", async () => {
    expect(
      (await get("/fs" + path.join(tmp, "secret", "key.txt"))).status
    ).toBe(403);
    expect((await get("/fs/etc/passwd")).status).toBe(403);
    // dot segments are normalised before the check
    expect(
      (await get("/fs" + path.join(tmp, "project") + "/../secret/key.txt"))
        .status
    ).toBe(403);
    expect(
      (await get("/fs" + path.join(tmp, "project") + "/%2e%2e/secret/key.txt"))
        .status
    ).toBe(403);
    // and so are symlinks which point out of them
    expect(
      (await get("/fs" + path.join(tmp, "project", "state", "link", "key.txt")))
        .status
    ).toBe(403);
  });

  it("leaves other URLs to vite", async () => {
    expect((await get("/index.html")).status).toBe(418);
  });
});
