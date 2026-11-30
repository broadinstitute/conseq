import { describe, expect, it } from "vitest";
import { fileUrl } from "../src/report/fileUrl";

// the examples from §9.4 of conseq-exec-report.md
const U = "https://pipe.example/runs/2026-11-24/conseq-exec-report.json";
const P = "/runs/2026-11-24/conseq-exec-report.json";

describe("fileUrl", () => {
  it("resolves a file next to the report", () => {
    expect(fileUrl(U, P, "/runs/2026-11-24/train/ex_0004/gbdt.ckpt")).toBe(
      "https://pipe.example/runs/2026-11-24/train/ex_0004/gbdt.ckpt"
    );
  });
  it("climbs out of the report's directory and encodes segments", () => {
    expect(
      fileUrl(U, P, "/runs/2026-11-23/clean/ex_0003/orders train.arrow")
    ).toBe(
      "https://pipe.example/runs/2026-11-23/clean/ex_0003/orders%20train.arrow"
    );
    expect(fileUrl(U, P, "/data/lake/orders.parquet")).toBe(
      "https://pipe.example/data/lake/orders.parquet"
    );
  });
  it("gives up when the path would climb above the server root", () => {
    expect(
      fileUrl("https://pipe.example/report.json", P, "/mnt/scratch/tmp.bin")
    ).toBeNull();
  });
  it("makes relative paths absolute against the report's directory", () => {
    expect(fileUrl(U, P, "train/../out.txt")).toBe(
      "https://pipe.example/runs/2026-11-24/out.txt"
    );
  });
});
