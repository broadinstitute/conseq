import { SUPPORTED_FORMAT_VERSION } from "../types";
import type { Report } from "../types";

/** Checks the envelope of a fetched document. Throws a readable error if it's not usable. */
export function parseReport(text: string): Report {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    throw new Error(`The report is not valid JSON (${(e as Error).message})`);
  }
  return checkReport(doc);
}

export function checkReport(doc: unknown): Report {
  if (!doc || typeof doc !== "object")
    throw new Error("The report is not a JSON object");
  const d = doc as Record<string, unknown>;
  if (d.format !== "conseq-exec-report") {
    throw new Error(
      `Not a conseq-exec-report (format is ${JSON.stringify(d.format)})`
    );
  }
  if (
    typeof d.format_version !== "number" ||
    d.format_version > SUPPORTED_FORMAT_VERSION
  ) {
    throw new Error(
      `The report is format_version ${String(
        d.format_version
      )}, but this dashboard supports up to ${SUPPORTED_FORMAT_VERSION}`
    );
  }
  for (const key of ["rules", "artifacts", "executions", "plan"]) {
    if (!Array.isArray(d[key]))
      throw new Error(`The report has no "${key}" array`);
  }
  if (typeof d.generated_at !== "string")
    throw new Error('The report has no "generated_at"');
  return doc as Report;
}
