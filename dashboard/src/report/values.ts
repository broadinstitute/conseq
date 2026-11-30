import type { PropValue } from "../types";

export function isFile(
  v: PropValue | undefined
): v is Exclude<PropValue, string> {
  return v !== undefined && typeof v !== "string";
}

export function filePath(v: Exclude<PropValue, string>): string {
  return "$filename" in v ? v.$filename : v.$file_url;
}

/** The text shown for a property: the value, or the file's base name. */
export function propText(v: PropValue): string {
  if (typeof v === "string") return v;
  const p = filePath(v);
  const trimmed = p.replace(/\/+$/, "");
  return trimmed.slice(trimmed.lastIndexOf("/") + 1) || p;
}

const NUM_RE = /^-?\d+(\.\d+)?(e-?\d+)?$/;
export const isNumeric = (s: string) => NUM_RE.test(s);
