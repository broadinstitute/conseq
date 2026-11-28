// The conseq-exec-report format (see conseq-exec-report.md at the repository root).

export type FileValue = { $filename: string } | { $file_url: string };
export type PropValue = string | FileValue;

export interface Artifact {
  id: string;
  props: Record<string, PropValue>;
}

export type Status = "pending" | "started" | "complete" | "failed";

export interface Execution {
  id: string;
  rule_name: string;
  inputs: Record<string, string[]>;
  outputs: string[];
  status: Status;
  start_time?: string;
  end_time?: string;
  work_dir?: string;
}

export interface PlanEntry {
  rule_name: string;
  blocked_by: string[];
  after: string[];
}

export interface Report {
  format: "conseq-exec-report";
  format_version: 1;
  generated_at: string;
  report_path: string;
  pipeline?: { name?: string; run_id?: string };
  rules: { name: string }[];
  artifacts: Artifact[];
  executions: Execution[];
  plan: PlanEntry[];
}

export const SUPPORTED_FORMAT_VERSION = 1;
