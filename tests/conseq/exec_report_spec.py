"""The JSON Schema (§11) and cross-reference validator (§13) from conseq-exec-report.md.

Copied here so the tests don't depend on the location of the spec. Keep in sync with it.
"""
import json

SCHEMA = json.loads(
    r"""
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://example.invalid/schemas/conseq-exec-report/v1.json",
  "title": "conseq-exec-report v1",
  "type": "object",
  "required": ["format", "format_version", "generated_at", "report_path", "rules", "artifacts", "executions", "plan"],
  "properties": {
    "format": { "const": "conseq-exec-report" },
    "format_version": { "const": 1 },
    "generated_at": { "$ref": "#/$defs/timestamp" },
    "report_path": { "type": "string", "pattern": "^/.*[^/]$" },
    "pipeline": {
      "type": "object",
      "properties": {
        "name": { "type": "string" },
        "run_id": { "type": "string" }
      }
    },
    "rules": { "type": "array", "items": { "$ref": "#/$defs/rule" } },
    "artifacts": { "type": "array", "items": { "$ref": "#/$defs/artifact" } },
    "executions": { "type": "array", "items": { "$ref": "#/$defs/execution" } },
    "plan": { "type": "array", "items": { "$ref": "#/$defs/planEntry" } }
  },
  "$defs": {
    "id": { "type": "string", "minLength": 1 },
    "timestamp": {
      "type": "string",
      "pattern": "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?Z$"
    },
    "rule": {
      "type": "object",
      "required": ["name"],
      "properties": { "name": { "$ref": "#/$defs/id" } }
    },
    "localFile": {
      "type": "object",
      "required": ["$filename"],
      "not": { "required": ["$file_url"] },
      "properties": { "$filename": { "type": "string", "minLength": 1 } }
    },
    "remoteFile": {
      "type": "object",
      "required": ["$file_url"],
      "not": { "required": ["$filename"] },
      "properties": { "$file_url": { "type": "string", "minLength": 1 } }
    },
    "propValue": {
      "oneOf": [
        { "type": "string" },
        { "$ref": "#/$defs/localFile" },
        { "$ref": "#/$defs/remoteFile" }
      ]
    },
    "artifact": {
      "type": "object",
      "required": ["id", "props"],
      "properties": {
        "id": { "$ref": "#/$defs/id" },
        "props": {
          "type": "object",
          "required": ["type"],
          "properties": { "type": { "type": "string" } },
          "propertyNames": { "minLength": 1, "not": { "pattern": "^@" } },
          "additionalProperties": { "$ref": "#/$defs/propValue" }
        }
      }
    },
    "execution": {
      "type": "object",
      "required": ["id", "rule_name", "inputs", "outputs", "status"],
      "properties": {
        "id": { "$ref": "#/$defs/id" },
        "rule_name": { "$ref": "#/$defs/id" },
        "inputs": {
          "type": "object",
          "propertyNames": { "minLength": 1 },
          "additionalProperties": { "type": "array", "items": { "$ref": "#/$defs/id" } }
        },
        "outputs": { "type": "array", "items": { "$ref": "#/$defs/id" } },
        "status": { "enum": ["pending", "started", "complete", "failed"] },
        "start_time": { "$ref": "#/$defs/timestamp" },
        "end_time": { "$ref": "#/$defs/timestamp" },
        "work_dir": { "type": "string", "minLength": 1 }
      },
      "allOf": [
        {
          "if": { "properties": { "status": { "const": "pending" } } },
          "then": {
            "not": { "anyOf": [{ "required": ["start_time"] }, { "required": ["end_time"] }, { "required": ["work_dir"] }] },
            "properties": { "outputs": { "maxItems": 0 } }
          }
        },
        {
          "if": { "properties": { "status": { "const": "started" } } },
          "then": {
            "required": ["start_time", "work_dir"],
            "not": { "required": ["end_time"] },
            "properties": { "outputs": { "maxItems": 0 } }
          }
        },
        {
          "if": { "properties": { "status": { "enum": ["complete", "failed"] } } },
          "then": { "required": ["start_time", "end_time"] }
        }
      ]
    },
    "planEntry": {
      "type": "object",
      "required": ["rule_name", "blocked_by", "after"],
      "properties": {
        "rule_name": { "$ref": "#/$defs/id" },
        "blocked_by": { "type": "array", "items": { "$ref": "#/$defs/id" }, "uniqueItems": true },
        "after": { "type": "array", "items": { "$ref": "#/$defs/id" }, "uniqueItems": true }
      }
    }
  }
}
"""
)


from datetime import datetime


def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _acyclic(nodes, edges):
    """edges: dict node -> iterable of successor nodes. Returns True if no cycle."""
    state = {}  # 0 = visiting, 1 = done

    def visit(n):
        if state.get(n) == 1:
            return True
        if state.get(n) == 0:
            return False
        state[n] = 0
        ok = all(visit(m) for m in edges.get(n, ()))
        state[n] = 1
        return ok

    return all(visit(n) for n in nodes)


def validate_cross_refs(doc):
    errors = []

    def unique(items, what):
        seen = set()
        for i in items:
            if i in seen:
                errors.append(f"duplicate {what}: {i}")
            seen.add(i)
        return seen

    rp = doc.get("report_path", "")
    if not (rp.startswith("/") and not rp.endswith("/")):
        errors.append("report_path must be an absolute POSIX file path")

    rules = unique([r["name"] for r in doc["rules"]], "rule name")
    arts = unique([a["id"] for a in doc["artifacts"]], "artifact id")
    unique([e["id"] for e in doc["executions"]], "execution id")

    for a in doc["artifacts"]:
        if not isinstance(a["props"].get("type"), str):
            errors.append(f"artifact {a['id']}: props.type must be a string")
        for k in a["props"]:
            if k.startswith("@"):
                errors.append(f"artifact {a['id']}: reserved key {k}")

    producer = {}
    for e in doc["executions"]:
        if e["rule_name"] not in rules:
            errors.append(f"execution {e['id']}: unknown rule {e['rule_name']}")
        for var, ids in e["inputs"].items():
            for i in ids:
                if i not in arts:
                    errors.append(
                        f"execution {e['id']}: input {var} -> unknown artifact {i}"
                    )
        for o in e["outputs"]:
            if o not in arts:
                errors.append(f"execution {e['id']}: unknown output artifact {o}")
            if o in producer:
                errors.append(
                    f"artifact {o}: produced by both {producer[o]} and {e['id']}"
                )
            producer[o] = e["id"]
        if (
            "start_time" in e
            and "end_time" in e
            and _ts(e["end_time"]) < _ts(e["start_time"])
        ):
            errors.append(f"execution {e['id']}: end_time before start_time")

    # execution graph: artifact -> consuming execution -> produced artifact
    succ = {}
    for e in doc["executions"]:
        x = ("x", e["id"])
        for ids in e["inputs"].values():
            for i in ids:
                succ.setdefault(("a", i), set()).add(x)
        succ[x] = {("a", o) for o in e["outputs"]}
    if not _acyclic(list(succ), succ):
        errors.append("execution graph has a cycle")

    planned = set()
    plan_succ = {}
    for p in doc["plan"]:
        r = p["rule_name"]
        if r in planned:
            errors.append(f"plan: rule {r} has more than one entry")
        planned.add(r)
        for n in [r, *p["blocked_by"], *p["after"]]:
            if n not in rules:
                errors.append(f"plan: unknown rule {n}")
        if r in p["blocked_by"] or r in p["after"]:
            errors.append(f"plan: rule {r} depends on itself")
        for pre in [*p["blocked_by"], *p["after"]]:
            plan_succ.setdefault(pre, set()).add(r)
    if not _acyclic(list(rules), plan_succ):
        errors.append("plan graph has a cycle")

    return errors
