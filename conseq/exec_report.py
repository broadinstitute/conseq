"""Writes the "conseq-exec-report" JSON document (see conseq-exec-report.md).

It's a full snapshot of the state DB: rules, artifacts, executions and the plan (which rules
wait for which). It's only written when CONSEQ_SEQ=blockers is set, because the plan comes from
the same dependency graph that the BlockingSequencer uses.
"""
import json
import logging
import os
import time
from typing import Any, Dict, Iterable, List, Optional

from .db import get_cursor, transaction, utc_timestamp
from .dep import Jobs

log = logging.getLogger(__name__)

FORMAT = "conseq-exec-report"
FORMAT_VERSION = 1
REPORT_FILENAME = "exec-report.json"
NO_TYPE = "(none)"

# rule execution states map directly onto the report's statuses. "deferred" is a legacy state
# which current code never sets.
_STATUS_BY_STATE = {
    "pending": "pending",
    "deferred": "pending",
    "started": "started",
    "complete": "complete",
    "failed": "failed",
}


def execution_id(rule_execution_id: int) -> str:
    return f"re_{rule_execution_id}"


def artifact_id(obj_id: int) -> str:
    return f"art_{obj_id}"


def _canonical_path(path: str) -> str:
    return os.path.realpath(path)


def _convert_value(value: Any) -> Optional[Any]:
    """Converts a property value as described in §8.3. Returns None if the key should be left out."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value) if isinstance(value, float) else str(value)
    if isinstance(value, dict):
        if isinstance(value.get("$filename"), str):
            return {"$filename": _canonical_path(value["$filename"])}
        if isinstance(value.get("$file_url"), str):
            return {"$file_url": value["$file_url"]}
        if "$value" in value and len(value) == 1:
            return _convert_value(value["$value"])
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def convert_props(props: Dict[str, Any]) -> Dict[str, Any]:
    converted = {}
    for key, value in props.items():
        if not key or key.startswith("@"):
            # reserved for the UI
            continue
        new_value = _convert_value(value)
        if new_value is not None:
            converted[key] = new_value
    if not isinstance(converted.get("type"), str):
        converted["type"] = NO_TYPE
    return converted


def compute_plan(rules) -> List[Dict[str, Any]]:
    """The plan entries, from the same dependency graph the BlockingSequencer uses"""
    from .static_analysis.convert import convert_rules
    from .static_analysis.dag import compute_blockers, createDAG

    plan = []
    for blockers in compute_blockers(createDAG(convert_rules(list(rules)))):
        name = blockers.rule.name
        blocked_by = sorted(
            {r.name for r in blockers.start_blocked_by_uncompleted_rules} - {name}
        )
        after = sorted(
            {r.name for r in blockers.completion_blocked_by_uncompleted_rules}
            - set(blocked_by)
            - {name}
        )
        plan.append({"rule_name": name, "blocked_by": blocked_by, "after": after})
    plan.sort(key=lambda p: p["rule_name"])
    return plan


def _load_objs(c, table: str, ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
    ids = list(ids)
    result = {}
    # sqlite has a limit on the number of parameters, so query in batches
    for i in range(0, len(ids), 500):
        batch = ids[i : i + 500]
        c.execute(
            f"SELECT id, json FROM {table} WHERE id IN ({','.join('?' * len(batch))})",
            batch,
        )
        for id, _json in c.fetchall():
            result[id] = json.loads(_json)
    return result


def build_report(
    j: Jobs,
    rule_names: Iterable[str],
    plan: List[Dict[str, Any]],
    report_path: str,
    pipeline: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    with transaction(j.db):
        c = get_cursor()

        c.execute(
            "SELECT re.id, re.transform, re.state, e.id, e.job_dir, e.start_time, e.end_time "
            "FROM rule_execution re LEFT JOIN execution e ON e.id = re.execution_id "
            "ORDER BY re.id"
        )
        rows = c.fetchall()

        c.execute(
            "SELECT rule_execution_id, name, obj_id FROM rule_execution_input ORDER BY id"
        )
        inputs_by_re: Dict[int, Dict[str, List[str]]] = {}
        referenced_obj_ids = []
        for re_id, name, obj_id in c.fetchall():
            # every variable gets a list. (A NULL obj_id is the placeholder for an "all"
            # input with no artifacts.)
            ids = inputs_by_re.setdefault(re_id, {}).setdefault(name, [])
            if obj_id is not None:
                ids.append(artifact_id(obj_id))
                referenced_obj_ids.append(obj_id)

        c.execute("SELECT execution_id, obj_id FROM execution_output ORDER BY id")
        outputs_by_execution: Dict[int, List[str]] = {}
        for exec_id, obj_id in c.fetchall():
            outputs_by_execution.setdefault(exec_id, []).append(artifact_id(obj_id))
            referenced_obj_ids.append(obj_id)

        c.execute("SELECT id, json FROM cur_obj ORDER BY id")
        objs = {id: json.loads(_json) for id, _json in c.fetchall()}
        # inputs and outputs can refer to artifacts which have since been replaced
        missing = sorted(set(referenced_obj_ids) - set(objs))
        objs.update(_load_objs(c, "past_obj", missing))

    executions = []
    for re_id, transform, state, exec_id, job_dir, start_time, end_time in rows:
        status = _STATUS_BY_STATE.get(state)
        if status is None:
            log.warning("Unknown state %r for rule execution %s", state, re_id)
            continue
        execution: Dict[str, Any] = {
            "id": execution_id(re_id),
            "rule_name": transform,
            "inputs": inputs_by_re.get(re_id, {}),
            "outputs": [],
            "status": status,
        }
        if status != "pending":
            if exec_id is None:
                log.warning(
                    "Rule execution %s is %s but has no execution", re_id, status
                )
                continue
            if status in ("complete", "failed"):
                execution["outputs"] = outputs_by_execution.get(exec_id, [])
            # these are only missing for executions which haven't gone through the migration
            # code path, but be safe
            now = utc_timestamp()
            execution["start_time"] = start_time or now
            if status != "started":
                execution["end_time"] = end_time or execution["start_time"]
            if job_dir:
                execution["work_dir"] = _canonical_path(job_dir)
            elif status == "started":
                # the job dir is recorded just after the execution is marked as started. If we
                # catch it in between, report it as still pending.
                execution["status"] = "pending"
                execution.pop("start_time", None)
            # (A finished execution without a job dir, such as one recorded by a
            # `remember-executed` statement, is reported without a work_dir.)
        executions.append(execution)

    artifacts = [
        {"id": artifact_id(id), "props": convert_props(props)}
        for id, props in sorted(objs.items())
    ]

    names: Dict[str, None] = {}
    for name in rule_names:
        names[name] = None
    for e in executions:
        names[e["rule_name"]] = None
    for p in plan:
        names[p["rule_name"]] = None
        for n in p["blocked_by"] + p["after"]:
            names[n] = None

    report: Dict[str, Any] = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "generated_at": utc_timestamp(),
        "report_path": report_path,
    }
    if pipeline:
        report["pipeline"] = pipeline
    report["rules"] = [{"name": n} for n in names]
    report["artifacts"] = artifacts
    report["executions"] = executions
    report["plan"] = plan
    return report


def write_atomically(path: str, content: str) -> None:
    tmp_path = path + ".tmp"
    with open(tmp_path, "wt") as fd:
        fd.write(content)
    os.replace(tmp_path, path)


class ExecReportWriter:
    """Writes the report to <state_dir>/exec-report.json, no more often than min_interval seconds"""

    def __init__(
        self,
        j: Jobs,
        rules,
        state_dir: str,
        pipeline_name: Optional[str] = None,
        min_interval: float = 15,
    ) -> None:
        self.j = j
        self.rule_names = [rule.name for rule in rules]
        self.path = os.path.join(state_dir, REPORT_FILENAME)
        self.report_path = _canonical_path(self.path)
        self.pipeline = {"run_id": _canonical_path(state_dir)}
        if pipeline_name:
            self.pipeline["name"] = pipeline_name
        self.min_interval = min_interval
        self.last_written: Optional[float] = None
        try:
            self.plan = compute_plan(rules)
        except Exception:
            log.warning("Could not compute the plan for %s", self.path, exc_info=True)
            self.plan = []

    def write(self, force: bool = False, raise_errors: bool = False) -> None:
        """Writes the report if min_interval has passed (or `force`).

        Errors are logged, not raised, unless `raise_errors` is set, because in the run loop
        the report is only for monitoring.
        """
        now = time.monotonic()
        if (
            not force
            and self.last_written is not None
            and now - self.last_written < self.min_interval
        ):
            return
        self.last_written = now
        try:
            report = build_report(
                self.j, self.rule_names, self.plan, self.report_path, self.pipeline
            )
            write_atomically(self.path, json.dumps(report))
        except Exception:
            if raise_errors:
                raise
            # the report is for monitoring. Never let it stop the run.
            log.warning("Could not write %s", self.path, exc_info=True)
