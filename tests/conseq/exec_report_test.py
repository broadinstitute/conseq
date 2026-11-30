import json
import os
import sqlite3

import jsonschema
import pytest

from conseq import dep
from conseq.db import prepare_db_connection
from conseq.errors import ArtifactProducedTwice
from conseq.exec_report import (
    REPORT_FILENAME,
    build_report,
    compute_plan,
    convert_props,
)

from .exec_report_spec import SCHEMA, validate_cross_refs
from .functional_test import run_conseq
from .sequencer_test import load_rules


def assert_valid(report):
    jsonschema.validate(report, SCHEMA)
    assert validate_cross_refs(report) == []


def read_report(tmpdir):
    path = os.path.join(str(tmpdir), "state", REPORT_FILENAME)
    with open(path) as fd:
        return json.load(fd)


PIPELINE = """
add-if-missing {"name": "untyped"}
rule make:
    outputs: {"type": "thing", "file": {"$filename": "out.txt"}, "extra": {"$value": "v"}}
    run "bash" with "echo hi > out.txt"
rule use:
    inputs: t={"type": "thing"}
    outputs: {"type": "used"}
rule summarize:
    inputs: things=all {"type": "never-made"}
    outputs: {"type": "summary"}
rule broken:
    inputs: t={"type": "used"}
    outputs: none
    run "bash" with "exit 1"
"""


def test_report_written_in_blockers_mode(tmpdir, monkeypatch):
    monkeypatch.setenv("CONSEQ_SEQ", "blockers")
    run_conseq(tmpdir, PIPELINE)
    report = read_report(tmpdir)
    assert_valid(report)

    state_dir = os.path.realpath(os.path.join(str(tmpdir), "state"))
    assert report["report_path"] == os.path.join(state_dir, REPORT_FILENAME)
    assert report["pipeline"] == {"run_id": state_dir, "name": "t.conseq"}
    assert not os.path.exists(report["report_path"] + ".tmp")

    status_by_rule = {e["rule_name"]: e["status"] for e in report["executions"]}
    assert status_by_rule == {
        "make": "complete",
        "use": "complete",
        "summarize": "complete",
        "broken": "failed",
    }
    for e in report["executions"]:
        assert e["work_dir"].startswith(state_dir + "/")

    summarize = next(e for e in report["executions"] if e["rule_name"] == "summarize")
    assert summarize["inputs"] == {"things": []}

    props_by_type = {a["props"]["type"]: a["props"] for a in report["artifacts"]}
    assert props_by_type["(none)"]["name"] == "untyped"
    thing = props_by_type["thing"]
    assert thing["extra"] == "v"
    assert thing["file"]["$filename"].startswith(state_dir + "/")
    assert thing["file"]["$filename"].endswith("/out.txt")

    plan = {p["rule_name"]: p for p in report["plan"]}
    assert plan["use"] == {"rule_name": "use", "blocked_by": [], "after": ["make"]}
    assert plan["broken"]["after"] == ["use"]


def test_write_report_command_matches_the_run_loop(tmpdir, monkeypatch):
    from conseq import commands

    monkeypatch.setenv("CONSEQ_SEQ", "blockers")
    run_conseq(tmpdir, PIPELINE)
    from_run = read_report(tmpdir)
    os.remove(os.path.join(str(tmpdir), "state", REPORT_FILENAME))

    # an explicit request, so it doesn't depend on the mode
    monkeypatch.setenv("CONSEQ_SEQ", "legacy")
    path = commands.write_report(
        str(tmpdir) + "/state", str(tmpdir) + "/t.conseq", None
    )
    assert path == os.path.join(str(tmpdir), "state", REPORT_FILENAME)
    from_command = read_report(tmpdir)
    assert_valid(from_command)
    assert not os.path.exists(path + ".tmp")

    from_run.pop("generated_at")
    from_command.pop("generated_at")
    assert from_command == from_run


def test_write_report_command_needs_a_state_db(tmpdir):
    from conseq import commands

    with open(str(tmpdir.join("t.conseq")), "wt") as fd:
        fd.write(PIPELINE)
    with pytest.raises(Exception, match="No state DB"):
        commands.write_report(str(tmpdir) + "/state", str(tmpdir) + "/t.conseq", None)


def test_report_written_by_default(tmpdir, monkeypatch):
    monkeypatch.delenv("CONSEQ_SEQ", raising=False)
    run_conseq(tmpdir, PIPELINE)
    assert_valid(read_report(tmpdir))


def test_no_report_in_legacy_mode(tmpdir, monkeypatch):
    # the plan comes from the dependency graph that only the blockers sequencer uses
    monkeypatch.setenv("CONSEQ_SEQ", "legacy")
    run_conseq(tmpdir, PIPELINE)
    assert not os.path.exists(os.path.join(str(tmpdir), "state", REPORT_FILENAME))


def test_pending_and_started_executions(tmpdir):
    j = dep.open_job_db(str(tmpdir.join("db")))
    j.add_obj("public", "t", dict(type="in", name="a"))
    j.add_obj("public", "t", dict(type="in", name="b"))
    a, b = sorted(j.find_objs("public", {"type": "in"}), key=lambda o: o.id)
    with j.transaction():
        pending_id = j.rule_set.add_rule("public", (("x", a),), "r")
        started_id = j.rule_set.add_rule("public", (("x", b),), "r")
    j.add_template(dep.Template([], [], "r"))
    exec_id = j.record_started(started_id)
    j.update_exec_xref(exec_id, "xref", str(tmpdir.join("r1")))

    report = build_report(j, ["r"], [], "/state/exec-report.json")
    assert_valid(report)
    by_id = {e["id"]: e for e in report["executions"]}

    pending = by_id[f"re_{pending_id}"]
    assert pending["status"] == "pending"
    assert pending["inputs"] == {"x": [f"art_{a.id}"]}
    assert "start_time" not in pending and "work_dir" not in pending

    started = by_id[f"re_{started_id}"]
    assert started["status"] == "started"
    assert "start_time" in started and "end_time" not in started
    assert started["work_dir"] == os.path.realpath(str(tmpdir.join("r1")))

    # the id stays the same once it completes
    j.record_completed("t2", exec_id, dep.STATUS_COMPLETED, [dict(type="out")])
    report = build_report(j, ["r"], [], "/state/exec-report.json")
    assert_valid(report)
    completed = {e["id"]: e for e in report["executions"]}[f"re_{started_id}"]
    assert completed["status"] == "complete"
    assert completed["end_time"] >= completed["start_time"]
    assert len(completed["outputs"]) == 1


def test_convert_props():
    assert convert_props(
        {
            "type": "t",
            "n": 3,
            "flag": True,
            "wrapped": {"$value": "x"},
            "wrapped_number": {"$value": 2},
            "remote": {"$file_url": "gs://b/f"},
            "other": {"a": [1, 2]},
            "missing": None,
            "@reserved": "x",
        }
    ) == {
        "type": "t",
        "n": "3",
        "flag": "true",
        "wrapped": "x",
        "wrapped_number": "2",
        "remote": {"$file_url": "gs://b/f"},
        "other": '{"a":[1,2]}',
    }
    assert convert_props({"name": "x"})["type"] == "(none)"


def test_compute_plan_separates_barriers_from_streaming(tmpdir):
    rules = load_rules(
        tmpdir,
        """
        rule a:
            outputs: {"type": "a"}
        rule b:
            inputs: x={"type": "a"}
            outputs: {"type": "b"}
        rule c:
            inputs: xs=all {"type": "b"}, y={"type": "a"}
            outputs: {"type": "c"}
        """,
    )
    assert compute_plan(rules) == [
        {"rule_name": "a", "blocked_by": [], "after": []},
        {"rule_name": "b", "blocked_by": [], "after": ["a"]},
        {"rule_name": "c", "blocked_by": ["b"], "after": ["a"]},
    ]


def test_migration_adds_execution_times(tmpdir):
    path = str(tmpdir.join("db.sqlite3"))
    db = sqlite3.connect(path)
    for stmt in [
        "create table execution (id INTEGER PRIMARY KEY AUTOINCREMENT, transform STRING, status STRING, execution_xref STRING, job_dir STRING)",
        "create table settings (schema_version integer, default_space string)",
        "insert into settings (schema_version, default_space) values (3, 'public')",
        "insert into execution (transform, status) values ('done', 'completed')",
        "insert into execution (transform, status) values ('running', 'started')",
    ]:
        db.execute(stmt)
    db.commit()
    db.close()

    db = prepare_db_connection(path)
    rows = dict(
        (transform, (start, end))
        for transform, start, end in db.execute(
            "select transform, start_time, end_time from execution"
        )
    )
    assert rows["done"][0] is not None and rows["done"][1] == rows["done"][0]
    assert rows["running"][0] is not None and rows["running"][1] is None
    assert db.execute("select schema_version from settings").fetchone()[0] == 4


def test_all_rule_output_which_already_exists_fails_in_blockers_mode(
    tmpdir, monkeypatch
):
    monkeypatch.setenv("CONSEQ_SEQ", "blockers")
    j = run_conseq(
        tmpdir,
        """
        add-if-missing {"type": "summary"}
        rule summarize:
            inputs: things=all {"type": "thing"}
            outputs: {"type": "summary"}
        """,
    )
    assert [e.status for e in j.get_all_executions()] == ["failed"]


def test_artifact_produced_by_two_executions_is_an_error(tmpdir):
    j = dep.open_job_db(str(tmpdir.join("db")))
    j.add_obj("public", "t", dict(type="in", name="a"))
    j.add_obj("public", "t", dict(type="in", name="b"))
    a, b = j.find_objs("public", {"type": "in"})
    with j.transaction():
        first = j.rule_set.add_rule("public", (("x", a),), "r")
        second = j.rule_set.add_rule("public", (("x", b),), "r")
    j.add_template(dep.Template([], [], "r"))

    first_exec = j.record_started(first)
    # same props and timestamp, so it's interned as the same artifact
    j.record_completed("t2", first_exec, dep.STATUS_COMPLETED, [dict(type="out")])
    second_exec = j.record_started(second)
    with pytest.raises(ArtifactProducedTwice):
        j.record_completed("t2", second_exec, dep.STATUS_COMPLETED, [dict(type="out")])
