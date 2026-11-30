# conseq-exec-report — format specification

**Format name:** `conseq-exec-report`
**Format version:** `1`
**Media type:** `application/json` (UTF-8)
**Status:** Draft. This document is normative for producers and consumers of version 1.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as described in RFC 2119.

---

## 1. Purpose

A `conseq-exec-report` is one JSON document that describes the complete current state of one pipeline run:

- **rules**: the named steps the pipeline knows about,
- **artifacts**: the sets of key/value properties that rules consume and produce,
- **executions**: each time a rule ran (or is waiting to run), with the artifacts bound to its inputs, the artifacts it produced, and its status and timing,
- **plan**: the order rules are allowed to run in, independent of any particular execution.

The Pipeline Explorer UI polls a URL that serves this document and renders three views from it:

| View                                 | Uses                                                                                                         |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------ |
| Artifacts (tables, filters)          | `artifacts`, plus `executions[].outputs` / `executions[].inputs` for the "produced by" and "used by" columns |
| Graph (artifact ↔ rule exec lineage) | `artifacts`, `executions`                                                                                    |
| Plan (rule ordering)                 | `plan`, `rules`, plus execution counts and statuses per rule                                                 |

The document is a **full snapshot**, not a diff. Every poll returns the whole state as of `generated_at`.

---

## 2. Conventions

- **Identifiers** (`artifacts[].id`, `executions[].id`, `rules[].name`) are non-empty strings, case-sensitive, compared byte for byte. They SHOULD be stable across polls: the same artifact or execution MUST keep the same id in every report for the same run, because the UI uses ids to keep the user's graph selection between polls.
- **Timestamps** are RFC 3339 strings in UTC with a `Z` suffix, e.g. `2026-11-24T01:00:00Z`. Fractional seconds are allowed (`2026-11-24T01:00:00.250Z`). Producers MUST NOT emit local offsets such as `-05:00`.
- **Paths** (`report_path`, `$filename`, `work_dir`) are POSIX-style paths using `/` as the separator. Producers on Windows MUST convert them (`C:\runs\a.txt` → `/C:/runs/a.txt`). `report_path`, the `$filename` values and the `work_dir` values MUST all be written in the same canonical form: either all with symlinks resolved, or none. Otherwise relative paths computed between them are wrong.
- **Optional fields** are left out when they have no value. Producers MUST NOT send `null` for an optional field; leave the key out instead.
- **Unknown fields.** Consumers MUST ignore object keys they do not recognise. Producers MAY add extra keys, but extra top-level keys SHOULD start with `x_` so they never clash with future versions of this format.
- **Ordering.** Array order carries no meaning unless this document says otherwise. Producers SHOULD emit `executions` in the order they were created and `artifacts` in the order they were first produced, because the UI uses that order as a tie-breaker when laying out the graph.

---

## 3. Top-level document

```json
{
  "format": "conseq-exec-report",
  "format_version": 1,
  "generated_at": "2026-11-24T07:44:57Z",
  "report_path": "/runs/2026-11-24/conseq-exec-report.json",
  "pipeline": { "name": "recsys-nightly", "run_id": "2026-11-24" },
  "rules": [ ... ],
  "artifacts": [ ... ],
  "executions": [ ... ],
  "plan": [ ... ]
}
```

| Field            | Type               | Required | Meaning                                                                                                                                                                                                   |
| ---------------- | ------------------ | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `format`         | string             | yes      | Always the literal `"conseq-exec-report"`.                                                                                                                                                                |
| `format_version` | integer            | yes      | `1` for this specification. See §9.5.                                                                                                                                                                     |
| `generated_at`   | timestamp          | yes      | When this snapshot was taken. The UI uses it as "now" when it shows how long a `started` execution has been running.                                                                                      |
| `report_path`    | string             | yes      | Absolute local filesystem path of this report file on the machine that generated it, e.g. `/runs/2026-11-24/conseq-exec-report.json`. Consumers use it to turn file paths in the report into URLs (§9.4). |
| `pipeline`       | object             | no       | Free-form description of the run. `name` and `run_id` (both strings) are recommended; other keys are allowed.                                                                                             |
| `rules`          | array of Rule      | yes      | Every rule mentioned anywhere in the document. May be empty.                                                                                                                                              |
| `artifacts`      | array of Artifact  | yes      | Every artifact referenced by any execution, plus any other artifacts the system knows of. May be empty.                                                                                                   |
| `executions`     | array of Execution | yes      | Every execution in the run, in any status. May be empty.                                                                                                                                                  |
| `plan`           | array of PlanEntry | yes      | The execution plan. May be empty when the system has no plan.                                                                                                                                             |

---

## 4. Rule

```json
{ "name": "train" }
```

| Field  | Type   | Required | Meaning                  |
| ------ | ------ | -------- | ------------------------ |
| `name` | string | yes      | Unique name of the rule. |

`rules` MUST contain one entry for every distinct name that appears in `executions[].rule_name`, `plan[].rule_name`, `plan[].blocked_by` and `plan[].after`. Rule names MUST be unique within `rules`.

A rule MAY appear with no executions (for example, it is planned but has not run yet) and MAY be missing from `plan` (it ran but is not in the plan). The UI flags both cases instead of treating them as errors.

---

## 5. Artifact

```json
{
  "id": "art_0042",
  "props": {
    "type": "model",
    "arch": "mlp",
    "lr": "1e-3",
    "seed": "1",
    "dataset_version": "v2",
    "status": "diverged",
    "epochs": "3",
    "checkpoint": {
      "$filename": "/runs/2026-11-24/train/ex_0042/mlp-lr1e-3-s1-v2.ckpt"
    }
  }
}
```

| Field   | Type   | Required | Meaning                                                                                |
| ------- | ------ | -------- | -------------------------------------------------------------------------------------- |
| `id`    | string | yes      | Unique artifact id.                                                                    |
| `props` | object | yes      | The artifact's properties. Keys are strings and each value is a **PropValue** (below). |

### 5.1 PropValue

A property value is exactly one of these:

1. **String.** Any JSON string, including `""`.
2. **Local file.** An object with a `$filename` key. This is the form conseq stores for a file written by an execution which ran locally:

   ```json
   { "$filename": "/runs/2026-11-24/clean/ex_0003/orders_train_v3.arrow" }
   ```

   | Field       | Type   | Required | Meaning                                                                                                                                                                                                             |
   | ----------- | ------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | `$filename` | string | yes      | Filesystem path of the file. Producers SHOULD emit an absolute POSIX path (e.g. `/runs/2026-11-24/train/ex_0004/model.ckpt`). A relative path is interpreted relative to the directory that contains `report_path`. |

3. **Remote file.** An object with a `$file_url` key. This is the form conseq stores for a file written by an execution which ran remotely (through a delegate executor), and for files referenced by URL:

   ```json
   { "$file_url": "gs://bucket/conseq-cas/7f3a…" }
   ```

   | Field       | Type   | Required | Meaning                                                                                                   |
   | ----------- | ------ | -------- | --------------------------------------------------------------------------------------------------------- |
   | `$file_url` | string | yes      | URL of the file, e.g. `gs://…`, `s3://…` or `https://…`. It is not resolved against `report_path` (§9.4). |

   File objects MAY carry extra keys in future versions. Consumers recognise a File as **any JSON object that has a string `$filename` or a string `$file_url`**. An object never has both.

No other JSON types are allowed as property values. Numbers, booleans, arrays, nested objects other than the two File forms, and `null` MUST be converted before they are emitted (§8.3).

### 5.2 The `type` property

- Every artifact MUST have a `type` property, and its value MUST be a string (never a File). Artifacts in conseq don't always have one (for example `add-if-missing` artifacts), so producers emit the literal `"(none)"` for an artifact without a `type`.
- Artifacts that share a `type` are expected to have roughly the same set of property keys. The UI shows one table per `type`, with a column for every key seen on that type. A key that is missing on some artifacts is allowed and shows as empty.
- `type` values are case-sensitive.

### 5.3 Property keys

- Keys MUST be non-empty strings.
- Keys starting with `@` are reserved for the UI and MUST NOT be emitted.
- Keys are case-sensitive. `Split` and `split` are different keys.

---

## 6. Execution

```json
{
  "id": "ex_0037",
  "rule_name": "train",
  "inputs": {
    "train": ["art_0019", "art_0025", "art_0031"],
    "val": ["art_0020", "art_0026", "art_0032"]
  },
  "outputs": ["art_0040"],
  "status": "complete",
  "start_time": "2026-11-24T03:12:05Z",
  "end_time": "2026-11-24T04:30:41Z",
  "work_dir": "/runs/2026-11-24/train/ex_0037"
}
```

| Field        | Type            | Required | Meaning                                                                                                                                                                                                                                                                                                                                                  |
| ------------ | --------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`         | string          | yes      | Unique execution id. It MUST stay the same as the execution goes from `pending` to `started` to `complete`/`failed`. (conseq uses the rule execution id, which exists from the moment the execution is pending.) Execution ids and artifact ids live in separate namespaces, but they SHOULD NOT collide, because the UI's "add by id" box accepts both. |
| `rule_name`  | string          | yes      | The rule that was executed. MUST match a `rules[].name`.                                                                                                                                                                                                                                                                                                 |
| `inputs`     | object          | yes      | Maps each input variable name to the ordered list of artifact ids bound to it. Use `{}` when there are no inputs.                                                                                                                                                                                                                                        |
| `outputs`    | array of string | yes      | Ids of the artifacts this execution produced. Use `[]` when there are none, which is always the case for `pending` and `started`, and usually for `failed`.                                                                                                                                                                                              |
| `status`     | string          | yes      | One of `"pending"`, `"started"`, `"complete"` or `"failed"`.                                                                                                                                                                                                                                                                                             |
| `start_time` | timestamp       | see §6.2 | When the execution began running.                                                                                                                                                                                                                                                                                                                        |
| `end_time`   | timestamp       | see §6.2 | When the execution stopped running, successfully or not.                                                                                                                                                                                                                                                                                                 |
| `work_dir`   | string          | see §6.2 | The execution's working directory, as an absolute path on the system that ran it. A working directory is only assigned when the execution starts, so a `pending` execution has none.                                                                                                                                                                     |

### 6.1 Inputs

- The keys of `inputs` are the rule's input variable names, e.g. `"shards"` or `"model"`. They MUST be non-empty strings.
- Each value is a list of artifact ids, in the order the rule received them. A variable bound to one artifact is still a list of one: `"model": ["art_0040"]`.
- An empty list (`"extras": []`) is allowed and means the variable was bound to nothing.
- The same artifact MAY appear under more than one variable, and more than once in one execution.

### 6.2 Status and timing

| `status`   | `start_time`    | `end_time`      | `work_dir`        | `outputs`      |
| ---------- | --------------- | --------------- | ----------------- | -------------- |
| `pending`  | MUST be absent  | MUST be absent  | MUST be absent    | MUST be `[]`   |
| `started`  | MUST be present | MUST be absent  | MUST be present   | MUST be `[]`   |
| `complete` | MUST be present | MUST be present | SHOULD be present | any            |
| `failed`   | MUST be present | MUST be present | SHOULD be present | SHOULD be `[]` |

A finished execution has no `work_dir` when it never ran in a working directory, for example one recorded by a conseq `remember-executed` statement.

The four statuses are exactly the states of a conseq rule execution (`rule_execution.state`), so no mapping is needed. (conseq's `execution` table spells the successful state `completed`; producers use the rule execution's `complete`.)

- `pending`: the execution has been created but has not begun running.
- `started`: the execution is running now.
- `complete`: the execution finished successfully.
- `failed`: the execution stopped with an error.
- When both are present, `end_time` MUST be greater than or equal to `start_time`.
- If the system keeps partial outputs from a failed execution, it MAY list them in `outputs`. The UI will show them as produced by a failed execution.

### 6.3 Provenance

- Every id in `outputs` MUST be the id of an artifact in `artifacts`.
- An artifact MUST appear in the `outputs` of **at most one** execution. That execution is the artifact's producer. (conseq enforces this: an execution which produces an artifact which already exists fails.)
- An artifact that is in no execution's `outputs` is an **external input**, i.e. it came from outside the pipeline. This is allowed, and the UI shows "no producing rule exec".
- Every id in `inputs` MUST be the id of an artifact in `artifacts`.
- The execution graph (artifact → execution through `inputs`, execution → artifact through `outputs`) MUST be acyclic.

---

## 7. PlanEntry

The plan describes which rules may run before which, without reference to any particular artifact or execution.

```json
{ "rule_name": "evaluate", "blocked_by": [], "after": ["train"] }
```

| Field        | Type            | Required | Meaning                                                                                                                                                      |
| ------------ | --------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `rule_name`  | string          | yes      | The rule this entry constrains.                                                                                                                              |
| `blocked_by` | array of string | yes      | Rule names. This rule MUST NOT start until **every** execution of **each** listed rule has finished. Use `[]` when there are none.                           |
| `after`      | array of string | yes      | Rule names. This rule MAY start as soon as **any one** execution of a listed rule has finished. It does not wait for the rest. Use `[]` when there are none. |

### 7.1 Semantics

For an entry `{ "rule_name": X, "blocked_by": [Y], "after": [Z] }`:

- **X blocked_by Y** is a _barrier_. No execution of X may start until all executions of Y have finished. Typical use: X aggregates over every output of Y.
- **X after Z** is a _streaming_ dependency. Each execution of Z that finishes may be followed straight away by executions of X. Typical use: X processes each output of Z on its own.

In both cases the edge points **from the prerequisite to the dependent rule** (Y → X, Z → X), and the UI draws arrows that way.

### 7.2 Constraints

- Each rule name MUST appear as `rule_name` in at most one plan entry.
- Every name in `blocked_by` and `after` MUST match a `rules[].name`. A name MAY be listed without a plan entry of its own, which means that rule has no prerequisites.
- A rule MUST NOT list itself in `blocked_by` or `after`.
- A rule SHOULD NOT appear in both `blocked_by` and `after` of the same entry. If it does, the barrier (`blocked_by`) wins.
- The plan graph, with both edge kinds together, MUST be acyclic.
- Lists SHOULD NOT contain duplicates. Consumers treat duplicates as one.

---

## 8. Generating the report

This section is for whoever implements the producer, human or agent. It assumes the system already holds rules, artifacts, executions and a plan in some internal model. Map that model onto the document as follows.

### 8.1 Algorithm

```
function build_report(system):
    now = utc_now()

    artifacts  = [to_artifact(a) for a in system.artifacts()]       # §5, §8.3
    executions = [to_execution(e) for e in system.executions()]     # §6, §8.4
    plan       = [to_plan_entry(p) for p in system.plan()]          # §7

    rule_names = ordered_set()
    for r in system.rules():             rule_names.add(r.name)
    for e in executions:                 rule_names.add(e.rule_name)
    for p in plan:
        rule_names.add(p.rule_name)
        for n in p.blocked_by + p.after: rule_names.add(n)

    known = set(a.id for a in artifacts)
    for e in executions:
        for ids in e.inputs.values():
            for id in ids:
                if id not in known: artifacts.append(load_artifact(id)); known.add(id)
        for id in e.outputs:
            if id not in known: artifacts.append(load_artifact(id)); known.add(id)

    report = {
        "format": "conseq-exec-report",
        "format_version": 1,
        "generated_at": rfc3339_utc(now),
        "report_path": canonical_abs_path(output_file),   # where this JSON is written

        "pipeline": {"name": system.pipeline_name(), "run_id": system.run_id()},
        "rules": [{"name": n} for n in rule_names],
        "artifacts": artifacts,
        "executions": executions,
        "plan": plan,
    }
    validate(report)                     # §10; fail loudly rather than serve a bad report
    return report
```

The snapshot MUST be consistent. Read all four collections from one transaction or lock, so that no execution refers to an artifact that is not in the same report.

If the report is generated on the fly by a web service instead of being written to disk, `report_path` is the path the report _would_ have inside the directory tree that service serves, i.e. the filesystem path that corresponds to the report's URL.

### 8.2 Mapping checklist

| Internal concept                                             | Report field                                         | Notes                                                             |
| ------------------------------------------------------------ | ---------------------------------------------------- | ----------------------------------------------------------------- |
| Rule name                                                    | `rules[].name`, `executions[].rule_name`, plan names | Use one spelling everywhere.                                      |
| Artifact identity                                            | `artifacts[].id`                                     | Use the system's own stable id. Do not invent a new one per poll. |
| Artifact key/value pairs                                     | `artifacts[].props`                                  | §8.3                                                              |
| Execution identity                                           | `executions[].id`                                    | Stable across polls. conseq: `rule_execution.id`.                 |
| Input binding "variable `x` is bound to artifacts a1, a2, …" | `executions[].inputs["x"] = ["a1","a2",…]`           | Keep the binding order.                                           |
| Artifacts added by an execution                              | `executions[].outputs`                               |                                                                   |
| Execution state                                              | `status`, `start_time`, `end_time`                   | §8.4                                                              |
| Execution directory                                          | `work_dir`                                           | Absolute path. Left out until the execution starts.               |
| Barrier dependency                                           | `plan[].blocked_by`                                  |                                                                   |
| Per-execution dependency                                     | `plan[].after`                                       |                                                                   |

### 8.3 Converting property values

| Internal value                                    | Emit                                                                                                     |
| ------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| string                                            | the string, unchanged                                                                                    |
| local file reference (conseq `{"$filename": …}`)  | `{"$filename": "<absolute path>"}`, in the same canonical form as `report_path`                          |
| remote file reference (conseq `{"$file_url": …}`) | `{"$file_url": "<url>"}`, unchanged                                                                      |
| wrapped value (conseq `{"$value": …}`)            | unwrap it, then convert the inner value using this table as if it had been the property's value          |
| integer                                           | decimal string: `42` → `"42"`                                                                            |
| float                                             | shortest round-trip string: `0.1` → `"0.1"`, `1e-3` → `"0.001"` or `"1e-3"`. Be consistent within a key. |
| boolean                                           | `"true"` / `"false"`                                                                                     |
| null / missing                                    | leave the key out                                                                                        |
| list / map / other                                | a compact JSON string of the value, e.g. `"[1,2,3]"`                                                     |

The UI filters on exact string equality, so the same internal value MUST always be turned into the same string.

### 8.4 Deriving status and times

- Map the system's internal states onto the four statuses. For example "queued" or "waiting" → `pending`; "running" → `started`; "succeeded" or "done" → `complete`; "error", "killed" or "timed out" → `failed`.
- Leave out `start_time` for `pending`, and `end_time` for `pending` and `started`, even if the internal model has placeholder values.
- Convert every time to UTC before formatting.

### 8.5 Large pipelines

- Producers MUST NOT truncate arrays. A partial report breaks the provenance links the UI depends on.
- Producers SHOULD serve the document gzip-compressed (§9.2). Repetitive JSON like this compresses well.

---

## 9. Serving the report

### 9.1 Endpoint

- The report is served from one HTTP(S) URL by `GET`. The URL is set in the UI's configuration.
- The response is `200 OK` with `Content-Type: application/json; charset=utf-8`, and the body is the whole document.
- The UI fetches from a browser, so the server MUST send CORS headers allowing the UI's origin, e.g. `Access-Control-Allow-Origin: https://<ui-host>`. It MUST also answer `OPTIONS` preflight requests if it requires custom headers such as auth.

### 9.2 Polling and caching

- The UI polls at a configured interval (default suggestion: 15 s).
- Servers SHOULD send an `ETag` (and MAY send `Last-Modified`). They SHOULD answer `If-None-Match` / `If-Modified-Since` with `304 Not Modified` when nothing has changed, so idle polling is cheap.
- Servers SHOULD send `Cache-Control: no-cache`, so intermediaries revalidate instead of serving stale snapshots.
- Servers SHOULD support `Accept-Encoding: gzip`.

### 9.3 Errors

- When the system cannot produce a valid report, the server MUST respond with a non-2xx status (e.g. `503`) and MUST NOT serve a partial document. The UI keeps showing the last good report and shows the error.

### 9.4 Resolving file URLs from `report_path`

A report is usually served by an HTTP service that can also serve the files the report refers to. The URL layout mirrors the filesystem layout around the report. A consumer that has fetched the report from **report URL** `U` can then build a URL for any file in the report without extra configuration:

1. Let `D` be the directory part of `report_path` (everything up to and including the last `/`).
2. Let `P` be the file's path: `$filename` (or `work_dir`, for a working directory). If `P` is relative, make it absolute by joining it to `D`. Normalise `.` and `..` segments. (A `$file_url` is already a URL. Consumers use it as the link as it is, and skip these steps.)
3. Compute `R`, the relative path from `D` to `P`. `R` may start with one or more `../` segments.
4. Percent-encode each segment of `R` (as `encodeURIComponent` does), keeping the `/` separators and the `..` segments as they are.
5. The file's URL is `R` resolved against `U`, using standard URL resolution (RFC 3986 §5; `new URL(R, U)` in JavaScript). `U` is the final URL after any redirects.

```js
function fileUrl(reportUrl, reportPath, filePath) {
  const dir = reportPath.slice(0, reportPath.lastIndexOf("/") + 1); // step 1
  const abs = normalize(filePath.startsWith("/") ? filePath : dir + filePath); // step 2
  const from = dir.split("/").filter(Boolean),
    to = abs.split("/").filter(Boolean);
  let i = 0;
  while (i < from.length && i < to.length && from[i] === to[i]) i++;
  const rel = [...Array(from.length - i).fill(".."), ...to.slice(i)]; // step 3
  const ups = from.length - i;
  const urlDepth = new URL(".", reportUrl).pathname.split("/").filter(Boolean)
    .length;
  if (ups > urlDepth) return null; // would climb above the server root: not reachable
  return new URL(
    rel.map((s) => (s === ".." ? s : encodeURIComponent(s))).join("/"),
    reportUrl
  ).href; // steps 4–5
}
function normalize(p) {
  const out = [];
  for (const s of p.split("/")) {
    if (s === "" || s === ".") continue;
    if (s === "..") out.pop();
    else out.push(s);
  }
  return "/" + out.join("/");
}
```

**Examples.** Report URL `https://pipe.example/runs/2026-11-24/conseq-exec-report.json`, `report_path` `/runs/2026-11-24/conseq-exec-report.json`:

| File path                                                                                            | Relative path                                    | URL                                                                       |
| ---------------------------------------------------------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------- |
| `/runs/2026-11-24/train/ex_0004/gbdt.ckpt`                                                           | `train/ex_0004/gbdt.ckpt`                        | `https://pipe.example/runs/2026-11-24/train/ex_0004/gbdt.ckpt`            |
| `/runs/2026-11-23/clean/ex_0003/orders train.arrow`                                                  | `../2026-11-23/clean/ex_0003/orders train.arrow` | `https://pipe.example/runs/2026-11-23/clean/ex_0003/orders%20train.arrow` |
| `/data/lake/orders.parquet`                                                                          | `../../data/lake/orders.parquet`                 | `https://pipe.example/data/lake/orders.parquet`                           |
| `/mnt/scratch/tmp.bin` with report URL `https://pipe.example/report.json` and the same `report_path` | `../../mnt/scratch/tmp.bin`                      | none: it would climb above the server root, so it is not reachable        |

The report path and URL do not need to match beyond that, so the same report can be served at `https://pipe.example/runs/2026-11-24/conseq-exec-report.json` or at `https://files.internal/nightly/latest/conseq-exec-report.json`. Only the tree _around_ the report has to be mirrored.

Requirements on the hosting service:

- It SHOULD serve files at the URLs produced by this algorithm, for every file it is willing to expose.
- It MUST NOT be assumed to expose every path. A computed URL may return `403` or `404`, and the UI then shows the filename without a link.
- File responses need the same CORS headers as the report (§9.1) if the UI fetches them from script. Plain links opened in a new tab do not.
- Services MUST make sure `..` segments cannot reach files they do not mean to expose. They should resolve the path and check it against an allow-list of root directories, and not rely on the URL alone.

### 9.5 Versioning

- `format_version` is an integer that increases only for **breaking** changes, such as removing or renaming a field, changing a field's type or meaning, or turning an optional field into a required one.
- Adding optional fields, adding new keys to `pipeline` or File, or adding new `x_`-prefixed top-level keys are **not** breaking and keep `format_version` at `1`.
- A new `status` value **is** breaking.
- Consumers MUST reject a document whose `format` is not `"conseq-exec-report"`, or whose `format_version` is higher than they support.

---

## 10. Validation rules (summary)

A report is valid if and only if all of these hold. A producer SHOULD check them before serving.

1. It matches the JSON Schema in §11.
2. `rules[].name`, `artifacts[].id` and `executions[].id` are each unique within their array.
3. Every `executions[].rule_name`, `plan[].rule_name` and every name in `plan[].blocked_by` / `plan[].after` is in `rules[].name`.
4. Every artifact id in `executions[].inputs` and `executions[].outputs` is in `artifacts[].id`.
5. No artifact id appears in the `outputs` of more than one execution.
6. Every artifact has a string `props.type`.
7. No property key starts with `@`.
8. `start_time`, `end_time`, `work_dir` and `outputs` agree with `status` as in §6.2, and `end_time ≥ start_time` when both are present.
9. The execution graph (§6.3) is acyclic.
10. Each rule is the `rule_name` of at most one plan entry. No entry lists its own rule, and the plan graph (§7.2) is acyclic.
11. `report_path` is an absolute POSIX path (starts with `/`) and does not end with `/`.

---

## 11. JSON Schema

JSON Schema draft 2020-12. Rules 2–10 of §10 cover cross-references and graph properties, which the schema cannot express. Check those in code.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://example.invalid/schemas/conseq-exec-report/v1.json",
  "title": "conseq-exec-report v1",
  "type": "object",
  "required": [
    "format",
    "format_version",
    "generated_at",
    "report_path",
    "rules",
    "artifacts",
    "executions",
    "plan"
  ],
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
          "additionalProperties": {
            "type": "array",
            "items": { "$ref": "#/$defs/id" }
          }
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
            "not": {
              "anyOf": [
                { "required": ["start_time"] },
                { "required": ["end_time"] },
                { "required": ["work_dir"] }
              ]
            },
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
          "if": {
            "properties": { "status": { "enum": ["complete", "failed"] } }
          },
          "then": { "required": ["start_time", "end_time"] }
        }
      ]
    },
    "planEntry": {
      "type": "object",
      "required": ["rule_name", "blocked_by", "after"],
      "properties": {
        "rule_name": { "$ref": "#/$defs/id" },
        "blocked_by": {
          "type": "array",
          "items": { "$ref": "#/$defs/id" },
          "uniqueItems": true
        },
        "after": {
          "type": "array",
          "items": { "$ref": "#/$defs/id" },
          "uniqueItems": true
        }
      }
    }
  }
}
```

---

## 12. Complete example

A small but complete report: two raw shards are ingested, cleaned into one dataset, a model is trained on it, one evaluation has finished, one has failed, a third is running, and a summary is waiting.

```json
{
  "format": "conseq-exec-report",
  "format_version": 1,
  "generated_at": "2026-11-24T05:10:00Z",
  "report_path": "/runs/2026-11-24/conseq-exec-report.json",
  "pipeline": { "name": "recsys-nightly", "run_id": "2026-11-24" },
  "rules": [
    { "name": "ingest" },
    { "name": "clean" },
    { "name": "train" },
    { "name": "evaluate" },
    { "name": "summarize" }
  ],
  "artifacts": [
    {
      "id": "art_0001",
      "props": {
        "type": "raw_shard",
        "source": "orders",
        "date": "2026-11-22",
        "rows": "51234",
        "file": {
          "$filename": "/runs/2026-11-24/ingest/ex_0001/orders-2026-11-22.parquet"
        }
      }
    },
    {
      "id": "art_0002",
      "props": {
        "type": "raw_shard",
        "source": "orders",
        "date": "2026-11-23",
        "rows": "49810",
        "file": {
          "$filename": "/runs/2026-11-24/ingest/ex_0002/orders-2026-11-23.parquet"
        }
      }
    },
    {
      "id": "art_0003",
      "props": {
        "type": "dataset",
        "source": "orders",
        "split": "train",
        "version": "v3",
        "n_rows": "176400",
        "file": {
          "$filename": "/runs/2026-11-24/clean/ex_0003/orders_train_v3.arrow"
        }
      }
    },
    {
      "id": "art_0004",
      "props": {
        "type": "dataset",
        "source": "orders",
        "split": "test",
        "version": "v3",
        "n_rows": "29400",
        "file": {
          "$filename": "/runs/2026-11-24/clean/ex_0003/orders_test_v3.arrow"
        }
      }
    },
    {
      "id": "art_0005",
      "props": {
        "type": "model",
        "arch": "gbdt",
        "lr": "3e-4",
        "seed": "0",
        "dataset_version": "v3",
        "max_depth": "8",
        "checkpoint": {
          "$filename": "/runs/2026-11-24/train/ex_0004/gbdt-lr3e-4-s0-v3.ckpt"
        }
      }
    },
    {
      "id": "art_0006",
      "props": {
        "type": "eval",
        "benchmark": "holdout",
        "model": "art_0005",
        "dataset_version": "v3",
        "auc": "0.836",
        "n": "90000"
      }
    }
  ],
  "executions": [
    {
      "id": "ex_0001",
      "rule_name": "ingest",
      "inputs": {},
      "outputs": ["art_0001"],
      "status": "complete",
      "start_time": "2026-11-24T01:00:00Z",
      "end_time": "2026-11-24T01:02:41Z",
      "work_dir": "/runs/2026-11-24/ingest/ex_0001"
    },
    {
      "id": "ex_0002",
      "rule_name": "ingest",
      "inputs": {},
      "outputs": ["art_0002"],
      "status": "complete",
      "start_time": "2026-11-24T01:00:00Z",
      "end_time": "2026-11-24T01:03:12Z",
      "work_dir": "/runs/2026-11-24/ingest/ex_0002"
    },
    {
      "id": "ex_0003",
      "rule_name": "clean",
      "inputs": { "shards": ["art_0001", "art_0002"] },
      "outputs": ["art_0003", "art_0004"],
      "status": "complete",
      "start_time": "2026-11-24T01:05:12Z",
      "end_time": "2026-11-24T01:17:40Z",
      "work_dir": "/runs/2026-11-24/clean/ex_0003"
    },
    {
      "id": "ex_0004",
      "rule_name": "train",
      "inputs": { "train": ["art_0003"] },
      "outputs": ["art_0005"],
      "status": "complete",
      "start_time": "2026-11-24T01:19:40Z",
      "end_time": "2026-11-24T02:31:05Z",
      "work_dir": "/runs/2026-11-24/train/ex_0004"
    },
    {
      "id": "ex_0005",
      "rule_name": "evaluate",
      "inputs": { "model": ["art_0005"], "data": ["art_0004"] },
      "outputs": ["art_0006"],
      "status": "complete",
      "start_time": "2026-11-24T02:33:05Z",
      "end_time": "2026-11-24T02:37:25Z",
      "work_dir": "/runs/2026-11-24/evaluate/ex_0005"
    },
    {
      "id": "ex_0006",
      "rule_name": "evaluate",
      "inputs": { "model": ["art_0005"], "data": ["art_0004"] },
      "outputs": [],
      "status": "failed",
      "start_time": "2026-11-24T02:33:05Z",
      "end_time": "2026-11-24T02:34:36Z",
      "work_dir": "/runs/2026-11-24/evaluate/ex_0006"
    },
    {
      "id": "ex_0007",
      "rule_name": "evaluate",
      "inputs": { "model": ["art_0005"], "data": ["art_0004"] },
      "outputs": [],
      "status": "started",
      "start_time": "2026-11-24T04:55:28Z",
      "work_dir": "/runs/2026-11-24/evaluate/ex_0007"
    },
    {
      "id": "ex_0008",
      "rule_name": "summarize",
      "inputs": { "evals": ["art_0006"] },
      "outputs": [],
      "status": "pending"
    }
  ],
  "plan": [
    { "rule_name": "ingest", "blocked_by": [], "after": [] },
    { "rule_name": "clean", "blocked_by": ["ingest"], "after": [] },
    { "rule_name": "train", "blocked_by": ["clean"], "after": [] },
    { "rule_name": "evaluate", "blocked_by": [], "after": ["train"] },
    { "rule_name": "summarize", "blocked_by": ["evaluate"], "after": [] }
  ]
}
```

---

## 13. Reference validator (Python)

A minimal validator for the cross-reference rules in §10, to run after JSON Schema validation. Producers can run it in tests or just before serving.

```python
from datetime import datetime

def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

def _acyclic(nodes, edges):
    """edges: dict node -> iterable of successor nodes. Returns True if no cycle."""
    state = {}  # 0 = visiting, 1 = done
    def visit(n):
        if state.get(n) == 1: return True
        if state.get(n) == 0: return False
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
            if i in seen: errors.append(f"duplicate {what}: {i}")
            seen.add(i)
        return seen

    rp = doc.get("report_path", "")
    if not (rp.startswith("/") and not rp.endswith("/")):
        errors.append("report_path must be an absolute POSIX file path")

    rules = unique([r["name"] for r in doc["rules"]], "rule name")
    arts  = unique([a["id"] for a in doc["artifacts"]], "artifact id")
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
                if i not in arts: errors.append(f"execution {e['id']}: input {var} -> unknown artifact {i}")
        for o in e["outputs"]:
            if o not in arts: errors.append(f"execution {e['id']}: unknown output artifact {o}")
            if o in producer: errors.append(f"artifact {o}: produced by both {producer[o]} and {e['id']}")
            producer[o] = e["id"]
        if "start_time" in e and "end_time" in e and _ts(e["end_time"]) < _ts(e["start_time"]):
            errors.append(f"execution {e['id']}: end_time before start_time")

    # execution graph: artifact -> consuming execution -> produced artifact
    succ = {}
    for e in doc["executions"]:
        x = ("x", e["id"])
        for ids in e["inputs"].values():
            for i in ids: succ.setdefault(("a", i), set()).add(x)
        succ[x] = {("a", o) for o in e["outputs"]}
    if not _acyclic(list(succ), succ):
        errors.append("execution graph has a cycle")

    planned = set()
    plan_succ = {}
    for p in doc["plan"]:
        r = p["rule_name"]
        if r in planned: errors.append(f"plan: rule {r} has more than one entry")
        planned.add(r)
        for n in [r, *p["blocked_by"], *p["after"]]:
            if n not in rules: errors.append(f"plan: unknown rule {n}")
        if r in p["blocked_by"] or r in p["after"]:
            errors.append(f"plan: rule {r} depends on itself")
        for pre in [*p["blocked_by"], *p["after"]]:
            plan_succ.setdefault(pre, set()).add(r)
    if not _acyclic(list(rules), plan_succ):
        errors.append("plan graph has a cycle")

    return errors
```

---

## 14. Open questions for version 1

These are not decided yet. Producers should follow the default given here until they are.

- **Rule metadata.** `rules[]` carries only `name` for now. Descriptions, owners or source locations would be added later as optional fields. Default: emit `name` only.
- **Retries.** A retried execution is modelled as a new execution with a new id. The failed attempt stays in the report with status `failed`. Default: do not reuse ids.
- **Several runs in one document.** One document describes one run. Default: serve one URL per run, or a URL that always points at the latest run.

---

## 15. Implementation plan for conseq

Notes for producing this report from conseq. Not part of the format.

### 15.1 When and where it's written

- Only when `CONSEQ_SEQ=blockers` is set (`use_blocking_sequencer()`). The `plan` comes from the same dependency graph the BlockingSequencer builds, which needs every rule to declare its outputs.
- Written to `os.path.join(state_dir, "exec-report.json")`. `report_path` is `os.path.realpath()` of that path. `$filename` and `work_dir` values go through `realpath()` too, so they're all in the same canonical form.
- Written from the main loop in `depexec.main_loop`, at the same point where `execution_report.html` is rewritten (when the queue summary changes), but no more often than every 15 seconds. It's also written once when the loop exits, so the final state is always on disk.
- Written atomically: write to `exec-report.json.tmp` in the same directory, then `os.replace()` it over `exec-report.json`, so a poll never sees a partial file.
- Read everything inside one `transaction(j.db)`, so the snapshot is consistent.
- Run the §11 schema and §13 validator in tests (`tests/conseq/exec_report_spec.py` holds a copy of both). In the main loop, a report that fails to build is logged as a warning and the previous file is left in place. It never stops the run.

### 15.2 Execution start and end times

- Add `start_time STRING` and `end_time STRING` columns to the `execution` table, as a schema migration in `db.py`, which bumps `schema_version`. The migration fills both columns of existing rows with the time the migration ran. Those times are wrong, but present, so they satisfy §6.2.
- `ExecutionLog.started_execution` sets `start_time`. `ExecutionLog.record_completed` sets `end_time` (for both completed and failed).
- Times are UTC, RFC 3339 with a `Z` suffix: `datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")`. Note this is different from artifact timestamps, which are local time with no zone. Those aren't part of the report.

### 15.3 Field mapping

| Report                                 | conseq                                                                                                                                                                                                                                                               |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `pipeline.run_id`                      | `os.path.realpath(state_dir)`                                                                                                                                                                                                                                        |
| `pipeline.name`                        | the basename of the conseq file being run                                                                                                                                                                                                                            |
| `rules`                                | every rule in the `Rules` object. Rule names from executions which aren't in the current file are added too (§8.1).                                                                                                                                                  |
| `executions[].id`                      | `"re_" + str(rule_execution.id)`. Every execution has a rule execution (`assert_db_sane` checks this, and `remove_rule` deletes both together), and the rule execution exists from the moment it's pending, so the id never changes.                                 |
| `executions[].status`                  | `rule_execution.state`, unchanged. The legacy state `deferred` is never set by current code, so treat it as `pending` defensively.                                                                                                                                   |
| `executions[].start_time` / `end_time` | from the `execution` row (§15.2). Absent while pending.                                                                                                                                                                                                              |
| `executions[].work_dir`                | `execution.job_dir`, made absolute. Absent while pending (there's no `execution` row yet). Also absent for finished executions which never had a job dir (`remember-executed`). A started execution whose job dir hasn't been recorded yet is reported as `pending`. |
| `executions[].inputs`                  | from `rule_execution_input` (the same for pending and started). A single input becomes a list of one. An `all` input with no matches becomes `[]`.                                                                                                                   |
| `executions[].outputs`                 | from `execution_output`                                                                                                                                                                                                                                              |
| `artifacts[].id`                       | `"art_" + str(obj.id)`. `cur_obj` and `past_obj` share ids. Inputs can reference artifacts which have since been replaced, so they're loaded from `past_obj` (§8.1 `load_artifact`).                                                                                 |
| `artifacts[].props`                    | §8.3. `{"$value": x}` is unwrapped. `$filename`/`$file_url` are kept. An artifact without a `type` gets `"type": "(none)"`.                                                                                                                                          |
| `plan`                                 | from `compute_blockers(createDAG(convert_rules(rules)))`: `blocked_by` = `start_blocked_by_uncompleted_rules`, `after` = `completion_blocked_by_uncompleted_rules` minus `blocked_by`. Computed once per run.                                                        |

### 15.4 An artifact comes from one execution only

conseq can currently give two executions the same output artifact, which breaks §6.3. That's a bug to fix before (or along with) the report:

- `depexec.main_loop` already fails an execution whose output already exists (the "generated an output which already exists" check), but it skips the check for rules with an `all` input. That exception dates from before CONSEQ_SEQ=blockers. In blockers mode, the old outputs of an `all` rule are removed before it's rerun, so the exception shouldn't be needed there. Remove it in blockers mode. (Open question: keep it for the default sequencer?)
- `ObjSet.add` silently reuses an existing artifact's id when the new artifact has the same key properties and either the same timestamp or the same `$hash`. Jobs.add_obj with `overwrite=False` does the same. Once the check above runs for every rule, those paths should never be reached for execution outputs. As a safety net, `Jobs.record_completed` raises `ArtifactProducedTwice` if one of the outputs is already in `execution_output` for another execution.
- `remember-executed` statements resolve their outputs to existing artifacts. One whose output another execution already produced is skipped, with a warning.

As implemented: the default sequencer keeps the `all` exception, so `record_completed` is called with `allow_shared_outputs=True` there and only logs a warning. (An `all` rule rerun which produces an artifact with the same `$hash` still shares the artifact with the earlier execution.) For the same reason, the check isn't in `assert_db_sane`, which also runs with the default sequencer. Since the report is only written in blockers mode, the report always satisfies §6.3.

### 15.5 Superseded executions

No special handling. When xref resolution rewrites an input artifact, the old artifact is removed, which deletes the pending rule execution that used it. The sequencer then creates a new rule execution with a new id. In the report, the old execution disappears between polls and a new pending one appears.

### 15.6 Tests

- A unit test which builds a report from a small run (local executor) and checks it with the JSON Schema in §11 and the §13 validator. Cover: pending, started, complete and failed; an `all` input with no matches; a `$filename` output; a `$value` property; an `add-if-missing` artifact without a `type`.
- The migration: open a DB at the previous schema version and check the new columns are populated.
- The collision bug (§15.4): an `all` rule which produces an artifact that already exists fails in blockers mode.
- No report is written without `CONSEQ_SEQ=blockers`.
- The atomic write leaves no `.tmp` file behind.
