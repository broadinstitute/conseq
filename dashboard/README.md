# Pipeline explorer

A dashboard for the `exec-report.json` that conseq writes into its state directory while a run is in
progress (format: [conseq-exec-report.md](../conseq-exec-report.md)). It polls the report and shows it
three ways:

- **Artifacts**: faceted filtering, one table per artifact type, a column chooser.
- **Graph**: lineage between artifacts and rule executions. You grow the graph from an artifact one step at a time.
- **Plan**: the order rules may run in (`blocked_by` waits for _all_ executions, `after` for _any one_).

## Running it

conseq only writes the report in blockers mode:

```sh
CONSEQ_SEQ=blockers conseq run pipeline.conseq
```

Then, from this directory:

```sh
npm install
CONSEQ_STATE_DIR=/path/to/state npm run dev      # default: ../state
```

The dev server (and `npm run preview`) serves the state directory as described in §9 of the spec:

| URL              | What                                                                        |
| ---------------- | --------------------------------------------------------------------------- |
| `/api/config`    | where the report is, so the page finds it without configuration             |
| `/fs/<abs path>` | files and directory listings, so every `$filename` and `work_dir` is a link |

Only files under `CONSEQ_DASHBOARD_ROOTS` (default: the directory containing the state dir) are served.
The check is on the real path, so `..` and symlinks can't get out of it. Don't expose the server beyond localhost.

Other ways to load a report (the status button at the top right):

- `?report=<url>` for a report served elsewhere. The server needs CORS headers (spec §9.1).
- Open a report file from disk. This is a static snapshot, with no refresh.
- `?demo`, or the Demo data button, for a made-up pipeline.

The refresh interval (default 15 s) is in the same menu, or `?interval=<seconds>`. If a refresh fails, the
last good report stays on screen with a warning.

## Development

```sh
npm test            # vitest: model, graph layout, working set, file URLs, the file server
npm run typecheck
npm run build
```

Layout: `src/report/` loads and indexes a report, `src/graph/` and `src/plan/` are the pure layout and
working-set logic (unit tested), `src/views/` are the three views, and `vite-plugin-conseq.ts` is the state-dir server.
