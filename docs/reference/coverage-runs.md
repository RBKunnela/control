---
title: Coverage of runs' egress
summary: How guardana-control coverage --runs counts each run's egress connections from an egress proxy's authenticated callers, its rows and its exit status.
type: reference
covers: [internal/coverage/runs.go, internal/observe/egress_admit.go, cmd/guardana-control/caller_lookup.go]
---

# Coverage of runs' egress

`guardana-control coverage --runs <dir>` joins egress connections to the runs
their callers name. Without `--runs`, coverage prints and exits as before.

```
guardana-control coverage --inventory <file> ... [--runs <dir> [--roster <file> --root-key <file> --tenant <t> --project <p>]]
```

Give `--runs` at most once. For a signed runs directory, give `--roster`,
`--root-key`, `--tenant` and `--project` once each. These four flags are
accepted only with `--runs`.

## Sources

Coverage joins each `--source` of kind `egress-access-log` whose descriptor
declares `CALLER_BASIS_AUTHENTICATED` and `TRUST_INDEPENDENT` and maps a
status. [`supervise` applies the same rule](supervision.md#egress-connections).

Each other egress source gets one `not joined` row giving the reason.
The row changes no path's state.

- `declares neither CALLER_BASIS_AUTHENTICATED nor TRUST_INDEPENDENT`
- `does not declare CALLER_BASIS_AUTHENTICATED`
- `does not declare TRUST_INDEPENDENT`
- `maps no status, so a refused authentication cannot be told from an admitted
  one`

## The join

Coverage counts each observation id once per joined source. Both source and
connection must match the run's tenant and project. A mismatch or a proxy
authentication refusal (`407`) counts as unattributed.

A missing or malformed caller names no run. If the descriptor used at import
lacked either declaration, any run could have made the connection, so it
names no run and selects no window.

Coverage opens the runs directory and checks its layout even when no caller
is named. Like `supervise`, it looks up only run ids that trusted lines name
as callers, at most 256. Connections naming an id beyond that limit get no
window and count as naming no run.

If the record is absent, unreadable, pruned or refused by the roster, the run's
connections count as of unknown run. The same applies if the lookup times out
waiting for the lock. If the record is present but was not read, coverage
writes one line to standard error naming the run id and reason without changing
the exit status.

The window starts at `opened_at` and ends at `expires_at` or, if earlier,
`closed_at`. With a known status, a matching connection is attributed from the
start up to but excluding the end. One before the start or at or after the end
counts as outside the window. Coverage counts the connection as `of unknown run`
if its time is missing, its status is unknown, or the run window is malformed.

## Output and exit status

Coverage prints the egress rows after the other rows and before
`undeclared paths: unknown`. It prints one row per run and joined source,
sorted by run id, then by source in input order. At most 256 run rows print
(`MaxRunRows` in `internal/coverage/runs.go`). If more exist, one line counts
the rest. One row per egress source follows in input order.

```
egress of run run-3f9a1c0e5b7d42a8c6e1f0b9d2a4c7e5 by squid: 12 attributed, 1 outside the window, 0 of unknown run; no plane decides egress
egress of runs: 3 more rows not printed
egress by squid not of a run: 2 unattributed, 1 naming no run; no plane decides egress
egress by envoy: not joined: does not declare CALLER_BASIS_AUTHENTICATED; no plane decides egress
```

Coverage exits with `1` if a run row counts a connection as `of unknown run`, a
joined source counts a connection as `naming no run`, or coverage omits run
rows. An unknown never reads as no egress. Otherwise the usual [coverage exit
status](coverage.md#output-and-exit-status) applies. No plane decides egress.