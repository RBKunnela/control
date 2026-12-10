---
title: Watch an egress proxy
summary: Have Envoy or Squid write their access log as JSON lines, import it as observations, and see in the coverage map the destinations the proxy logged.
type: how-to
covers: [internal/ingest/egresslog/**, cmd/guardana-control/observe.go, cmd/guardana-control/runs_checktoken.go, cmd/guardana-control/runs_checktoken_roster.go, cmd/guardana-control/coverage.go, internal/coverage/undeclared.go]
---

# Watch an egress proxy

Agent traces show what the agent chose to report. If outbound traffic goes
through a proxy the agent cannot reconfigure, the proxy's access log shows
where it went. Write the log as JSON lines, import it, and run
`guardana-control coverage` to show each host agents reached as a declared
path or its own row. The importer is
`experimental`; [status.md](../status.md) is the inventory and
[egress access log](../reference/egress-access-log.md) the reference.

## Prerequisites

- `guardana-control` on your `PATH`, built with `go build ./cmd/guardana-control`,
  and a shell at the repository root, where the fixtures below live.
- For a real proxy, the log and descriptor need an owner other than the
  agent's account. `TRUST_INDEPENDENT` declares this without checking it.

## Steps

### 1. Have the proxy write JSON lines

Choose member names and list them in the descriptor in step 2. The fixtures
in `internal/ingest/egresslog/testdata/` use the formats below.

Envoy as a forward proxy, with a file access logger and `json_format`:

```yaml
access_log:
- name: envoy.access_loggers.file
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
    path: /var/log/envoy/egress.jsonl
    log_format:
      json_format:
        start_time: "%START_TIME%"
        authority: "%REQ(:AUTHORITY)%"
        upstream_remote_port: "%UPSTREAM_REMOTE_PORT%"
        method: "%REQ(:METHOD)%"
        response_code: "%RESPONSE_CODE%"
        bytes_sent: "%BYTES_SENT%"
        bytes_received: "%BYTES_RECEIVED%"
        downstream_remote_address: "%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%"
        path: "%REQ(:PATH)%"
        user_agent: "%REQ(USER-AGENT)%"
```

A CONNECT request uses `host:port` or `[v6]:port` as its target authority,
as the descriptor in step 2 specifies. Plain HTTP requests through the proxy
often omit the port. The import keeps the line and uses
`upstream_remote_port`, or an unknown port if that field is
`null`. Where Envoy is instead the TLS endpoint and routes by SNI,
`%REQUESTED_SERVER_NAME%` is the host alone; the `envoy-sni` fixtures map it
under `DESTINATION_FORM_HOST`.

Squid has no JSON encoding, so the `logformat` writes the braces and quotes:

```
logformat egress_json {"time":%ts.%03tu,"client":"%>a","user":"%ul","method":"%rm","host":"%>rd","port":"%>rP","status":"%>Hs","reply_bytes":"%<st","request_bytes":"%>st","url":"%ru"}
access_log daemon:/var/log/squid/egress.jsonl logformat=egress_json
```

Every value except time is quoted because missing values appear as `-`,
which needs quotes in JSON. A quote or backslash in a value breaks the line,
so the import refuses it. `%>rd` is the
host alone, so the Squid descriptor reads it under `DESTINATION_FORM_HOST`.
Both formats log a path or URL that the mapping omits and the import ignores.

### 2. Describe the source

The descriptor maps each value to its member. The Envoy fixture's:

```json
"egress_access_log": {
  "format": "json-lines",
  "fields": {"time": "start_time", "time_format": "TIME_FORMAT_RFC3339",
             "destination": "authority", "destination_form": "DESTINATION_FORM_AUTHORITY",
             "port": "upstream_remote_port",
             "method": "method", "status": "response_code",
             "bytes_sent": "bytes_sent", "bytes_received": "bytes_received",
             "caller": "downstream_remote_address"},
  "caller_basis": "CALLER_BASIS_ADDRESS"}
```

`envoy.descriptor.json` holds the whole file, with `trust: TRUST_INDEPENDENT`.
The import uses the authority's port if `upstream_remote_port` is `null` and
refuses the line if both ports are present and differ. Under
`CALLER_BASIS_ADDRESS`, the import drops callers that are not IP addresses
and counts them in `callers_dropped`.
`squid.descriptor.json` reads `%ts.%03tu` as `TIME_FORMAT_UNIX_SECONDS` and
the authenticated user `%ul` as a caller with `CALLER_BASIS_AUTHENTICATED`.
The account running `observe import` must own the descriptor file. Its group
and others may not write it. Copy the fixtures into a directory of their own:

```sh
mkdir -m 700 egress egress/log
cp internal/ingest/egresslog/testdata/envoy.descriptor.json internal/ingest/egresslog/testdata/envoy.jsonl egress/
chmod 600 egress/envoy.descriptor.json egress/envoy.jsonl
```

### 3. Import the log

```sh
guardana-control observe import --source egress/envoy.descriptor.json --log egress/log egress/envoy.jsonl
```

```text
lines_read: 4
observed: 3
written: 3
duplicate: 0
conflict: 0
refused: 1
strings_dropped: 0
callers_dropped: 0
guardana-control: observe import: 1 span(s) or line(s) refused and 0 observation(s) conflicting with the log; the import report holds the counts
```

The third line is plain HTTP. Its authority is `registry.example.org` with
no port, so it uses `upstream_remote_port` (80). The command exits 1 because
the fourth line names port 443 while `upstream_remote_port` is 8443. Rerunning
the command counts the three connections as duplicates and writes nothing
new. Until log rotation, it still refuses the bad line and exits 1 each time.
Under `TRUST_INDEPENDENT`, `observe import` resolves parent directories from
`/` and follows symbolic links on those directories.
Group- or other-writable directories along the path must be sticky.
In a group- or other-writable directory, each traversed entry must belong to
root, that directory's owner or the importing account. An input file in such
a directory is refused if it has more than one name (a hard link).
`observe import` refuses an input path that ends in a symbolic link, a
trailing separator, `.` or `..`.

### 4. Map coverage

Declare the hosts agents may reach as `egress` paths and name the source
that sees each host:

```sh
cat > egress/inventory.json <<'EOF'
{"schema_version": "0.1", "paths": [
  {"id": "egress.api", "kind": "egress", "host": "api.example.com",
   "sources": [{"source_id": "egress-envoy", "name": "api.example.com"}]}
]}
EOF
guardana-control coverage --inventory egress/inventory.json --source egress/envoy.descriptor.json --log egress/log
```

```text
egress.api unknown: sources egress-envoy; no plane decides egress
  source egress-envoy: unknown: past its heartbeat: last heard 2026-10-04T10:00:02Z, heartbeat 300 s
undeclared egress 2001:db8::1: observed by egress-envoy: independent (unsigned descriptor), past its heartbeat: last heard 2026-10-04T10:00:02Z, heartbeat 300 s; 1 connection, port 8443; no plane decides egress
undeclared egress registry.example.org: observed by egress-envoy: independent (unsigned descriptor), past its heartbeat: last heard 2026-10-04T10:00:02Z, heartbeat 300 s; 1 connection, port 80; no plane decides egress
refused egress by egress-envoy: 1 line refused, so their connections are unknown: port 1; no plane decides egress
undeclared paths: unknown
```

The fixture's lines are from 2026-10-04, past the 300-second heartbeat, so the
declared path is unknown. Reimport while the proxy still writes to see the
path as observed. The log's undeclared hosts, `2001:db8::1` and
`registry.example.org`, each get a row. The refused line gets a row because
its destination could not be imported. An undeclared host or refused line
makes the command exit 1. No plane decides a connection, so an
egress path is never decided or enforced.

## Name each connection's run

Squid can require the `<run id>.<secret>` token from `runs open` as proxy
credentials, split at the dot into user and password. `%ul` in the `logformat`
above then records the run id, and `squid.descriptor.json` reads it as the
caller under `CALLER_BASIS_AUTHENTICATED`. `supervise` lists and counts the
run's connections
([supervision](../reference/supervision.md#egress-connections)).
`coverage --runs <dir>` counts connections per run using proxy-authenticated
callers ([Coverage of runs' egress](../reference/coverage-runs.md)).

`guardana-control runs check-token --dir <runs> --tenant <t> --project <p>` is
a Squid basic authentication helper. It reads one request per line with the
user and password URL-escaped and separated by one space. It answers `OK`
if the run is open, unexpired, belongs to that tenant and project, and has a
matching secret. A refused token or malformed or overlong line gets `ERR`.
It answers `BH` when it cannot read the runs directory or a record, or when
it cannot read the roster or floor on a signed runs directory. It also
answers `BH` when its account cannot write to the runs directory or to a
directory in it that the plane writes to, such as `state/`.
On a signed directory, a roster that differs from the one
in the plane's floor gives `BH`, including while a new roster awaits the
plane's next check. Differing real and effective user or group ids also give
`BH`. The helper handles one request at a time.
Set `concurrency=0` on the proxy's `auth_param basic children` line. It
writes nothing in the runs directory and never prints a secret.

For a signed runs directory, use the plane's `trust.roster` for `--roster`,
`trust.root_public_key` for `--root-key`, `trust.roster_id` for `--roster-id`
and `trust.floor_dir` for `--floor-dir`. Put all four flags in both the
wrapper and the sudoers rule, word for word. On a signed runs directory, if
the plane's account also owns `records/` in `--dir` (as it may on a
development plane), the helper answers `BH` to every request.

The runs directory's owner checks admit only the plane's account, so the
helper must run as that account. The account can write the runs directory,
so run Squid under a separate account. Have Squid call the helper through a
one-command wrapper with `sudo` and a sudoers rule naming the exact command
line.

```sh
#!/bin/sh
# /usr/local/libexec/guardana-check-token, owned by root, mode 0755
exec sudo -n -u guardana /usr/local/bin/guardana-control runs check-token \
  --dir /var/lib/guardana/runs --tenant acme --project orders
```

sudo's `log_input` logs the helper's standard input, including secrets.
Keep it off for this command with the `Defaults!` line in the same
sudoers file:

```
# /etc/sudoers.d/guardana-check-token
Defaults!/usr/local/bin/guardana-control !log_input
squid ALL=(guardana) NOPASSWD: /usr/local/bin/guardana-control runs check-token --dir /var/lib/guardana/runs --tenant acme --project orders
```

Add these lines to Squid's configuration:

```
auth_param basic program /usr/local/libexec/guardana-check-token
auth_param basic children 4 concurrency=0
auth_param basic credentialsttl 30 seconds
acl runs proxy_auth REQUIRED
http_access allow runs
http_access deny all
```

An `OK` stays cached for `credentialsttl`. The proxy still allows a closed
run until its cached answer expires. Keep that lifetime short.
Each uncached request rereads the runs directory, so a shorter lifetime
costs more reads.

The token is also the run's credential at the plane. Keep the hop from agent
to proxy on loopback or TLS. Keep `log_mime_hdrs` off so that directive does
not log MIME headers, including `Proxy-Authorization`.

The agent sends the token as its proxy credentials:

```sh
token=$(cat run.token)
export HTTPS_PROXY="http://${token%%.*}:${token#*.}@127.0.0.1:3128"
```

Try the helper by hand. It prints `OK`:

```sh
printf '%s %s\n' "${token%%.*}" "${token#*.}" | sudo -u guardana guardana-control runs check-token \
  --dir /var/lib/guardana/runs --tenant acme --project orders
```

## Verify

```sh
guardana-control observe export egress/log
```

It writes the three connection observations and the import report, whose
`refusedBy` holds `"port":"1"`. A line refused for another reason is
counted under its own key ([the reference](../reference/egress-access-log.md#refusals-and-drops)).

## Roll back

Omit both `--source` and `--log` and `coverage` skips the log. With no import
running, move the `egress/log` directory aside to start afresh
([observations](../reference/observations.md#the-log)). `0.14` cannot read logs
containing connections. `0.19` cannot read an observation log directory
written as segment files.
