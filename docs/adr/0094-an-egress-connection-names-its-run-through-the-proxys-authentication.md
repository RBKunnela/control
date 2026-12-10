# ADR-0094: An egress connection names its run through the proxy's authentication

Status: accepted
Date: 2026-12-03

Corrected: The join returns one of five answers: attributed, outside the
window, unknown run, naming no run, or unattributed. The tests cover all five.
A finding based on an attributed connection is at most `suspected`. On a
signed layout, the plane records what it takes in `state/`. On any layout, it
blocks a call if it cannot write the root run's state.

## Context

ADR-0069 added the `egress-access-log` importer. Item 7 says a connection
names no run. The importer keeps the caller for a later join, with the
basis the descriptor declares (`CALLER_BASIS_NONE`, `ADDRESS` or
`AUTHENTICATED`). `supervise` refuses a `--source` whose kind names no run.

A run is identified by its token `<run id>.<secret>`. The runs directory
keeps a SHA-256 of the secret, the tenant, project, principal, `opened_at`,
`expires_at` and `closed_at`. Nothing maps a network address, a client
certificate or a proxy user to a run.

## Decision

1. **Credential.** A run authenticates to the egress proxy with its token.
   The user is the run id and the password is the secret. This uses the
   existing run record.
2. **A helper for the proxy.**
   `guardana-control runs check-token --dir <runs> --tenant <t> --project <p>`
   speaks Squid's basic authentication helper protocol. On a signed layout
   it also takes `--roster <file> --root-key <file> --roster-id <id> --floor-dir <dir>`.
   Use the plane's `trust.roster`, `trust.root_public_key`, `trust.roster_id`
   and `trust.floor_dir` for those flags, in that order. Give all four flags
   or omit all four. A flag error exits with status `2` before the helper
   reads a request.

   The helper reads one URL-escaped `user password` line and replies `OK`,
   `ERR` or `BH`, one request at a time. Its handle writes nothing in the
   runs directory. It records no run as seen and takes no lock. On a signed
   layout it checks records against the roster, as `supervise` does.

   The helper takes only the roster the plane has taken. The id must match
   `--roster-id`, and the serial and digest must match those held for that
   id in `--floor-dir`. Only the plane raises the floor, after judging and
   taking a roster. The helper answers `BH` on a mismatch, an unreadable
   floor, a missing floor serial, or a serial below the highest this helper
   process has taken. It also answers `BH` while a new roster awaits the
   plane's next check or before the plane first starts. It reads the floor
   without writing it or taking a lock, so the plane's writer never waits
   on it.

   `OK` requires an open, unexpired run of that tenant and project and a
   secret that matches in constant time. `ERR` means the token was refused
   or the line was malformed or overlong. The helper answers `BH` if it
   cannot read the directory, a record or the roster. It also answers `BH`
   if its account cannot write the plane's `state/` on a signed layout or
   the runs directory on an unsigned one. The plane records what it takes
   in `state/` and blocks an unsigned call before it starts if it cannot
   write the root run's new state. Differing real and effective user or
   group ids give `BH`.

   The helper never prints or logs a secret. A refusal names the run only
   when the user field is a well-formed run id.
3. **Which kinds name runs.** The kinds table replaces the yes/no field
   with three values. A kind names no run, names it in the record
   (`otel-genai-traces`), or names it by authenticated caller
   (`egress-access-log`). An egress source names runs only under
   `CALLER_BASIS_AUTHENTICATED`. Under any other basis it names none, and
   `supervise` refuses it. It also refuses an authenticated source with no
   status mapped, since a refused authentication could not be told from an
   admitted one.
4. **Join at read time.** A pure function in `internal/observe` joins a
   connection to a run record. It returns attributed, outside the window,
   of unknown run or naming no run. Attribution requires an exact match
   between the caller and run id. The tenant and project must match. The
   event time must be at or after `opened_at` and before the earlier of
   `expires_at` and `closed_at`. Status `407` means the proxy refused
   authentication and rules out attribution. Any other known status records
   the run's attempt. A connection of the run with unknown status is
   unknown. A connection without `407` names no run if its caller is
   missing or malformed, its descriptor at import lacked either
   declaration, or its caller names another run without a readable record,
   unless a known time places it outside a whole window. It is counted and
   puts the run in doubt: the proxy let it through and cannot show it came
   from another run. An unknown window puts every admitted source in doubt.
   An unreadable runs directory, record or roster gives unknown, as does a
   pruned run record. Unknown puts the run in doubt and never reads as no
   egress. A connection whose caller is the run id but whose time falls
   outside the run's window is counted on a line of its own, since a proxy
   may keep a credential cached after the run closes.
5. **Stored records.** A connection stores no run and keeps the id and
   codec ADR-0069 set. Each read recomputes the join against the current
   runs directory.
6. **Trust.** Only a source whose descriptor declares `TRUST_INDEPENDENT`
   can attribute a connection. With any other source, an agent could
   write a line naming another run. Until the planned descriptor signing,
   a finding based on an attributed connection is at most `suspected`
   because it compares the proxy's clock with the operator's.
7. **Who reads it.** Per run and admitted source, `coverage --runs` counts
   attributed connections, those outside the window and those of unknown run,
   and per source it counts unattributed connections and those naming no run.
   `supervise --run` reports, per admitted source, the counts of attributed
   connections, those outside the window, those of unknown run and those naming
   no run. It lists up to six attributed connections. A run seen only by egress
   still gets its report. No procedure rule reads them in this release.

## Security / compatibility impact

The proxy sees a credential that also grants plane access as that run.
The hop from agent to proxy must use TLS, loopback or a Unix socket.
The proxy must omit the `Proxy-Authorization` header from its logs.

The owner checks admit only the plane's account. The caller must own the
unsigned runs directory or `state/` on a signed layout. The helper runs
as the plane's account and writes nothing there. That account can write
records in an unsigned directory. On a signed layout, it can remove the
record of a close. If the open record is put back, the plane can take it
again. The proxy must run under a different account and call the helper
through a one-command wrapper, such as `sudo -u` with a rule naming the
exact command line.

The proxy caches an `OK` for its credential lifetime (Squid's
`credentialsttl`). If a run closes during that lifetime, the proxy
continues to admit connections using its credential until the cache
entry expires. The guide advises a short lifetime. Item 4 counts those
connections on a line of their own.

For each request that misses the proxy's credential cache, the helper
lists the runs directory again. On a signed layout it also verifies the
roster's signature. The time per request grows with the number of runs
in the directory. The proxy's helper children and credential cache bound
that load.

A full volume, a quota or a failed sync can make the plane's write fail
after `access(2)` succeeds. The helper can answer `OK` for a call the
plane then blocks. The helper lacks the keys the plane pins for other
authorities and relies on the plane raising the floor only for a roster
that names none of them. If the plane starts pinning a key named in the
held roster, it refuses tokens the helper can still answer `OK` for
until the plane takes a new roster.

The separate egress secret is deferred (see Alternatives considered).

The wire format stays the same. `observe/v1alpha1` records and descriptors
keep their versions. The kinds table and the `supervise` report gain
members. The report's version follows its own rules.

An unreadable record fails closed. The helper returns `BH` and the read
returns unknown.

## Alternatives considered

- A separate egress secret per run. A leak at the proxy would then give
  no plane access, but the secret needs a new key in the run record, a
  major format change that requires migrating every runs directory.
- A run declares its source address when it opens. This changes the
  format. With NAT or a shared host, one address can name many runs.
- The importer writes `run_id` into the connection. This changes the
  codec and ids from ADR-0069 and freezes the join against the runs
  directory as it was at import.

## Consequences

Operators who want attribution configure the proxy to require
authentication through the helper. Agents send their run token to the
proxy.

ADR-0069 item 7 is amended. Connections store no run and are joined at
read time. A pruned run's connections read as unknown.

## Validation

- Test the helper's answers for each refusal and for `BH`. Check that
  the helper writes nothing in the runs directory. Review checks that the
  secret is compared in constant time, which no test can show.
- Test `BH` for a roster of another id, an unreadable floor and a
  directory the plane writes that the helper's account cannot write.
  Start a fresh helper after the plane records a higher serial in the
  floor and check that a roster below that floor returns `BH`. In one
  helper process, take a higher serial and check that a lower one returns
  `BH`. Check that nothing under `--floor-dir` changes.
- Test the join's three answers at each window edge (`opened_at` included,
  the end excluded), status `407`, a tenant or project mismatch, and a
  source without `TRUST_INDEPENDENT`.
- Test `supervise` and `coverage` output.
