# Format fixtures

A directory for each row of `docs/reference/versions.md` whose format a reader in this tree reads.
The reader must read each `read-<version>` fixture and refuse each `refuse-<case>-<what>` one: a
`read-` fixture with only `<what>` changed, or for a key inserted. `internal/formatcompat` runs them.
Signed fixtures use keys its tests derive from a name, or keys of `testdata/ports`,
`testdata/trail-verify` and the 0.17 upgrade fixtures.
