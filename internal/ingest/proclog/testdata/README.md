# Host process fixtures

Each `*.jsonl` file is a log of process starts as a host sensor writes it once
an operator has flattened its event into one JSON object per line, read by the
descriptor beside it. The lines are written for these tests and follow no one
sensor's format: member names are the operator's choice, and the importer
reads only the top-level members a descriptor maps.

`host.jsonl` carries what a command line can leak beside the mapped members:
`argv`, `cwd` and `env`, holding placeholders the importer must never copy.
Its process ids come as JSON numbers and as decimal strings, and its third
line has no parent process id and a null user.

`epoch.jsonl` maps the time and the executable alone, the time in Unix
milliseconds, and leaves `pid` and `args` unmapped.
