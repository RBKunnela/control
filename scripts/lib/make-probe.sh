#!/usr/bin/env bash
# The make runs and expectations scripts/check-modules-probe.sh is built from.
# The caller defines copy (the staged tree), sets the counters runs, passes,
# refusals, expected and failures to 0, and reads out, label and shown.

# run <pass|fail> <make target> [<label> [<make variable>=<value>...]]
# Runs the target with make in the staged tree and keeps its output for
# expect. An exit status other than the one asked for is a failure of the probe.
run() {
  local want="$1" rc=0
  label="$2 (${3:-clean})"
  runs=$((runs + 1))
  if [[ "${want}" == pass ]]; then
    passes=$((passes + 1))
  else
    refusals=$((refusals + 1))
  fi
  shown=""
  out="$(MAKEFLAGS='' MAKELEVEL='' make -C "${copy:?}" --no-print-directory "$2" FUZZTIME=1s "${@:4}" 2>&1)" || rc=$?
  if [[ "${want}" == pass && ${rc} -ne 0 ]]; then
    printf 'check-modules-probe: make %s exited %d; it had to pass\n' "${label}" "${rc}" >&2
    failures=$((failures + 1))
    show
  elif [[ "${want}" == fail && ${rc} -eq 0 ]]; then
    printf 'check-modules-probe: make %s exited 0; it had to fail\n' "${label}" >&2
    failures=$((failures + 1))
    show
  fi
}

show() {
  [[ -z "${shown}" ]] || return 0
  shown=yes
  printf -- '--- the last 30 lines make %s printed:\n' "${label}" >&2
  tail -n 30 <<<"${out}" >&2
  printf -- '---\n' >&2
}

# expect <text a line must hold> [<more text the same line must hold>]
expect() {
  local lines
  expected=$((expected + 1))
  lines="$(grep -F -- "$1" <<<"${out}" || true)"
  if [[ -n "${lines}" ]] && grep -qF -- "${2:-$1}" <<<"${lines}"; then
    return 0
  fi
  printf 'check-modules-probe: make %s did not report: %s %s\n' "${label}" "$1" "${2:-}" >&2
  failures=$((failures + 1))
  show
}

# expect_start <text a line must begin with> [<more text the same line must hold>]
# A line of raw `go test -json` begins with "{", so only the reporter's own
# transcript can satisfy it.
expect_start() {
  local line
  expected=$((expected + 1))
  while IFS= read -r line; do
    if [[ "${line}" == "$1"* && "${line}" == *"${2:-$1}"* ]]; then
      return 0
    fi
  done <<<"${out}"
  printf 'check-modules-probe: make %s printed no line beginning: %s %s\n' "${label}" "$1" "${2:-}" >&2
  failures=$((failures + 1))
  show
}
