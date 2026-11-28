#!/usr/bin/env bash
# The edits scripts/check-demo-files-probe.sh plants in its staged
# .goreleaser.yaml. The caller defines die, config (the staged file), demo
# (the demo's directory) and, for add, a demo README entry in the file.

# edit <awk program>: rewrites the case's configuration; OLD and NEW reach the
# program through the environment, so awk reads no escape in them. The program
# sets done when it changed what it was meant to.
edit() {
  local program="$1"
  shift
  env "$@" awk "${program}"'
    END { if (!done) { print "no change made" > "/dev/stderr"; exit 1 } }' "${config:?}" >"${config:?}.new" ||
    die "a case's edit of the configuration found nothing to change ($*)"
  mv "${config:?}.new" "${config:?}"
}

# replace <exact line> <replacement>: the one line equal to the first.
replace() {
  local n
  n="$(grep -Fxc -- "$1" "${config:?}" || true)"
  [[ "${n}" -eq 1 ]] || die "want one line \"$1\" in the staged configuration, found ${n}"
  # shellcheck disable=SC2016 # the program's $0 is awk's
  edit '$0 == ENVIRON["OLD"] { print ENVIRON["NEW"]; done = 1; next } { print }' OLD="$1" NEW="$2"
}

# in_demo <exact line> <replacement>: the first such line after the demo archive's id.
in_demo() {
  # shellcheck disable=SC2016 # the program's $0 is awk's
  edit '$0 == "  - id: demo" { seen = 1 }
    seen && !done && $0 == ENVIRON["OLD"] { print ENVIRON["NEW"]; done = 1; next } { print }' OLD="$1" NEW="$2"
}

# drop <src>: the files: entry of that src, its src line and the lines below it.
drop() {
  # shellcheck disable=SC2016 # the program's $0 is awk's
  edit '$0 == "      - src: " ENVIRON["OLD"] { skip = 1; done = 1; next }
    skip && /^        / { next } { skip = 0; print }' OLD="$1"
}

# add <src> <mode>: an entry for that src before the demo's README entry.
add() {
  replace "      - src: ${demo:?}/README.md" "      - src: $1
        info: {owner: root, group: root, mode: $2, mtime: \"{{ .CommitDate }}\"}
      - src: ${demo:?}/README.md"
}

# line_of <text>: the number of the first line of the staged file holding it.
line_of() {
  local hit
  hit="$(grep -nF -m1 -- "$1" "${config:?}")" || die "no line holds \"$1\" in the staged configuration"
  printf '%s' "${hit%%:*}"
}
