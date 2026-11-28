#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Reads the files: of the demo archive in .goreleaser.yaml, without building
# anything, and fails unless every file of the demo the repository holds, Go
# sources aside, is matched by a src there, every src under the demo matches
# at least one such file, and the demo's call.sh is given mode 0755 there and
# is executable in git (on disk in a tree with no .git). A src is matched as
# goreleaser globs it: one path component at a time, so neither `*` nor `?`
# crosses a `/`; every other glob character is refused, since bash and
# goreleaser read brackets, negation and extended patterns differently.
# scripts/check-demo-archive.sh proves the same of a built archive, which only
# a release snapshot makes; this check runs on every pull request.
#
# It reads the configuration in one narrow shape and refuses anything else,
# naming the line: a byte outside printable ASCII and LF, a top-level line
# that is not a lowercase key, and any line outside the shapes below, so that
# YAML and this script see the same lines and values. The demo archive is the
# one whose name_template starts with demo_archive_prefix, as
# check-demo-archive.sh finds the built one, and it must have id demo, formats
# [tar.gz] and only plain words in each info.
set -euo pipefail
# Bytes, whatever the caller's locale: the globs and ranges below read bytes.
export LC_ALL=C

_DEMO_FILES_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
# shellcheck source=lib/repo-files.sh
. "${_DEMO_FILES_DIR}/lib/repo-files.sh"
# shellcheck source=lib/demo-archive.sh
. "${_DEMO_FILES_DIR}/lib/demo-archive.sh"
# shellcheck source=lib/line-shapes.sh
. "${_DEMO_FILES_DIR}/lib/line-shapes.sh"

die() {
  printf 'check-demo-files: %s\n' "$*" >&2
  exit 1
}

root="$(repo_root)"
cd "${root}"

config=.goreleaser.yaml
demo=examples/vulnerable-mcp-agent
call="${demo}/call.sh"
prefix="$(demo_archive_prefix)"

[[ -f "${config}" ]] || die "${config} is missing"
# goreleaser takes the first of its default names that exists.
for earlier in .config/goreleaser.yml .config/goreleaser.yaml .goreleaser.yml; do
  [[ ! -e "${earlier}" ]] || die "${earlier} exists, and goreleaser reads it before ${config}"
done

lines=()
while IFS= read -r line || [[ -n "${line}" ]]; do
  lines+=("${line}")
done <"${config}"
[[ ${#lines[@]} -gt 0 ]] || die "${config} is empty"

shape() {
  die "${config}:$(($1 + 1)): ${*:2}"
}

# read drops a NUL byte or what follows it on its line, so the lines read must
# add up to the file's size.
size="$(wc -c <"${config}")" || die "${config} could not be measured"
read_bytes="$(tr -cd '\n' <"${config}" | wc -c)" || die "${config} could not be measured"
read_bytes=$((read_bytes))
for ((i = 0; i < ${#lines[@]}; i++)); do
  read_bytes=$((read_bytes + ${#lines[i]}))
done
[[ $((size)) -eq ${read_bytes} ]] ||
  die "${config} holds a NUL byte (${read_bytes} of its $((size)) bytes read as lines), which this check does not read"

# skip <index>: true for a blank or comment line.
skip() {
  [[ "${lines[$1]}" =~ ^[[:space:]]*(#.*)?$ ]]
}

# Every other line is one of the shapes scripts/lib/line-shapes.sh reads.
key_shape='^([a-z_][a-z0-9_.]*):( +(.*))?$'
top_re='^[a-z_]+:([[:space:]]|$)'
prev=-1
prev_col=0
prev_open=0
for ((i = 0; i < ${#lines[@]}; i++)); do
  line="${lines[i]}"
  if [[ "${line}" == *[!\ -~]* ]]; then
    bad="${line#"${line%%[!\ -~]*}"}"
    bad="$(printf '%s' "${bad:0:1}" | od -An -tx1 | tr -d ' \n')"
    shape "${i}" "holds byte 0x${bad}, outside printable ASCII and LF, which YAML may read as a line break" \
      "and this check does not"
  fi
  skip "${i}" && continue
  [[ "${line}" == ' '* || "${line}" =~ ${top_re} ]] ||
    shape "${i}" "the top-level line \"${line}\" is not a lowercase key, which is all this check reads there"
  t="${line#"${line%%[! ]*}"}"
  # A line deeper than the content of the line before it, past each "- ", can
  # only open a block under a key with no value; anywhere else YAML reads it
  # as the rest of the value before it.
  col=$((${#line} - ${#t}))
  [[ ${prev} -lt 0 || ${col} -le ${prev_col} || ${prev_open} -eq 1 ]] ||
    shape "${i}" "\"${line}\" continues the value of line $((prev + 1)), which this check does not read"
  prev="${i}"
  prev_col="${col}"
  prev_open=0
  cont="${t}"
  while [[ "${cont}" == "- "* ]]; do
    cont="${cont#- }"
    prev_col=$((prev_col + 2))
  done
  dash=0
  [[ "${t}" != "- "* ]] || { t="${t#- }"; dash=1; }
  if [[ "${t}" =~ ${key_shape} ]]; then
    rest="${BASH_REMATCH[3]}"
    if [[ -z "${rest}" || "${rest}" == \#* ]]; then
      prev_open=1
    else
      value "${i}" "${line}" "${BASH_REMATCH[1]}" "${rest}"
    fi
  elif [[ ${dash} -eq 1 ]]; then
    # A sequence item's plain value continues on any line deeper than its dash.
    prev_col=$((prev_col - 2))
    value "${i}" "${line}" "" "${t}"
  else
    shape "${i}" "\"${line}\" is not KEY:, KEY: VALUE, - KEY:, - KEY: VALUE or - VALUE, which is all this check reads"
  fi
done

# measure <index>: sets ind to the line's leading spaces and text to the rest.
measure() {
  local l="${lines[$1]}"
  text="${l#"${l%%[! ]*}"}"
  ind=$((${#l} - ${#text}))
}

# keyval <index> <text>: splits one "key: value" into key and val, the value
# with a trailing comment removed.
key_re='^([A-Za-z_][A-Za-z0-9_]*):([[:space:]]+(.*))?$'
keyval() {
  [[ "$2" =~ ${key_re} ]] || shape "$1" "\"$2\" is not a key and a value"
  key="${BASH_REMATCH[1]}"
  val="${BASH_REMATCH[3]}"
  [[ "${val}" != \#* ]] || val=""
  if [[ "${val}" =~ ${dq_shape} ]]; then
    val="${BASH_REMATCH[0]}"
  else
    val="${val%%[[:space:]]#*}"
  fi
  val="${val%"${val##*[! ]}"}"
}

# scalar <index> <value>: sets plain to the value without its quotes, refusing
# what is not one string.
scalar() {
  local v="$2"
  case "${v}" in
    \"*\") v="${v:1:${#v}-2}" ;;
    [\[\{]*) shape "$1" "the value $2 is not one string" ;;
  esac
  [[ -n "${v}" ]] || shape "$1" "a value is empty"
  plain="${v}"
}

# The archives: block, cut into entries, each a start and an end line.
archives=-1
for ((i = 0; i < ${#lines[@]}; i++)); do
  skip "${i}" && continue
  measure "${i}"
  if [[ ${ind} -eq 0 && "${text}" == archives:* ]]; then
    [[ ${archives} -lt 0 ]] || shape "${i}" "a second archives:"
    keyval "${i}" "${text}"
    [[ -z "${val}" ]] || shape "${i}" "archives: holds \"${val}\" on its own line, not a block list"
    archives="${i}"
  fi
done
[[ ${archives} -ge 0 ]] || die "${config} has no archives:"

starts=()
ends=()
for ((i = archives + 1; i < ${#lines[@]}; i++)); do
  skip "${i}" && continue
  measure "${i}"
  if [[ ${ind} -eq 0 ]]; then
    [[ "${text}" != -* ]] || shape "${i}" "archives: holds \"${text}\", which is not an entry of a block list at two spaces"
    break
  fi
  if [[ ${ind} -eq 2 && "${text}" == "- "[!\ ]* ]]; then
    [[ ${#starts[@]} -eq 0 ]] || ends+=("${i}")
    starts+=("${i}")
  elif [[ ${ind} -lt 4 || ${#starts[@]} -eq 0 ]]; then
    shape "${i}" "archives: holds \"${text}\", which is not an entry of a block list at two spaces"
  fi
done
ends+=("${i}")

# A line of an entry, with the entry's first line read without its dash.
entry_line() {
  measure "$1"
  if [[ "$1" -eq "$2" ]]; then
    text="${text#- }"
    ind=4
  fi
}

# The demo archive is the one whose name_template starts with the prefix, as
# the built archive is found by its name. A name_template whose literal start
# could be completed into the prefix by its template is refused.
found=""
demo_start=-1
demo_end=-1
demo_id=""
ids_demo=0
for ((e = 0; e < ${#starts[@]}; e++)); do
  id=""
  name=""
  name_at=-1
  for ((i = starts[e]; i < ends[e]; i++)); do
    skip "${i}" && continue
    entry_line "${i}" "${starts[e]}"
    [[ ${ind} -eq 4 ]] || continue
    [[ "${text}" != -* ]] || shape "${i}" "an archive holds \"${text}\", a list at its own keys' indentation"
    keyval "${i}" "${text}"
    case "${key}" in
      id)
        [[ -z "${id}" ]] || shape "${i}" "an archive has a second id"
        scalar "${i}" "${val}"
        id="${plain}"
        ;;
      name_template)
        [[ ${name_at} -lt 0 ]] || shape "${i}" "an archive has a second name_template"
        scalar "${i}" "${val}"
        name="${plain}"
        name_at="${i}"
        ;;
    esac
  done
  found+=" ${id:-(none)}"
  if [[ "${id}" == demo ]]; then
    ids_demo=$((ids_demo + 1))
    [[ ${ids_demo} -eq 1 ]] || shape "${starts[e]}" "a second archive has id demo"
  fi
  [[ ${name_at} -ge 0 ]] ||
    shape "${starts[e]}" "archive ${id:-(no id)} has no name_template; this check does not read goreleaser's default"
  literal="${name%%\{\{*}"
  if [[ "${literal}" == "${prefix}"* ]]; then
    [[ ${demo_start} -lt 0 ]] || shape "${name_at}" "a second archive's name_template starts with ${prefix}"
    demo_start="${starts[e]}"
    demo_end="${ends[e]}"
    demo_id="${id}"
  elif [[ "${prefix}" == "${literal}"* ]]; then
    shape "${name_at}" "name_template ${name} could expand to a name that starts with ${prefix};" \
      "this check reads only a literal start"
  fi
done
[[ ${demo_start} -ge 0 ]] ||
  die "${config} has no archive whose name_template starts with ${prefix}; found archive id(s):${found:- none}"
[[ "${demo_id}" == demo ]] ||
  shape "${demo_start}" "the archive whose name_template starts with ${prefix} has id ${demo_id:-(none)}, not demo"

# info_pair <index> <key> <value>: one key of a src's info, each at most once,
# owner, group and mode a plain word and mtime that or one double-quoted string.
word_re='^[A-Za-z0-9._-]+$'
mtime_re='^"[^"\\]*"$'
info_pair() {
  case "$2" in
    owner | group | mode) [[ "$3" =~ ${word_re} ]] ||
      shape "$1" "an info's $2 is $3, and this check reads only a plain word there" ;;
    mtime) [[ "$3" =~ ${word_re} || "$3" =~ ${mtime_re} ]] ||
      shape "$1" "an info's mtime is $3, and this check reads only a plain word or one double-quoted string there" ;;
    *) shape "$1" "an info holds $2:, which this check does not read" ;;
  esac
  [[ "${info_keys}" != *" $2 "* ]] || shape "$1" "an info holds a second $2"
  info_keys+=" $2 "
  [[ "$2" != mode ]] || modes[item]="$3"
}

# The demo archive's files:, one src and its mode (empty when none is given)
# per entry.
srcs=()
modes=()
src_at=()
files_at=-1
formats_at=-1
in_files=0
item=-1
in_info=0
info_keys=""
# Only * and ? mean the same to bash and to goreleaser's glob.
refused_glob="[](){}|@+!^\\"
pair_re='^([a-z]+):[[:space:]]+(.+)$'
for ((i = demo_start; i < demo_end; i++)); do
  skip "${i}" && continue
  entry_line "${i}" "${demo_start}"
  if [[ ${ind} -eq 4 ]]; then
    [[ "${text}" != -* ]] || shape "${i}" "the demo archive holds \"${text}\", a list at its own keys' indentation"
    keyval "${i}" "${text}"
    in_files=0
    case "${key}" in
      formats)
        [[ "${val}" == "[tar.gz]" ]] ||
          shape "${i}" "the demo archive's formats: is \"${val}\"; this check accepts only [tar.gz]"
        formats_at="${i}"
        ;;
      format | format_overrides)
        shape "${i}" "the demo archive holds ${key}:, which this check does not read; it accepts only formats: [tar.gz]"
        ;;
      files)
        [[ ${files_at} -lt 0 ]] || shape "${i}" "the demo archive has a second files:"
        [[ -z "${val}" ]] || shape "${i}" "the demo archive's files: holds \"${val}\" on its own line, not a block list"
        files_at="${i}"
        in_files=1
        ;;
    esac
    continue
  fi
  [[ ${in_files} -eq 1 ]] || continue
  if [[ ${ind} -eq 6 ]]; then
    [[ "${text}" == "- "[!\ ]* && "${text#- }" =~ ${key_re} ]] ||
      shape "${i}" "the demo archive's files: holds \"${text}\", a shape this check does not read"
    [[ ${item} -lt 0 || -n "${srcs[item]}" ]] || shape "${src_at[item]}" "an entry of the demo archive's files: has no src"
    item=$((item + 1))
    srcs[item]=""
    modes[item]=""
    src_at[item]="${i}"
    in_info=0
    text="${text#- }"
    ind=8
  fi
  if [[ ${ind} -eq 8 ]]; then
    [[ ${item} -ge 0 ]] || shape "${i}" "the demo archive's files: holds \"${text}\", a shape this check does not read"
    keyval "${i}" "${text}"
    in_info=0
    case "${key}" in
      src)
        [[ -z "${srcs[item]}" ]] || shape "${i}" "an entry of the demo archive's files: has a second src"
        scalar "${i}" "${val}"
        [[ "${plain}" != /* && "${plain}" != *'**'* ]] ||
          shape "${i}" "src ${plain} uses a pattern this check does not read"
        for ((c = 0; c < ${#refused_glob}; c++)); do
          [[ "${plain}" != *"${refused_glob:c:1}"* ]] ||
            shape "${i}" "src ${plain} holds ${refused_glob:c:1}, which this check does not read as goreleaser does"
        done
        srcs[item]="${plain}"
        ;;
      info)
        info_keys=" "
        if [[ -z "${val}" ]]; then
          in_info=1
        elif [[ "${val}" == \{*\} ]]; then
          body="${val:1:${#val}-2}"
          while :; do
            part="${body%%,*}"
            part="${part#"${part%%[! ]*}"}"
            part="${part%"${part##*[! ]}"}"
            [[ "${part}" =~ ${pair_re} ]] ||
              shape "${i}" "an info holds \"${part}\", which is not a key and a plain value this check reads"
            info_pair "${i}" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
            [[ "${body}" == *,* ]] || break
            body="${body#*,}"
          done
        else
          shape "${i}" "an info holds \"${val}\", neither a block nor a one-line mapping"
        fi
        ;;
      *) shape "${i}" "an entry of the demo archive's files: holds ${key}:, which this check does not read" ;;
    esac
  elif [[ ${ind} -eq 10 && ${in_info} -eq 1 ]]; then
    keyval "${i}" "${text}"
    info_pair "${i}" "${key}" "${val}"
  else
    shape "${i}" "the demo archive's files: holds \"${text}\", a shape this check does not read"
  fi
done
[[ ${formats_at} -ge 0 ]] || die "the demo archive in ${config} has no formats: [tar.gz]"
[[ ${files_at} -ge 0 ]] || die "the archive with id demo in ${config} has no files:"
[[ ${item} -ge 0 ]] || die "the demo archive's files: in ${config} lists no src"
[[ ${item} -lt 0 || -n "${srcs[item]}" ]] || shape "${src_at[item]}" "an entry of the demo archive's files: has no src"

# matches <pattern> <path>: goreleaser's glob, one component at a time.
matches() {
  local p="$1" f="$2"
  while :; do
    # Unquoted on purpose: the component is a glob.
    # shellcheck disable=SC2053
    [[ "${f%%/*}" == ${p%%/*} ]] || return 1
    if [[ "${p}" != */* || "${f}" != */* ]]; then
      [[ "${p}" != */* && "${f}" != */* ]]
      return
    fi
    p="${p#*/}"
    f="${f#*/}"
  done
}

listed="$(repo_files "${demo}/*")" || die "repo_files could not list ${demo}"
files=()
path_re='^[A-Za-z0-9._/-]+$'
while IFS= read -r rel; do
  [[ -n "${rel}" ]] || continue
  # goreleaser's `?` is one character and bash's here one byte; a name of
  # these bytes alone reads the same to both.
  [[ "${rel}" =~ ${path_re} ]] ||
    die "the path ${rel} holds a byte outside [A-Za-z0-9._/-], which this check does not read"
  [[ "${rel}" != *.go ]] || continue
  files+=("${rel}")
done <<<"${listed}"
[[ ${#files[@]} -gt 0 ]] || die "found no file of ${demo} to look for; the listing stopped working"

problems=0
fail() {
  printf 'FAIL %s\n' "$*" >&2
  problems=$((problems + 1))
}

# A link or another special file in the demo is packed as goreleaser follows
# it, which this check does not read; repo_files' walk with no .git skips it.
odd="$(find "${demo}" ! -type f ! -type d)" || die "find could not walk ${demo}"
while IFS= read -r rel; do
  [[ -z "${rel}" ]] || fail "${rel} is a link or another file that is not regular, which this check does not read"
done <<<"${odd}"
if repo_is_work_tree; then
  staged="$(git -C "${root}" ls-files -s -- "${demo}")" || die "git could not list ${demo}"
  while IFS= read -r entry; do
    [[ -n "${entry}" ]] || continue
    case "${entry%% *}" in
      100644 | 100755) ;;
      *) fail "${entry#*$'\t'} is mode ${entry%% *} in git, and this check reads only 100644 and 100755" ;;
    esac
  done <<<"${staged}"
fi

under=0
for ((s = 0; s <= item; s++)); do
  src="${srcs[s]}"
  [[ "${src}" == "${demo}/"* ]] || continue
  under=$((under + 1))
  [[ ! -d "${src}" ]] || shape "${src_at[s]}" "src ${src} names a directory; this check reads file patterns"
  hit=0
  for rel in "${files[@]}"; do
    matches "${src}" "${rel}" && { hit=1; break; }
  done
  [[ ${hit} -eq 1 ]] || fail "src ${src} of the demo archive matches no file of ${demo} (Go sources aside)"
done

has_call=0
for rel in "${files[@]}"; do
  hit=0
  [[ "${rel}" != "${call}" ]] || has_call=1
  for ((s = 0; s <= item; s++)); do
    matches "${srcs[s]}" "${rel}" || continue
    hit=1
    if [[ "${rel}" == "${call}" ]]; then
      case "${modes[s]}" in
        0755 | 0o755) ;;
        "") fail "src ${srcs[s]} gives ${call} no mode, and it needs 0755" ;;
        *) fail "src ${srcs[s]} gives ${call} mode ${modes[s]}, not 0755" ;;
      esac
    fi
  done
  [[ ${hit} -eq 1 ]] || fail "${rel} is in the repository and no src of the demo archive matches it"
done

if [[ ${has_call} -eq 0 ]]; then
  fail "${call} is not in the repository"
  where="(none to check)"
elif repo_is_work_tree; then
  where="executable in git"
  staged="$(git -C "${root}" ls-files -s -- "${call}")" || die "git could not list ${call}"
  if [[ -z "${staged}" ]]; then
    fail "${call} is not in git's index"
  elif [[ "${staged%% *}" != 100755 ]]; then
    fail "${call} is mode ${staged%% *} in git, not 100755"
  fi
else
  where="executable on disk, no .git"
  [[ -x "${call}" ]] || fail "${call} is not executable"
fi

[[ ${problems} -eq 0 ]] || die "${problems} problem(s) between ${config}'s demo archive and ${demo}"
printf 'check-demo-files: %d file(s) of %s (Go sources aside) each matched by one of %d src line(s) of the demo archive, %d under the demo each matching a file; call.sh 0755 there and %s\n' \
  "${#files[@]}" "${demo}" "$((item + 1))" "${under}" "${where}"
