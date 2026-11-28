#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# The negative control of scripts/check-demo-files.sh. It stages the script,
# scripts/lib, .goreleaser.yaml and the demo's files in a tree with no .git,
# plants one thing per case in a fresh copy, and each case must pass or be
# refused as named and say why. The cases below are grouped by what they
# plant: demo files and srcs, call.sh's mode, the demo archive's identity and
# format, the bytes and line shapes of the file, its info entries and the demo's
# paths. Each refusal asserts its message, not only the exit status.
set -euo pipefail
# The cases plant bytes outside ASCII, which the probe's own tools read as
# bytes; the check itself runs under the caller's locale, as make runs it.
caller_lc_all="${LC_ALL-}"
caller_lc_set="${LC_ALL+set}"
export LC_ALL=C

_PROBE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
# shellcheck source=lib/repo-files.sh
. "${_PROBE_DIR}/lib/repo-files.sh"
# shellcheck source=lib/demo-archive.sh
. "${_PROBE_DIR}/lib/demo-archive.sh"
# shellcheck source=lib/probe-config.sh
. "${_PROBE_DIR}/lib/probe-config.sh"

die() {
  printf 'check-demo-files-probe: %s\n' "$*" >&2
  exit 1
}

root="$(repo_root)"
command -v git >/dev/null 2>&1 || die "git is not on PATH, so the probe cannot run its git case"
demo=examples/vulnerable-mcp-agent
prefix="$(demo_archive_prefix)"
for file in scripts/check-demo-files.sh scripts/lib/repo-files.sh scripts/lib/demo-archive.sh scripts/lib/line-shapes.sh .goreleaser.yaml; do
  [[ -f "${root}/${file}" ]] || die "${file} is missing"
done

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

# The caller's git configuration and a hook's environment could point git at
# another repository or change what it lists.
while IFS= read -r name; do
  unset "${name}"
done < <(git rev-parse --local-env-vars)
unset GIT_TEMPLATE_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

pristine="${tmp}/pristine"
mkdir -p "${pristine}/scripts/lib"
cp "${root}/scripts/check-demo-files.sh" "${pristine}/scripts/"
cp "${root}/scripts/lib/"{repo-files,demo-archive,line-shapes}.sh "${pristine}/scripts/lib/"
cp "${root}/.goreleaser.yaml" "${pristine}/"
listed="$(repo_files "${demo}/*")" || die "repo_files could not list ${demo}"
others=0
while IFS= read -r rel; do
  [[ -n "${rel}" ]] || continue
  mkdir -p "${pristine}/$(dirname "${rel}")"
  cp "${root}/${rel}" "${pristine}/${rel}"
  [[ "${rel}" == *.go ]] || others=$((others + 1))
done <<<"${listed}"
# Listed first: in a gate-commit.sh export the root's files are the commit's
# list, while the staged copies below must be walked as trees with no .git.
unset REPO_FILES_LIST REPO_FILES_LIST_ROOT
[[ ${others} -gt 0 ]] || die "found no file of ${demo} but Go sources to stage"
[[ -f "${pristine}/${demo}/call.sh" ]] || die "${demo}/call.sh is not in the repository"
chmod 0755 "${pristine}/${demo}/call.sh"
if git -C "${pristine}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  die "the staging directory ${tmp} lies inside a git work tree, so the copy would not be read as a tree with no .git"
fi

case_dir="${tmp}/case"
config="${case_dir}/.goreleaser.yaml"
fresh() {
  rm -rf "${case_dir}"
  cp -Rp "${pristine}" "${case_dir}"
}

cases=0
# check <name> <pass|fail> <text the output must hold>
check() {
  local name="$1" want="$2" text="$3" rc=0 out
  if [[ -n "${caller_lc_set}" ]]; then
    out="$(LC_ALL="${caller_lc_all}" bash "${case_dir}/scripts/check-demo-files.sh" 2>&1)" || rc=$?
  else
    out="$(env -u LC_ALL bash "${case_dir}/scripts/check-demo-files.sh" 2>&1)" || rc=$?
  fi
  if [[ "${want}" == pass && ${rc} -ne 0 ]]; then
    die "${name}: refused (exit ${rc}), want a pass:"$'\n'"${out}"
  fi
  if [[ "${want}" == fail && ${rc} -eq 0 ]]; then
    die "${name}: passed, want a refusal:"$'\n'"${out}"
  fi
  [[ "${out}" == *"${text}"* ]] || die "${name}: the output does not say \"${text}\":"$'\n'"${out}"
  cases=$((cases + 1))
}

fresh
check "the repository's own" pass \
  "check-demo-files: ${others} file(s) of ${demo} (Go sources aside) each matched by one of"
check "the repository's own, no .git" pass "call.sh 0755 there and executable on disk, no .git"

fresh
git -C "${case_dir}" init -q --template=
git -C "${case_dir}" add -- scripts .goreleaser.yaml examples
check "the repository's own, in git" pass "call.sh 0755 there and executable in git"
git -C "${case_dir}" update-index --chmod=-x -- "${demo}/call.sh"
[[ -x "${case_dir}/${demo}/call.sh" ]] || die "call.sh lost its mode on disk; the git case would not be git's alone"
check "call.sh at 100644 in git" fail "${demo}/call.sh is mode 100644 in git, not 100755"

fresh
printf 'package main\n' >"${case_dir}/${demo}/extra.go"
check "a Go source with no src" pass "${others} file(s) of ${demo}"

fresh
printf 'notes\n' >"${case_dir}/${demo}/notes.txt"
check "a demo file no src matches" fail \
  "${demo}/notes.txt is in the repository and no src of the demo archive matches it"

fresh
drop "${demo}/scenarios/*.json"
drop "${demo}/attempts/*.json"
add "${demo}/*/*.json" 0644
check "a * for the directory" pass "${others} file(s) of ${demo}"

fresh
drop "${demo}/policy.json"
drop "${demo}/scenarios/*.json"
drop "${demo}/attempts/*.json"
add "${demo}/*.json" 0644
check "a * that would cross a /" fail \
  "${demo}/attempts/manifest.json is in the repository and no src of the demo archive matches it"

fresh
add "${demo}/missing.txt" 0644
check "a src that matches nothing" fail \
  "src ${demo}/missing.txt of the demo archive matches no file of ${demo} (Go sources aside)"

fresh
add "${demo}/*.go" 0644
check "a src that matches only Go sources" fail \
  "src ${demo}/*.go of the demo archive matches no file of ${demo} (Go sources aside)"

fresh
in_demo '        info: {owner: root, group: root, mode: 0755, mtime: "{{ .CommitDate }}"}' \
  '        info: {owner: root, group: root, mode: 0644, mtime: "{{ .CommitDate }}"}'
check "call.sh at 0644 in the configuration" fail "src ${demo}/call.sh gives ${demo}/call.sh mode 0644, not 0755"

fresh
in_demo '        info: {owner: root, group: root, mode: 0755, mtime: "{{ .CommitDate }}"}' ''
check "call.sh with no mode" fail "src ${demo}/call.sh gives ${demo}/call.sh no mode, and it needs 0755"

fresh
add "${demo}/*.sh" 0644
check "call.sh matched again at 0644" fail "src ${demo}/*.sh gives ${demo}/call.sh mode 0644, not 0755"

fresh
chmod 0644 "${case_dir}/${demo}/call.sh"
check "call.sh not executable on disk" fail "${demo}/call.sh is not executable"

fresh
replace "  - id: demo" "  - id: demos"
check "the demo archive with id demos" fail \
  "the archive whose name_template starts with ${prefix} has id demos, not demo"

fresh
replace "  - id: default" "  - id: demo"
check "two archives with id demo" fail "a second archive has id demo"

fresh
in_demo "    files:" "    filez:"
check "a demo archive with no files:" fail "the archive with id demo in .goreleaser.yaml has no files:"

fresh
# shellcheck disable=SC2016 # the program's $0 is awk's
edit '$0 == "  - id: demo" { seen = 1 }
  seen && $0 == "    files:" { print; drop = 1; done = 1; next }
  drop && /^      / { next } { drop = 0; print }'
check "a demo archive with no src" fail "the demo archive's files: in .goreleaser.yaml lists no src"

fresh
replace "      - src: ${demo}/README.md" "      - ${demo}/README.md"
check "a files: entry that is a bare string" fail \
  "continues the value of line $(line_of "      - ${demo}/README.md")"

fresh
replace "      - src: ${demo}/demo.yaml" "      - src: ${demo}/demo.yaml
        dst: elsewhere/demo.yaml"
check "a files: entry with a dst" fail "holds dst:, which this check does not read"

fresh
# shellcheck disable=SC2016 # the program's $0 is awk's
edit '$0 == "  - id: demo" { seen = 1 }
  seen && $0 == "    files:" { print "    files: [LICENSE]"; drop = 1; done = 1; next }
  drop && /^      / { next } { drop = 0; print }'
check "a flow list for files:" fail "the demo archive's files: holds \"[LICENSE]\" on its own line, not a block list"

fresh
replace "      - src: ${demo}/scenarios/*.json" "      - src: ${demo}/**/*.json"
check "a src with **" fail "src ${demo}/**/*.json uses a pattern this check does not read"

# Each matches a demo file in bash's [[ == ]] and none in goreleaser's glob.
for pattern in "scenarios/[^x]*.json" "*.@(md|yaml)" "[[:alpha:]]*.json"; do
  fresh
  add "\"${demo}/${pattern}\"" 0644
  check "a src with ${pattern}" fail "src ${demo}/${pattern} holds"
done

fresh
replace "      - src: ${demo}/scenarios/*.json" "      - src: ${demo}/scenarios?*.json"
check "a ? that would cross a /" fail \
  "${demo}/scenarios/allow.json is in the repository and no src of the demo archive matches it"

fresh
in_demo "    formats: [tar.gz]" "    formats: [binary]"
check "a demo archive of format binary" fail \
  "the demo archive's formats: is \"[binary]\"; this check accepts only [tar.gz]"

fresh
in_demo "    formats: [tar.gz]" "    formats: [tar.gz]
    format_overrides:
      - goos: windows
        formats: [binary]"
check "a demo archive with a format override" fail \
  "the demo archive holds format_overrides:, which this check does not read; it accepts only formats: [tar.gz]"

for earlier in .config/goreleaser.yml .config/goreleaser.yaml .goreleaser.yml; do
  fresh
  mkdir -p "$(dirname "${case_dir}/${earlier}")"
  cp "${config}" "${case_dir}/${earlier}"
  check "${earlier} beside the configuration" fail "${earlier} exists, and goreleaser reads it before .goreleaser.yaml"
done

fresh
rm "${config}"
check "no configuration" fail ".goreleaser.yaml is missing"

fresh
rm -rf "${case_dir:?}/${demo}"
check "no demo file" fail "found no file of ${demo} to look for"

# line_of <text>: the number of the staged configuration's first line holding it.

# decoy <id> <name>: the repository's demo archive under that id and name,
# with a src for notes.txt, which each case plants and leaves out of the real.
decoy() {
  # shellcheck disable=SC2016 # the program's $0 is awk's
  awk '$0 == "  - id: demo" { on = 1 } on && !/^(  - id: demo|    |$)/ { on = 0 } on { print }' \
    "${pristine}/.goreleaser.yaml" |
    awk -v id="$1" -v name="$2" '
      $0 == "  - id: demo" { $0 = "  - id: " id }
      /^    name_template: / { $0 = "    name_template: \"" name "_{{ .Version }}_{{ .Os }}_{{ .Arch }}\"" }
      { print }'
  printf '      - src: %s/notes.txt\n' "${demo}"
  printf 'notes\n' >"${case_dir}/${demo}/notes.txt"
}

# The whole file is read first for what would make YAML see other lines.
fresh
in_demo "    formats: [tar.gz]" $'    # the archive format\r    formats: [binary]'
check "a CR inside a comment line" fail \
  ".goreleaser.yaml:$(line_of $'\r'): holds byte 0x0d, outside printable ASCII and LF"

# split <separator> <name> <hex>: a second archive after the separator.
split() {
  fresh
  local extra="  - id: extra$1    ids: [extra]$1"
  extra+="    name_template: \"extra_{{ .Version }}_{{ .Os }}_{{ .Arch }}\""
  in_demo "    wrap_in_directory: true" "    wrap_in_directory: true$1${extra}"
  check "$2 between the demo archive's keys" fail "holds byte 0x$3, outside printable ASCII and LF"
}
split $'\r' "a CR" 0d
split $'\xe2\x80\xa8' "a line separator" e2

fresh
printf '# a\0b\n' >>"${config}"
check "a NUL byte" fail ".goreleaser.yaml holds a NUL byte"

fresh
replace "archives:" $'---\narchives:'
check "a document marker" fail ".goreleaser.yaml:$(line_of '---'): the top-level line \"---\" is not a lowercase key, which is all this check reads there"

fresh
printf '...\n' >>"${config}"
check "a document end" fail "the top-level line \"...\" is not a lowercase key, which is all this check reads there"

fresh
replace "version: 2" $'%YAML 1.2\nversion: 2'
check "a directive" fail "the top-level line \"%YAML 1.2\" is not a lowercase key, which is all this check reads there"

fresh
replace "archives:" '"archives":'
printf -- '---\narchives:\n%s\n' "$(decoy demo "${prefix%_}")" >>"${config}"
check "the archives under a quoted key" fail "the top-level line \"\"archives\":\" is not a lowercase key"

fresh
in_demo '    formats: [tar.gz]' '    formats: ["bin\x61ry"]'
check "an escape in a double-quoted value" fail \
  "\"    formats: [\"bin\\x61ry\"]\" holds a double-quoted value that does not close or holds an escape"

fresh
printf 'notes\n' >"${case_dir}/${demo}/notes.txt"
in_demo '        info: {owner: root, group: root, mode: 0644, mtime: "{{ .CommitDate }}"}' "        info:
          mode: 0644
          owner: \"root
      - src: ${demo}/notes.txt
        # \""
check "a double quote left open over a src" fail \
  ".goreleaser.yaml:$(line_of 'owner: "root'): \"          owner: \"root\" holds a double-quoted value that does not close or holds an escape"

fresh
replace "archives:" "snapshot:
  version_template: '{{ .Version }}-next
archives:
$(decoy demo "${prefix%_}")
'
\"archives\":"
check "a single quote left open over a decoy" fail \
  "\"  version_template: '{{ .Version }}-next\" holds a single quote, which this check does not read"

# A single quote opens no value: it is read only in a comment or double quotes.
# demo_builds_info <line>: the demo archive's builds_info block made one line.
demo_builds_info() {
  # shellcheck disable=SC2016 # the program's $0 is awk's
  edit '$0 == "  - id: demo" { seen = 1 }
    seen && !done && $0 == "    builds_info:" { print ENVIRON["NEW"]; skip = 1; done = 1; next }
    skip && /^      / { next } { skip = 0; print }' NEW="$1"
}
fresh
printf 'notes\n' >"${case_dir}/${demo}/notes.txt"
demo_builds_info "    builds_info: {owner: r'o, group: 'root"
replace "kos:" "      - src: ${demo}/notes.txt
        info: {mode: 0644}
    # ', mtime: \"{{ .CommitDate }}\"}
kos:"
check "a quote inside a flow word, then one left open over a src" fail \
  "\"    builds_info: {owner: r'o, group: 'root\" holds a flow mapping, which this check reads only as an info"

# env_case <value>: the first build's env, closed by a comment after the archives.
env_case() {
  fresh
  # shellcheck disable=SC2016 # the program's $0 is awk's
  edit '!done && $0 == "    env: [CGO_ENABLED=0]" { print ENVIRON["NEW"]; done = 1; next } { print }' \
    NEW="    env: $1"
  replace "kos:" "    # ']
kos:"
}
env_case "[CGO_ENABLED=0, X'Y=1, 'Z"
check "a quote inside a flow word, then one left open over the archives" fail \
  "\"    env: [CGO_ENABLED=0, X'Y=1, 'Z\" holds a single quote, which this check does not read"
env_case "[CGO_ENABLED=0, &a 'Z"
check "a quote left open after an anchor" fail "\"    env: [CGO_ENABLED=0, &a 'Z\" holds a single quote, which this check does not read"
env_case "[CGO_ENABLED=0 - 'Y, 'Z"
check "a dash inside a flow word" fail "\"    env: [CGO_ENABLED=0 - 'Y, 'Z\" holds a single quote, which this check does not read"
env_case "[CGO_ENABLED:'0']"
check "a quote right after a colon" fail \
  "\"    env: [CGO_ENABLED:'0']\" holds a single quote, which this check does not read"

fresh
printf "header: It's\n" >>"${config}"
check "a quote inside a plain word" fail "\"header: It's\" holds a single quote, which this check does not read"

# The first name_template is the default archive's.
default_name="$(grep -m1 '^    name_template: ' "${pristine}/.goreleaser.yaml")" ||
  die "the configuration has no name_template"
demo_name="    name_template: \"${prefix}{{ .Version }}_{{ .Os }}_{{ .Arch }}\""

# after_demo <line>: a line after the demo archive's last.
after_demo() {
  # shellcheck disable=SC2016 # the program's $0 is awk's
  edit '$0 == "  - id: demo" { seen = 1 }
    seen && !done && $0 == "" { print ENVIRON["NEW"]; done = 1 } { print }' NEW="$1"
}
single="holds a single quote, which this check does not read"
wrap='    wrap_in_directory: true'
fresh
demo_builds_info "    builds_info: {?'"
after_demo "    meta: false'}"
check "a quote after a flow key indicator (N1)" fail "\"    builds_info: {?'\" holds a flow mapping, which this check reads only as an info"
fresh
in_demo "      owner: root" "      owner: 'root'' #"
after_demo "      # end'"
check "a doubled quote inside single quotes (N2)" fail "\"      owner: 'root'' #\" ${single}"
fresh
demo_builds_info "    builds_info: {owner: !t,'x 'root"
after_demo "      # end'}"
check "a tag holding a comma and a quote (N3)" fail "\"    builds_info: {owner: !t,'x 'root\" holds a flow mapping, which this check reads only as an info"
fresh
replace "  - id: demo" "  - id: demo
      tgz"
check "a plain id continued on the next line (N4)" fail "\"      tgz\" continues the value of line"
for more in "- tgz" "- - x"; do
  fresh
  replace "  - id: demo" "  - id: demo
      ${more}"
  check "a deeper ${more} after a plain id" fail "\"      ${more}\" continues the value of line $(line_of '  - id: demo')"
done
fresh
replace "${wrap}" "${wrap}
      extra: x"
check "a deeper key under a key with a value" fail "\"      extra: x\" continues the value of line"
fresh
replace "  - id: demo" "  - id: demo
     - tgz"
check "a - VALUE one column past the id's key" fail "\"     - tgz\" continues the value of line $(line_of '  - id: demo')"
fresh
in_demo "    formats: [tar.gz]" "    formats:
      - tar.gz
       - zip"
check "a list item continued one column past its dash" fail "\"       - zip\" continues the value of line $(line_of '      - tar.gz')"
fresh
printf '%s\n' "header: x # it's here" 'footer: "it'"'"'s here"' >>"${config}"
check "a single quote in a comment and in a double-quoted value" pass "${others} file(s) of ${demo}"
fresh
printf '  draft: true # do not publish it\n' >>"${config}"
replace "${demo_name}" "${demo_name} # the demo archive"
in_demo '      mtime: "{{ .CommitDate }}"' '      mtime: "{{ .CommitDate }}" # the commit time'
check "double-quoted values with a trailing comment" pass "${others} file(s) of ${demo}"

# Each line shape the check does not read, refused by name.
# refused <name> <line> <replacement> <message>
refused() {
  fresh
  replace "$2" "$3"
  check "$1" fail "$4"
}
not_shape="is not KEY:, KEY: VALUE, - KEY:, - KEY: VALUE or - VALUE"
indicator="starts with an indicator this check does not read"
refused "a ? key" "${wrap}" "    ? wrap_in_directory" "\"    ? wrap_in_directory\" ${not_shape}"
refused "a merge key" "${wrap}" "    <<: *base" "\"    <<: *base\" ${not_shape}"
refused "a quoted key" "${wrap}" '    "wrap_in_directory": true' "\"    \"wrap_in_directory\": true\" ${not_shape}"
refused "a block scalar" "${wrap}" "    wrap_in_directory: |" "the plain value \"|\" ${indicator}"
platforms='    platforms: [linux/amd64, linux/arm64]'
refused "a nested sequence" "${platforms}" "    platforms:
      - - linux/amd64" "the plain value \"- linux/amd64\" ${indicator}"
for value in "!!bool true" "&on true" "*on"; do
  refused "a value starting with ${value:0:1}" "${wrap}" "    wrap_in_directory: ${value}" \
    "the plain value \"${value}\" ${indicator}"
done
refused "a plain value with a double quote" "${wrap}" '    wrap_in_directory: tr"ue' \
  "the plain value \"tr\"ue\" holds one of"
refused "a plain value with a #" "${wrap}" "    wrap_in_directory: true#x" "the plain value \"true#x\" holds one of"
refused "a plain value with ': '" "${wrap}" "    wrap_in_directory: true: x" \
  "the plain value \"true: x\" holds \": \" or ends with \":\""
refused "a plain value ending with :" "${wrap}" "    wrap_in_directory: true:" \
  "the plain value \"true:\" holds \": \" or ends with \":\""
refused "a flow mapping" "${wrap}" "    builds_info: {owner: root, group: root}" \
  "\"    builds_info: {owner: root, group: root}\" holds a flow mapping, which this check reads only as an info"
refused "a flow sequence over two lines" "${platforms}" "    platforms: [linux/amd64,
      linux/arm64]" "\"    platforms: [linux/amd64,\" holds a flow collection that does not close on its line"
refused "an empty flow item" "${platforms}" "    platforms: [linux/amd64, ]" \
  "\"    platforms: [linux/amd64, ]\" holds an empty value"
refused "text after a double-quoted value" "${demo_name}" "${demo_name} x" \
  "\"${demo_name} x\" holds \" x\" after its value"

# The demo archive is found by its name, as the built archive is.
fresh
replace "  - id: demo" "  - id: demo-tgz"
replace "kos:" "$(decoy demo demo-notes)

kos:"
check "a decoy archive with id demo" fail "the archive whose name_template starts with ${prefix} has id demo-tgz, not demo"

fresh
replace "${demo_name}" "    name_template: \"${prefix%_}s_{{ .Version }}_{{ .Os }}_{{ .Arch }}\""
want=".goreleaser.yaml has no archive whose name_template starts with ${prefix};"
check "no archive named as the demo" fail "${want} found archive id(s): default demo"

fresh
replace "${default_name}" "${demo_name}"
check "two archives named as the demo" fail "a second archive's name_template starts with ${prefix}"

fresh
replace "${default_name}" "    name_template: \"${prefix}{{ .Version }} #{{ .Os }}-{{ .Arch }}\""
check "a second demo name holding a # inside its quotes" fail "a second archive's name_template starts with ${prefix}"

fresh
replace "${default_name}" '    name_template: "{{ .ProjectName }}-demo_{{ .Version }}_{{ .Os }}_{{ .Arch }}"'
check "a name_template that starts with a template" fail \
  "could expand to a name that starts with ${prefix}; this check reads only a literal start"

fresh
replace "${default_name}" ''
check "an archive with no name_template" fail \
  "archive default has no name_template; this check does not read goreleaser's default"

fresh
replace "${demo_name}" "${demo_name}
${demo_name}"
check "a second name_template" fail "an archive has a second name_template"

fresh
in_demo "    formats: [tar.gz]" ''
check "a demo archive with no formats:" fail "the demo archive in .goreleaser.yaml has no formats: [tar.gz]"

fresh
in_demo "    formats: [tar.gz]" "    format: tar.gz"
check "a demo archive with format:" fail \
  "the demo archive holds format:, which this check does not read; it accepts only formats: [tar.gz]"

# An info is read only as plain words, and mtime as one quoted string too.
call_info='        info: {owner: root, group: root, mode: 0755, mtime: "{{ .CommitDate }}"}'
fresh
in_demo "${call_info}" '        info: {owner: "root, mode: 0755,", group: root, "mode": 0644, mtime: "{{ .CommitDate }}"}'
check "a mode inside a quoted owner" fail "holds an entry that is not KEY: VALUE"

fresh
in_demo "${call_info}" '        info: {owner: "root", group: root, mode: 0755, mtime: "{{ .CommitDate }}"}'
check "a double-quoted owner" fail "an info's owner is \"root\", and this check reads only a plain word there"

fresh
in_demo "${call_info}" '        info: {owner: root, group: root, "mode": 0755, mtime: "{{ .CommitDate }}"}'
check "a quoted info key" fail "holds an entry that is not KEY: VALUE"

fresh
in_demo "${call_info}" '        info: {owner: root, group: root, mode: 0755, mode: 0644, mtime: "{{ .CommitDate }}"}'
check "a second mode" fail "an info holds a second mode"

fresh
in_demo "${call_info}" "        info: {owner: root, group: root, mode: 0755, mtime: '{{ .CommitDate }}'}"
check "a single-quoted mtime" fail "holds a single quote, which this check does not read"

fresh
in_demo "${call_info}" '        info: {owner: root, group: root, mode: 0755, size: 1}'
check "an info key the check does not read" fail "an info holds size:, which this check does not read"

# A demo path is read only as these bytes, and only as a regular file.
fresh
printf 'x\n' >"${case_dir}/${demo}/"$'\xc3\xbc'.txt
add "${demo}/??.txt" 0644
check "a demo path with a byte outside ASCII" fail \
  "the path ${demo}/"$'\xc3\xbc'".txt holds a byte outside [A-Za-z0-9._/-], which this check does not read"

fresh
ln -s ../policy.json "${case_dir}/${demo}/scenarios/shared.json"
check "a link in the demo" fail \
  "${demo}/scenarios/shared.json is a link or another file that is not regular, which this check does not read"
git -C "${case_dir}" init -q --template=
git -C "${case_dir}" add -- scripts .goreleaser.yaml examples
check "a link in the demo, in git" fail \
  "${demo}/scenarios/shared.json is mode 120000 in git, and this check reads only 100644 and 100755"

printf 'check-demo-files-probe: %d case(s), each passed or refused as named\n' "${cases}"
