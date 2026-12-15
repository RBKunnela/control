#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# The negative control of scripts/check-typescript.sh. It stages the script,
# its pins, the client and the fixture directories in a scratch tree,
# requires the clean staged tree to pass, then plants one thing at a time and
# requires the script to stop where the case says:
#   node      another node version, and no node at all
#   fixtures  a wrong expected digest, a fixture file deleted, a case
#             directory gone, an empty vector file, a wrong notice id in a
#             port suite and a port suite gone
#   runner    a vector no test runs, a skipped test, a port case marked run
#             without its check, and a runner that exits 0 without its
#             verdict as the last line
#   source    a symbolic link, a .js file, a declaration file, node_modules, a
#             dot-name below the top, a dependency in package.json, a package
#             import, an import from elsewhere in the tree and syntax that is
#             not erasable
#   tree      a test that writes into the project
set -euo pipefail

_PROBE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
# shellcheck source=lib/repo-files.sh
. "${_PROBE_DIR}/lib/repo-files.sh"
# shellcheck source=tool-versions.env
. "${_PROBE_DIR}/tool-versions.env"

die() {
  printf 'check-typescript-probe: %s\n' "$*" >&2
  exit 1
}

root="$(repo_root)"
[[ -f "${root}/scripts/check-typescript.sh" && -d "${root}/clients/typescript" ]] ||
  die "the script or the client is missing"
# Every case but the two about node needs the pinned node to get past the
# version check; with another one they would all stop there.
[[ "$(node --version 2>/dev/null)" == "v${NODE_VERSION}" ]] || die "node on PATH is not v${NODE_VERSION}"

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
mkdir "${tmp}/standin" "${tmp}/nonode"
printf '#!/bin/sh\necho v0.0.0\n' >"${tmp}/standin/node"
chmod +x "${tmp}/standin/node"
for tool in dirname env find mktemp rm tail tee tr; do
  ln -s "$(command -v "${tool}")" "${tmp}/nonode/${tool}"
done

# stage: a fresh copy of what the script reads.
stage() {
  rm -rf "${tmp}/tree"
  mkdir -p "${tmp}/tree/scripts" "${tmp}/tree/clients" "${tmp}/tree/testdata"
  cp "${root}/scripts/check-typescript.sh" "${root}/scripts/tool-versions.env" "${tmp}/tree/scripts/"
  cp -R "${root}/scripts/lib" "${tmp}/tree/scripts/lib"
  cp -R "${root}/clients/typescript" "${tmp}/tree/clients/typescript"
  cp -R "${root}/testdata/digest" "${root}/testdata/enforce" "${root}/testdata/formats" "${root}/testdata/ports" \
    "${tmp}/tree/testdata/"
  find "${tmp}/tree/clients/typescript" -mindepth 1 -maxdepth 1 -name '.*' -exec rm -rf {} +
  tree="${tmp}/tree"
  project="${tree}/clients/typescript"
}

# plant <path in the project> [<content>]
plant() {
  mkdir -p "$(dirname "${project}/$1")"
  printf '%b' "${2-}" >"${project}/$1"
}

# edit <file in the tree> <perl substitution>: the substitution must change
# the file, or the case would test nothing.
edit() {
  local before
  before="$(cat "${tree}/$1")"
  perl -0pi -e "$2" "${tree}/$1"
  [[ "$(cat "${tree}/$1")" != "${before}" ]] || die "the edit $2 changed nothing in $1"
}

cases=0
failed=0
# run_staged [<PATH>]: runs the staged script; sets out and rc.
run_staged() {
  rc=0
  out="$(PATH="${1:-${PATH}}" /bin/bash "${tree}/scripts/check-typescript.sh" 2>&1)" || rc=$?
  cases=$((cases + 1))
}

# stops <what the script must say> <name> [<PATH>]: the staged script must
# exit 1 and say it.
stops() {
  run_staged "${3-}"
  if [[ ${rc} -ne 1 ]]; then
    printf 'FAIL %s: wanted exit 1, got %d: %s\n' "$2" "${rc}" "${out: -400}" >&2
    failed=$((failed + 1))
  elif [[ "${out}" != *"$1"* ]]; then
    printf 'FAIL %s: nothing said "%s": %s\n' "$2" "$1" "${out: -400}" >&2
    failed=$((failed + 1))
  else
    printf 'ok   %s\n' "$2"
  fi
}

stage
run_staged
if [[ ${rc} -eq 0 && "${out}" == *"check-typescript: green on node ${NODE_VERSION}"* ]]; then
  printf 'ok   the clean staged tree passes\n'
else
  printf 'FAIL the clean staged tree: exit %d: %s\n' "${rc}" "${out: -400}" >&2
  failed=$((failed + 1))
fi

failing="the tests failed"
silent="the runner's last line is not its verdict"
stray="what would stand in for a source"

stage
stops "node: want v${NODE_VERSION}, have v0.0.0" "another node version" "${tmp}/standin:${PATH}"
stops "node is not on PATH" "no node at all" "${tmp}/nonode"

stage
edit testdata/digest/minimal.json 's/"sha256:423ea583/"sha256:523ea583/'
stops "${failing}" "a wrong expected digest"
stage
rm "${tree}/testdata/enforce/client/block/expect.json"
stops "${failing}" "a case's file deleted"
stage
rm -r "${tree}/testdata/enforce/client/pending"
stops "${failing}" "a case directory gone"
stage
: >"${tree}/testdata/enforce/answers/vectors.jsonl"
stops "${failing}" "an empty vector file"
stage
edit testdata/ports/notifier/cases.json 's/"notice_id": "ntc-501e5ce6/"notice_id": "ntc-601e5ce6/'
stops "${failing}" "a wrong notice id in a port suite"
stage
rm "${tree}/testdata/ports/sensor/cases.json"
stops "${failing}" "a port suite gone"

stage
edit clients/typescript/test/vectors.test.ts 's/for \(const v of all\) \{/for (const v of all) {\n  if (v.id === "admit-execute-plain") continue;/'
stops "${failing}" "a vector no test runs"
stage
# shellcheck disable=SC2016 # a Perl substitution; the backquote is the test's
edit clients/typescript/test/cases.test.ts 's/test\(`case /test.skip(`case /'
stops "${failing}" "a skipped test"
stage
# shellcheck disable=SC2016 # a Perl substitution; $1 is Perl's capture
edit clients/typescript/test/incident.test.ts 's/(\n    runCase\(c, lines\[i\]\);)/\n    if (c.control !== true) { ran.add(id); return; }$1/'
stops "${failing}" "a port case marked run without its check"
stage
printf 'process.stdout.write("all good\\n");\n' >"${project}/test/run.ts"
stops "${silent}" "a runner that exits 0 without its verdict"
stage
printf 'process.stdout.write("run_tests: node 0.0.0: 5 tests, 0 skipped, every required test ran\\n");\n' >"${project}/test/run.ts"
stops "${silent}" "a runner with another node's verdict"

stage
ln -s "${tmp}" "${project}/src/vendor"
stops "${stray}" "a symbolic link"
stage
plant src/json.js 'export {};\n'
stops "./src/json.js" "a .js file beside the sources"
stage
plant src/json.d.ts 'export {};\n'
stops "./src/json.d.ts" "a declaration file"
stage
plant node_modules/x/index.js 'export {};\n'
stops "./node_modules" "a node_modules directory"
stage
plant test/.hidden.ts 'export {};\n'
stops "./test/.hidden.ts" "a dot-name below the top"
stage
printf '{"private": true, "type": "module", "dependencies": {"left-pad": "1.3.0"}}\n' >"${project}/package.json"
stops "package.json may say only" "a dependency in package.json"
stage
plant test/zz.test.ts 'import "left-pad";\n'
stops "the client loads modules from outside it" "a package import"
stage
mkdir -p "${tree}/elsewhere"
printf 'export const x = 1;\n' >"${tree}/elsewhere/x.ts"
plant test/zz.test.ts 'import { x } from "../../../elsewhere/x.ts";\nvoid x;\n'
stops "the client loads modules from outside it" "an import from elsewhere in the tree"
stage
plant test/zz.test.ts 'enum E { A }\nvoid E.A;\n'
stops "${failing}" "syntax that is not erasable"
stage
plant test/zz.test.ts 'import { writeFileSync } from "node:fs";\nwriteFileSync(new URL("../written.txt", import.meta.url), "x");\n'
stops "written into the tree" "a test that writes into the project"

[[ ${failed} -eq 0 ]] || die "${failed} of ${cases} cases did not go as named"
printf 'check-typescript-probe: %d cases, each went as named\n' "${cases}"
