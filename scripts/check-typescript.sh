#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Runs the TypeScript client's tests for make quality: every digest golden,
# number literal, arguments hash and binding of testdata/digest, and every
# client case and answer vector of testdata/enforce, and every case of the
# port suites under testdata/ports the client runs, on the pinned Node.js.
# Node runs the sources by stripping their types, so the client has no
# package, no lockfile and no compiler; the script checks that Node is in
# that mode, which refuses syntax that is not erasable.
#
# node is the node on PATH and must be NODE_VERSION; a missing node fails and
# nothing is skipped. It runs in an emptied environment, from a scratch
# directory, and nothing may be written into the tree.
#
# What is examined is what the commit holds. Nothing in the project may stand
# in for a source or bring code from elsewhere: only package.json, README.md,
# LICENSE and .ts files under src/ and test/, no symbolic link and no
# dot-name below the top; package.json says only that the package is private
# and an ES module; and every import is a node: built-in or a relative .ts
# path. The runner's verdict is its last line. scripts/check-typescript-probe.sh
# plants each.
#
#   scripts/check-typescript.sh
set -euo pipefail

_CHECK_TS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
# shellcheck source=lib/repo-files.sh
. "${_CHECK_TS_DIR}/lib/repo-files.sh"
# shellcheck source=tool-versions.env
. "${_CHECK_TS_DIR}/tool-versions.env"

die() {
  printf 'check-typescript: %s\n' "$*" >&2
  exit 1
}

root="$(repo_root)"
[[ -f "${root}/clients/typescript/package.json" && -f "${root}/clients/typescript/test/run.ts" ]] ||
  die "${root}/clients/typescript holds no package.json and runner"
# The physical path, which is what a resolved module's URL names.
project="$(cd "${root}/clients/typescript" && pwd -P)"
[[ -n "${NODE_VERSION-}" ]] || die "NODE_VERSION is empty or missing in tool-versions.env"

node_bin="$(command -v node)" || die "node is not on PATH; Node.js ${NODE_VERSION} is needed"
have="$("${node_bin}" --version 2>/dev/null)" || die "node --version exited non-zero"
[[ "${have}" == "v${NODE_VERSION}" ]] || die "node: want v${NODE_VERSION}, have ${have}"

# Dot-names at the top are a developer's own files, which nothing reads.
strays="$(cd "${project}" && find . -mindepth 1 -path './.*' -prune -o \( \
  -type l -o -name '.*' -o -name node_modules -o -name '*.d.ts' \
  -o \( -type d ! -path ./src ! -path ./test \) \
  -o \( -type f ! -path ./package.json ! -path ./README.md ! -path ./LICENSE \
  ! -path './src/*.ts' ! -path './test/*.ts' \) \
  \) -print)" || die "listing ${project} failed"
[[ -z "${strays}" ]] ||
  die "clients/typescript holds what would stand in for a source or bring code from elsewhere; remove: ${strays//$'\n'/ }"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
# Whatever under the project or the fixtures is newer than this at the end
# was written by a check.
: >"${work}/before"

clean=(env -i)
for v in HOME PATH TMPDIR USER LOGNAME; do
  if [[ -n "${!v+x}" ]]; then
    clean+=("${v}=${!v}")
  fi
done

mode="$(cd "${work}" && "${clean[@]}" "${node_bin}" -p 'process.features.typescript')" ||
  die "node could not report how it runs TypeScript"
[[ "${mode}" == strip ]] || die "node runs TypeScript as ${mode}, not by stripping types"

package="$(cd "${work}" && "${clean[@]}" "${node_bin}" -p \
  'const p = require(process.argv[1]); Object.keys(p).sort().join() === "private,type" && p.private === true && p.type === "module"' \
  "${project}/package.json")" || die "package.json does not read as JSON"
[[ "${package}" == true ]] || die "package.json may say only \"private\": true and \"type\": \"module\""

# Every module the run loads must resolve to a node: built-in or a .ts file
# of the project: no package, and nothing from elsewhere in the tree. The
# hook sees each resolution, static, dynamic or required, in every process
# the runner starts, since they inherit NODE_OPTIONS.
refusals="${work}/refusals"
: >"${refusals}"
cat >"${work}/hooks.mjs" <<'HOOKS'
import { appendFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";
const base = pathToFileURL(`${process.env.CHECK_TS_PROJECT}/`).href;
registerHooks({
  resolve(specifier, context, nextResolve) {
    const refuse = () => {
      appendFileSync(process.env.CHECK_TS_REFUSALS, `${specifier} from ${context.parentURL}\n`);
      throw new Error(`check-typescript: ${specifier} resolves outside the project`);
    };
    // A package name is refused before it is looked for, found or not.
    if (!/^(node:|\.\.?\/|\/|file:)/.test(specifier)) {
      refuse();
    }
    const r = nextResolve(specifier, context);
    if (r.url.startsWith("node:") || (r.url.startsWith(base) && r.url.endsWith(".ts")) || r.url === import.meta.url) {
      return r;
    }
    return refuse();
  },
});
HOOKS
clean+=("NODE_OPTIONS=--import=${work}/hooks.mjs" "CHECK_TS_PROJECT=${project}" "CHECK_TS_REFUSALS=${refusals}")

log="${work}/tests.log"
rc=0
(cd "${work}" && "${clean[@]}" "${node_bin}" "${project}/test/run.ts" --testdata "${root}/testdata") 2>&1 |
  tee "${log}" || rc=$?
[[ ! -s "${refusals}" ]] || die "the client loads modules from outside it: $(tr '\n' ' ' <"${refusals}")"
[[ ${rc} -eq 0 ]] || die "the tests failed"
# An exit status of 0 is what a run that left early also has; the verdict is
# the runner's last line.
last="$(tail -n 1 "${log}")"
verdict="^run_tests: node ${NODE_VERSION//./\\.}: [1-9][0-9]* tests, 0 skipped, every required test ran\$"
[[ "${last}" =~ ${verdict} ]] || die "the runner's last line is not its verdict: ${last}"

written="$(cd "${root}" && find clients/typescript testdata/digest testdata/enforce testdata/ports -newer "${work}/before" -print)" ||
  die "listing the project failed"
[[ -z "${written}" ]] || die "something was written into the tree during the checks: ${written//$'\n'/ }"

printf 'check-typescript: green on node %s\n' "${NODE_VERSION}"
