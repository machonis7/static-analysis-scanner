#!/usr/bin/env bash
# End-to-end test of the scanner image: builds a throw-away git repository with a "legacy"
# commit on main and a "pull request" commit, runs the image and checks the gate result.
# Usage: tests/e2e/run.sh <image>
set -euo pipefail

IMAGE="${1:?usage: run.sh <image>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
FAILURES=0

check() {
  local description="$1"; shift
  if "$@"; then
    echo "  ok   ${description}"
  else
    echo "  FAIL ${description}"
    FAILURES=$((FAILURES + 1))
  fi
}

has_rule() {  # has_rule <report> <ruleId> [uri]
  jq -e --arg r "$2" --arg u "${3:-}" \
    '[.runs[].results[] | select(.ruleId == $r) | select($u == "" or .locations[0].physicalLocation.artifactLocation.uri == $u)] | length > 0' \
    "${WORK}/repo/sarif-reports/$1.sarif" >/dev/null 2>&1
}

lacks_uri() {  # lacks_uri <report> <uri>
  ! jq -e --arg u "$2" '[.runs[].results[] | select(.locations[0].physicalLocation.artifactLocation.uri == $u)] | length > 0' \
    "${WORK}/repo/sarif-reports/$1.sarif" >/dev/null 2>&1
}

USER_ARGS=(--user "$(id -u):$(id -g)")
run_scanner() {
  docker run --rm "${USER_ARGS[@]}" \
    -e BASE_REF=main -e GITHUB_WORKSPACE=/workspace \
    -v "${WORK}/repo:/workspace" -w /workspace "${IMAGE}" > "${WORK}/scan.log" 2>&1
}

git_commit() {
  git -C "${WORK}/repo" add -A
  git -C "${WORK}/repo" -c user.name=e2e -c user.email=e2e@example.com commit -q -m "$1"
}

mkdir -p "${WORK}/repo"
git -C "${WORK}/repo" init -q -b main
cp -R "${HERE}/base/." "${WORK}/repo/"
git_commit "legacy baseline"
git -C "${WORK}/repo" update-ref refs/remotes/origin/main HEAD

echo "Scenario 1: pull request with new defects"
git -C "${WORK}/repo" checkout -q -b feature
cp -R "${HERE}/pr/." "${WORK}/repo/"
git_commit "feature with defects"
set +e; run_scanner; rc=$?; set -e
check "gate fails (exit 1)" test "${rc}" -eq 1
check "clang-tidy: null dereference" has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp
check "cppcheck: null pointer" has_rule cppcheck nullPointer src/main.cpp
check "opengrep: C++ command injection taint" has_rule opengrep c-taint-command-injection src/main.cpp
check "opengrep: Python command injection taint" has_rule opengrep py-taint-command-injection app/api.py
check "bandit: shell=True" has_rule bandit B602 app/api.py
check "shellcheck: ls iteration" has_rule shellcheck SC2045 scripts/deploy.sh
check "gitleaks: password literal" has_rule gitleaks hardcoded-password app/api.py
check "legacy C++ leak not reported" lacks_uri clang-tidy src/legacy.cpp
check "legacy C++ leak not reported (cppcheck)" lacks_uri cppcheck src/legacy.cpp
check "legacy Python file not reported" lacks_uri bandit app/legacy.py
check "summary written" test -s "${WORK}/repo/sarif-reports/summary.md"
check "reports owned by caller" test "$(stat -c %u "${WORK}/repo/sarif-reports/summary.md")" -eq "$(id -u)"

echo "Scenario 2: clean change in a legacy file"
git -C "${WORK}/repo" checkout -q main
git -C "${WORK}/repo" checkout -q -b clean
rm -rf "${WORK}/repo/sarif-reports"
cp "${HERE}/pr/src/legacy.cpp" "${WORK}/repo/src/legacy.cpp"
git_commit "clean change"
set +e; run_scanner; rc=$?; set -e
check "gate passes (exit 0)" test "${rc}" -eq 0

echo "Scenario 3: default user (no --user flag) drops root to the workspace owner"
rm -rf "${WORK}/repo/sarif-reports"
USER_ARGS=()
set +e; run_scanner; rc=$?; set -e
check "gate passes (exit 0)" test "${rc}" -eq 0
check "reports owned by workspace owner" test "$(stat -c %u "${WORK}/repo/sarif-reports/summary.md")" -eq "$(id -u)"
check "analysis did not run as root" bash -c "! grep -q 'running the analysis as root' '${WORK}/scan.log'"
check "caller uid $(id -u) has no /etc/passwd entry in the image (HOME/git work without it)" \
  bash -c "! docker run --rm --entrypoint getent '${IMAGE}' passwd $(id -u) >/dev/null"

echo "Scenario 4: extension points (pip, npm) are available"
check "pip available" docker run --rm --entrypoint /opt/scanner-venv/bin/pip "${IMAGE}" --version
check "npm available" docker run --rm --entrypoint /opt/node/bin/npm "${IMAGE}" --version

echo "Scenario 5: a pull request cannot weaken its own gate via .scanner.env"
git -C "${WORK}/repo" checkout -q feature
git -C "${WORK}/repo" checkout -q -b weaken
rm -rf "${WORK}/repo/sarif-reports"
echo "GATE_LEVELS=none" > "${WORK}/repo/.scanner.env"
git_commit "try to disable the gate"
USER_ARGS=(--user "$(id -u):$(id -g)")
set +e; run_scanner; rc=$?; set -e
check "gate still fails (exit 1)" test "${rc}" -eq 1
check "change announced as effective after merge" grep -q "takes effect after merge" "${WORK}/scan.log"

echo "Scenario 6: .scanner.env from the target branch is applied"
git -C "${WORK}/repo" checkout -q main
rm -rf "${WORK}/repo/sarif-reports"
printf '# Repository settings\nGATE_LEVELS="none"\n' > "${WORK}/repo/.scanner.env"
git_commit "report-only mode"
git -C "${WORK}/repo" update-ref refs/remotes/origin/main HEAD
git -C "${WORK}/repo" checkout -q feature
git -C "${WORK}/repo" -c user.name=e2e -c user.email=e2e@example.com rebase -q main
set +e; run_scanner; rc=$?; set -e
check "gate passes in report-only mode (exit 0)" test "${rc}" -eq 0
check "findings still reported" has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp
check "config source shown" grep -q "Configuration: origin/main:.scanner.env" "${WORK}/scan.log"

echo "Scenario 7: compile_commands.json from the project's own configure step (docs/USAGE.md)"
git -C "${WORK}/repo" checkout -q -B real-build feature
rm -rf "${WORK}/repo/sarif-reports" "${WORK}/repo/.scanner.env"
cmake -S "${WORK}/repo" -B "${WORK}/repo/build" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON > "${WORK}/cmake.log" 2>&1
set +e
docker run --rm -v "${WORK}/repo:${WORK}/repo" -w "${WORK}/repo" -e GITHUB_WORKSPACE="${WORK}/repo" \
  -e BASE_REF=main -e GATE_LEVELS=error,warning -e COMPILE_COMMANDS_DIR=build "${IMAGE}" > "${WORK}/scan.log" 2>&1
rc=$?
set -e
check "gate fails (exit 1)" test "${rc}" -eq 1
check "project compile_commands.json used" grep -q "compile_commands.json: build" "${WORK}/scan.log"
check "clang-tidy finding with project database" has_rule clang-tidy clang-analyzer-core.NullDereference src/main.cpp

if [[ ${FAILURES} -ne 0 ]]; then
  echo "${FAILURES} check(s) failed. Scanner output:"
  cat "${WORK}/scan.log"
  exit 1
fi
echo "All end-to-end checks passed."
