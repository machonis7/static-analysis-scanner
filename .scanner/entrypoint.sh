#!/usr/bin/env bash
# Unified static scanner entrypoint.
#
# Configuration precedence: environment variables > repository config file (.scanner.env) > defaults.
# In pull-request mode the config file is read from the target branch, so a PR cannot weaken its own gate.
#
# Configuration (environment variables or KEY=VALUE lines in .scanner.env):
#   BASE_REF              Target branch of the pull request (default: $GITHUB_BASE_REF or main; env only)
#   SCAN_SCOPE            lines | files | full (default: lines)
#                           lines - report only findings touching lines added/changed in the PR
#                           files - report findings anywhere in files changed in the PR
#                           full  - scan and report the whole repository (baseline / nightly)
#   GATE_LEVELS           SARIF levels that fail the gate (default: error; "none" or empty = never fail)
#                         Severity model: error = defect/vulnerability/secret (blocks), warning = likely issue,
#                         review it (annotated, does not block), note = style/quality hint (annotated).
#   ADVISORY_TOOLS        Reports that never fail the gate (default: jscpd,vulture,cppcheck-misra)
#   FAIL_ON_DUPLICATION   true makes jscpd blocking (default: false)
#   ENABLE_MISRA          true runs the Cppcheck MISRA C:2012 addon on .c files (default: false)
#   COMPILE_COMMANDS_DIR  Directory with a pre-generated compile_commands.json
#   EXCLUDE_DIRS          Comma-separated directories skipped by all tools
#   ADVISORY_PATHS        Regex of paths (tests, fuzzing, examples) whose findings never block; empty disables
#   Severity tuning (regexes over rule ids, see docs/USAGE.md):
#     CLANG_TIDY_WERROR, CPPCHECK_ADVISORY_RULES, RUFF_BLOCKING_RULES, RUFF_ADVISORY_RULES, BANDIT_WARNING_RULES,
#     SHELLCHECK_BLOCKING_RULES, SHELLCHECK_ADVISORY_RULES, OPENGREP_BLOCKING_RULES
#   Tool tuning: CLANG_TIDY_CHECKS, RUFF_SELECT, VULTURE_MIN_CONFIDENCE, OPENGREP_INTERFILE_DEPTH, SHELLCHECK_SEVERITY
set -uo pipefail

log() { echo "==> $*"; }

# Drop root privileges to the owner of the workspace (uid 10001 if the workspace is root-owned).
if [[ "$(id -u)" -eq 0 && "${SCANNER_RUN_AS_ROOT:-false}" != "true" ]]; then
  ws_dir="${GITHUB_WORKSPACE:-$(pwd)}"
  ws_uid="$(stat -c %u "${ws_dir}")"
  ws_gid="$(stat -c %g "${ws_dir}")"
  if [[ "${ws_uid}" -eq 0 ]]; then
    echo "::warning::Workspace is owned by root; running the analysis as root. Pass --user to avoid this." >&2
  else
    exec setpriv --reuid="${ws_uid}" --regid="${ws_gid}" --clear-groups -- "$0" "$@"
  fi
fi

WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
cd "${WORKSPACE}" || exit 2
if [[ ! -w "${WORKSPACE}" ]]; then
  echo "::error::Workspace ${WORKSPACE} is not writable by uid $(id -u). Run the container without --user or with the workspace owner's uid." >&2
  exit 2
fi

REPORT_DIR="${WORKSPACE}/sarif-reports"
BUILD_DIR="${WORKSPACE}/.scanner-build"
TMP_DIR="$(mktemp -d)"
# The container may run as an arbitrary uid without a home directory: keep tool state in TMP_DIR
# and trust the mounted repository without writing a global git config.
export HOME="${TMP_DIR}/home"
mkdir -p "${HOME}"
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="*"
JOBS="$(nproc)"
RULES_DIR="${SCANNER_RULES_DIR:-/opt/scanner/rules}"

# ---------------------------------------------------------------------------
# Diff base and repository configuration
# ---------------------------------------------------------------------------
BASE_BRANCH="${BASE_REF:-${GITHUB_BASE_REF:-main}}"
DIFF_BASE=""
for candidate in "origin/${BASE_BRANCH}" "${BASE_BRANCH}"; do
  if git rev-parse --verify --quiet "${candidate}" >/dev/null; then
    DIFF_BASE="${candidate}"
    break
  fi
done

CONFIG_FILE="${SCANNER_CONFIG_FILE:-.scanner.env}"
CONFIG_KEYS=" GATE_LEVELS ADVISORY_TOOLS FAIL_ON_DUPLICATION ENABLE_MISRA COMPILE_COMMANDS_DIR EXCLUDE_DIRS
  ADVISORY_PATHS CLANG_TIDY_CHECKS CLANG_TIDY_WERROR RUFF_SELECT RUFF_ADVISORY_RULES CPPCHECK_ADVISORY_RULES
  VULTURE_MIN_CONFIDENCE OPENGREP_INTERFILE_DEPTH SHELLCHECK_SEVERITY RUFF_BLOCKING_RULES BANDIT_WARNING_RULES
  SHELLCHECK_BLOCKING_RULES SHELLCHECK_ADVISORY_RULES OPENGREP_BLOCKING_RULES "
CONFIG_SOURCE="defaults"
load_config() {
  local content="" line key value
  if [[ "${SCAN_SCOPE:-lines}" != "full" && -n "${DIFF_BASE}" ]]; then
    # Pull request: trust only the configuration already merged into the target branch.
    if content="$(git show "${DIFF_BASE}:${CONFIG_FILE}" 2>/dev/null)"; then
      CONFIG_SOURCE="${DIFF_BASE}:${CONFIG_FILE}"
    fi
    if ! git diff --quiet "${DIFF_BASE}...HEAD" -- "${CONFIG_FILE}" 2>/dev/null; then
      echo "::notice::${CONFIG_FILE} is changed in this pull request; the change takes effect after merge."
    fi
  elif [[ -f "${CONFIG_FILE}" ]]; then
    content="$(cat "${CONFIG_FILE}")"
    CONFIG_SOURCE="${CONFIG_FILE}"
  fi
  while IFS= read -r line; do
    line="${line%$'\r'}"
    [[ "${line}" =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ ! "${line}" =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]]; then
      echo "::warning::${CONFIG_FILE}: ignoring malformed line: ${line}"
      continue
    fi
    key="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    if [[ "${CONFIG_KEYS}" != *" ${key} "* && "${CONFIG_KEYS}" != *$'\n'"  ${key} "* ]]; then
      echo "::warning::${CONFIG_FILE}: unknown setting ${key} ignored"
      continue
    fi
    if [[ "${value}" =~ ^\"(.*)\"$ || "${value}" =~ ^\'(.*)\'$ ]]; then
      value="${BASH_REMATCH[1]}"
    fi
    # Explicit environment variables (workflow inputs, docker -e) take precedence.
    printenv "${key}" >/dev/null || export "${key}=${value}"
  done <<< "${content}"
}
load_config

SCAN_SCOPE="${SCAN_SCOPE:-lines}"
GATE_LEVELS="${GATE_LEVELS-error}"
[[ "${GATE_LEVELS}" == "none" ]] && GATE_LEVELS=""
ADVISORY_TOOLS="${ADVISORY_TOOLS:-jscpd,vulture,cppcheck-misra}"
FAIL_ON_DUPLICATION="${FAIL_ON_DUPLICATION:-false}"
ENABLE_MISRA="${ENABLE_MISRA:-false}"
EXCLUDE_DIRS="${EXCLUDE_DIRS:-.git,.scanner-build,sarif-reports,build,third_party,vendor,node_modules,.venv,venv}"
CLANG_TIDY_CHECKS="${CLANG_TIDY_CHECKS:--*,clang-analyzer-*,bugprone-*,cert-*,misc-unused-*,readability-function-cognitive-complexity,-bugprone-easily-swappable-parameters,-cert-err58-cpp}"
CLANG_TIDY_WERROR="${CLANG_TIDY_WERROR:-clang-analyzer-*,-clang-analyzer-deadcode.*,-clang-analyzer-security.insecureAPI.*,-clang-analyzer-optin.performance.*,bugprone-use-after-move,bugprone-dangling-handle,bugprone-undefined-memory-manipulation,bugprone-sizeof-expression,bugprone-infinite-loop,bugprone-unchecked-optional-access,cert-mem57-cpp,cert-str34-c,cert-flp30-c,cert-env33-c}"
RUFF_SELECT="${RUFF_SELECT:-E,W,F,B,C90,N,UP,SIM}"
# Ruff: crashes and real bugs block; everything else selected is a warning; style/opinions are notes.
RUFF_BLOCKING_RULES="${RUFF_BLOCKING_RULES:-^(E9|F63|F7|F82|B006|B012|B023|B026)}"
RUFF_ADVISORY_RULES="${RUFF_ADVISORY_RULES:-^(E|W|N|UP|SIM|C9|I|F401|F403|F405|F541|B007|B008|B009|B010|B028|B9)}"
# Bandit: high severity blocks, medium is a warning; rules listed here are always warnings.
BANDIT_WARNING_RULES="${BANDIT_WARNING_RULES:-^(B324)$}"
# ShellCheck: error-level findings block, plus destructive/unchecked commands listed here.
SHELLCHECK_BLOCKING_RULES="${SHELLCHECK_BLOCKING_RULES:-^SC(2114|2115|2164|2294)$}"
SHELLCHECK_ADVISORY_RULES="${SHELLCHECK_ADVISORY_RULES:-^SC(1090|1091)$}"
# Opengrep: rules with severity ERROR block; community rules listed here are raised to error.
OPENGREP_BLOCKING_RULES="${OPENGREP_BLOCKING_RULES:-^(bash\.curl\.security\.|c\.lang\.security\.(use-after-free|function-use-after-free)$)}"
CPPCHECK_ADVISORY_RULES="${CPPCHECK_ADVISORY_RULES:-^(nullPointerRedundantCheck)$}"
ADVISORY_PATHS="${ADVISORY_PATHS-(^|/)(tests?|testing|testdata|fuzz|fuzzing|examples?|benchmarks?)/|(^|/)test_[^/]*\.py\$|_test\.(py|c|cc|cpp)\$}"
VULTURE_MIN_CONFIDENCE="${VULTURE_MIN_CONFIDENCE:-60}"
OPENGREP_INTERFILE_DEPTH="${OPENGREP_INTERFILE_DEPTH:-5}"
SHELLCHECK_SEVERITY="${SHELLCHECK_SEVERITY:-info}"

trap 'rm -rf "${TMP_DIR}" "${BUILD_DIR}"' EXIT
rm -rf "${REPORT_DIR}"
mkdir -p "${REPORT_DIR}"

if [[ "${FAIL_ON_DUPLICATION}" == "true" ]]; then
  ADVISORY_TOOLS="$(echo ",${ADVISORY_TOOLS}," | sed 's/,jscpd,/,/g; s/^,//; s/,$//')"
fi

IFS=',' read -r -a EXCLUDES <<< "${EXCLUDE_DIRS}"
is_excluded() {
  local file="$1" dir
  for dir in "${EXCLUDES[@]}"; do
    [[ -n "${dir}" && ( "${file}" == "${dir}/"* || "${file}" == *"/${dir}/"* ) ]] && return 0
  done
  return 1
}

# ---------------------------------------------------------------------------
# Target files
# ---------------------------------------------------------------------------
if [[ "${SCAN_SCOPE}" != "full" ]] && { [[ -z "${DIFF_BASE}" ]] || ! git merge-base "${DIFF_BASE}" HEAD >/dev/null 2>&1; }; then
  echo "::warning::Base ref '${BASE_BRANCH}' not available (checkout needs fetch-depth: 0); falling back to a full scan."
  SCAN_SCOPE="full"
fi

if [[ "${SCAN_SCOPE}" == "full" ]]; then
  mapfile -t TARGETS < <(git ls-files)
else
  mapfile -t TARGETS < <(git diff --name-only --diff-filter=ACMR "${DIFF_BASE}...HEAD")
fi

log "Unified static scanner ${SCANNER_VERSION:-dev}"
log "Configuration: ${CONFIG_SOURCE}"
log "Workspace: ${WORKSPACE}"
log "Scope: ${SCAN_SCOPE}${DIFF_BASE:+ (diff base ${DIFF_BASE})}, ${#TARGETS[@]} target file(s)"
if [[ ${#TARGETS[@]} -eq 0 ]]; then
  log "No changed files. Nothing to scan."
  exit 0
fi

CPP_FILES=()
PY_FILES=()
SH_FILES=()
HEADER_CHANGED=0
for f in "${TARGETS[@]}"; do
  [[ -f "${f}" ]] || continue
  is_excluded "${f}" && continue
  case "${f}" in
    *.c|*.cc|*.cpp|*.cxx) CPP_FILES+=("${f}") ;;
    *.h|*.hh|*.hpp|*.hxx|*.inl) HEADER_CHANGED=1 ;;
    *.py) PY_FILES+=("${f}") ;;
    *.sh|*.bash) SH_FILES+=("${f}") ;;
    *)
      if grep -qE '^#!.*\b(ba)?sh\b' <<< "$(head -n 1 "${f}" 2>/dev/null)"; then
        SH_FILES+=("${f}")
      fi
      ;;
  esac
done

repo_files() {
  local f
  while IFS= read -r f; do
    is_excluded "${f}" || printf '%s\n' "${f}"
  done < <(git ls-files "$@")
}

if [[ "${HEADER_CHANGED}" -eq 1 && "${SCAN_SCOPE}" != "full" ]]; then
  log "C/C++ header changed; analysing all translation units (findings are still filtered to changed code)."
  mapfile -t CPP_FILES < <(repo_files '*.c' '*.cc' '*.cpp' '*.cxx')
fi
mapfile -t REPO_PY_FILES < <(repo_files '*.py')

log "Tool versions:"
{
  clang-tidy --version | grep -m1 version
  cppcheck --version
  echo "ruff $(ruff --version | awk '{print $2}')"
  bandit --version 2>/dev/null | head -n1
  vulture --version
  echo "shellcheck $(shellcheck --version | awk '/^version/ {print $2}')"
  echo "opengrep $(opengrep --version 2>/dev/null)"
  echo "gitleaks $(gitleaks version)"
  echo "jscpd $(jscpd --version)"
} 2>/dev/null | sed 's/^/    /'

# ---------------------------------------------------------------------------
# 1. C/C++: clang-tidy + Cppcheck (+ optional MISRA)
# ---------------------------------------------------------------------------
if [[ ${#CPP_FILES[@]} -gt 0 ]]; then
  log "[C/C++] clang-tidy + Cppcheck on ${#CPP_FILES[@]} file(s)"

  CDB_DIR=""
  if [[ -n "${COMPILE_COMMANDS_DIR:-}" && -f "${COMPILE_COMMANDS_DIR}/compile_commands.json" ]]; then
    CDB_DIR="${COMPILE_COMMANDS_DIR}"
  elif [[ -f "${WORKSPACE}/compile_commands.json" ]]; then
    CDB_DIR="${WORKSPACE}"
  elif [[ -f "${WORKSPACE}/CMakeLists.txt" ]]; then
    if cmake -S "${WORKSPACE}" -B "${BUILD_DIR}" -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >"${TMP_DIR}/cmake.log" 2>&1; then
      CDB_DIR="${BUILD_DIR}"
    else
      echo "::warning::CMake configure failed; C/C++ analysis runs without compile_commands.json. Provide COMPILE_COMMANDS_DIR for accurate results."
      tail -n 20 "${TMP_DIR}/cmake.log"
    fi
  fi
  if [[ -n "${CDB_DIR}" ]]; then
    log "    compile_commands.json: ${CDB_DIR}"
    # Absolute paths make diagnostics map to repository files (needed for make/autotools layouts).
    if to_sarif.py compile-db --input "${CDB_DIR}/compile_commands.json" --output-dir "${TMP_DIR}/cdb"; then
      CDB_DIR="${TMP_DIR}/cdb"
    else
      echo "::warning::Could not normalize compile_commands.json; using it as is."
    fi
  fi

  TIDY_ARGS=(--quiet "--header-filter=^${WORKSPACE}/.*")
  [[ -n "${CDB_DIR}" ]] && TIDY_ARGS+=(-p "${CDB_DIR}")
  if [[ -f "${WORKSPACE}/.clang-tidy" ]]; then
    log "    using repository .clang-tidy configuration"
  else
    TIDY_ARGS+=("--checks=${CLANG_TIDY_CHECKS}" "--warnings-as-errors=${CLANG_TIDY_WERROR}")
  fi
  export TMP_DIR
  # shellcheck disable=SC2016  # the script is expanded by the inner bash, not here
  printf '%s\0' "${CPP_FILES[@]}" | xargs -0 -n 1 -P "${JOBS}" bash -c '
    file="${!#}"
    clang-tidy "${@:1:$#-1}" "${file}" > "${TMP_DIR}/tidy-$(printf %s "${file}" | md5sum | cut -c1-16).txt" 2>&1
  ' _ "${TIDY_ARGS[@]}"
  cat "${TMP_DIR}"/tidy-*.txt > "${TMP_DIR}/clang-tidy.txt" 2>/dev/null
  grep -E ': (warning|error):' "${TMP_DIR}/clang-tidy.txt" | sort -u || true
  to_sarif.py convert --tool clang-tidy --input "${TMP_DIR}/clang-tidy.txt" \
    --output "${REPORT_DIR}/clang-tidy.sarif" --workspace "${WORKSPACE}"

  CPPCHECK_ARGS=(
    "--enable=warning,style,performance,portability"
    --inline-suppr
    --quiet
    -j "${JOBS}"
    --suppress=missingIncludeSystem
    --suppress=missingInclude
    --suppress=unusedFunction
    --suppress=checkersReport
    --suppress=unmatchedSuppression
    --output-format=sarif
  )
  if [[ -n "${CDB_DIR}" ]]; then
    CPPCHECK_TARGETS=("--project=${CDB_DIR}/compile_commands.json")
    for f in "${CPP_FILES[@]}"; do CPPCHECK_TARGETS+=("--file-filter=${WORKSPACE}/${f}"); done
  else
    CPPCHECK_TARGETS=("${CPP_FILES[@]}")
    while IFS= read -r inc; do CPPCHECK_TARGETS+=(-I "${inc}"); done < <(find . -type d -name include -not -path './.git/*' | head -n 20)
  fi
  cppcheck "${CPPCHECK_ARGS[@]}" "--output-file=${REPORT_DIR}/cppcheck.sarif" "${CPPCHECK_TARGETS[@]}"

  if [[ "${ENABLE_MISRA}" == "true" ]]; then
    MISRA_FILES=()
    for f in "${CPP_FILES[@]}"; do [[ "${f}" == *.c ]] && MISRA_FILES+=("${f}"); done
    if [[ ${#MISRA_FILES[@]} -gt 0 ]]; then
      log "[C/C++] Cppcheck MISRA C:2012 addon on ${#MISRA_FILES[@]} C file(s)"
      # MISRA violations are emitted with Cppcheck severity "style", so it must be enabled.
      cppcheck --addon=misra --enable=style --quiet -j "${JOBS}" --suppress=missingIncludeSystem --suppress=missingInclude \
        --output-format=sarif "--output-file=${TMP_DIR}/misra.sarif" "${MISRA_FILES[@]}"
      jq '.runs[].results |= map(select(.ruleId | test("^misra-c20")))' "${TMP_DIR}/misra.sarif" \
        > "${REPORT_DIR}/cppcheck-misra.sarif" 2>/dev/null || true
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 2. Python: Ruff + Bandit (+ Vulture dead code)
# ---------------------------------------------------------------------------
has_ruff_config() {
  [[ -f ruff.toml || -f .ruff.toml ]] || grep -qE '^\[tool\.ruff' pyproject.toml 2>/dev/null
}

if [[ ${#PY_FILES[@]} -gt 0 ]]; then
  log "[Python] Ruff + Bandit on ${#PY_FILES[@]} file(s)"
  RUFF_RULES=()
  if has_ruff_config; then
    log "    using repository Ruff configuration"
  else
    RUFF_RULES=(--select "${RUFF_SELECT}")
  fi
  ruff check --no-cache --exit-zero "${RUFF_RULES[@]}" --output-format=sarif \
    "--output-file=${REPORT_DIR}/ruff.sarif" "${PY_FILES[@]}"
  ruff check --no-cache --exit-zero "${RUFF_RULES[@]}" --output-format=concise "${PY_FILES[@]}" | tail -n 40

  BANDIT_ARGS=(-q -ll -ii -f sarif -o "${REPORT_DIR}/bandit.sarif")
  grep -qE '^\[tool\.bandit' pyproject.toml 2>/dev/null && BANDIT_ARGS+=(-c pyproject.toml)
  bandit "${BANDIT_ARGS[@]}" "${PY_FILES[@]}" >/dev/null 2>&1 || true

  if [[ ${#REPO_PY_FILES[@]} -gt 0 ]]; then
    log "[Python] Vulture dead-code analysis over ${#REPO_PY_FILES[@]} repository file(s)"
    VULTURE_EXTRA=()
    [[ -f vulture_whitelist.py ]] && VULTURE_EXTRA+=(vulture_whitelist.py)
    vulture --min-confidence "${VULTURE_MIN_CONFIDENCE}" "${REPO_PY_FILES[@]}" "${VULTURE_EXTRA[@]}" > "${TMP_DIR}/vulture.txt" 2>&1
    to_sarif.py convert --tool vulture --input "${TMP_DIR}/vulture.txt" \
      --output "${REPORT_DIR}/vulture.sarif" --workspace "${WORKSPACE}"
  fi
fi

# ---------------------------------------------------------------------------
# 3. Bash: ShellCheck
# ---------------------------------------------------------------------------
if [[ ${#SH_FILES[@]} -gt 0 ]]; then
  log "[Bash] ShellCheck on ${#SH_FILES[@]} file(s)"
  # One file per process: when a sourced file (e.g. a 8k-line library) is passed together with
  # its callers, ShellCheck re-analyses it for every caller.
  printf '%s\0' "${SH_FILES[@]}" | xargs -0 -n 1 -P "${JOBS}" shellcheck --severity="${SHELLCHECK_SEVERITY}" -f json \
    > "${TMP_DIR}/shellcheck.json"
  jq -r '.[] | "\(.file):\(.line):\(.column): \(.level): \(.message) [SC\(.code)]"' \
    "${TMP_DIR}/shellcheck.json" 2>/dev/null | head -n 40
  to_sarif.py convert --tool shellcheck --input "${TMP_DIR}/shellcheck.json" \
    --output "${REPORT_DIR}/shellcheck.sarif" --workspace "${WORKSPACE}"
fi

# ---------------------------------------------------------------------------
# 4. Taint / data-flow: Opengrep (always repository-wide for cross-file flows)
# ---------------------------------------------------------------------------
if [[ $(( ${#CPP_FILES[@]} + ${#PY_FILES[@]} + ${#SH_FILES[@]} )) -gt 0 ]]; then
  log "[Taint] Opengrep cross-file taint analysis (repository-wide)"
  OG_ARGS=(scan --quiet --enable-interfile --interfile-depth "${OPENGREP_INTERFILE_DEPTH}" -j "${JOBS}" --timeout 60
           --config "${RULES_DIR}")
  [[ -d "${WORKSPACE}/.opengrep" ]] && OG_ARGS+=(--config "${WORKSPACE}/.opengrep")
  for dir in "${EXCLUDES[@]}"; do [[ -n "${dir}" ]] && OG_ARGS+=(--exclude "${dir}"); done
  opengrep "${OG_ARGS[@]}" "--sarif-output=${REPORT_DIR}/opengrep.sarif" "${WORKSPACE}" > "${TMP_DIR}/opengrep.txt" 2>&1
  OG_RC=$?
  if [[ ${OG_RC} -ne 0 && ${OG_RC} -ne 1 ]]; then
    echo "::warning::Opengrep exited with code ${OG_RC}"
    tail -n 20 "${TMP_DIR}/opengrep.txt"
  fi
fi

# ---------------------------------------------------------------------------
# 5. Secrets: Gitleaks (PR commit range, never line-filtered)
# ---------------------------------------------------------------------------
GL_ARGS=(--no-banner --redact --exit-code 0 --report-format sarif --report-path "${REPORT_DIR}/gitleaks.sarif")
if [[ ! -f "${WORKSPACE}/.gitleaks.toml" ]]; then
  GL_ARGS+=(--config "${GITLEAKS_CONFIG:-/opt/scanner/gitleaks.toml}")
fi
if [[ "${SCAN_SCOPE}" == "full" ]]; then
  log "[Secrets] Gitleaks over the working tree"
  gitleaks dir "${GL_ARGS[@]}" "${WORKSPACE}"
else
  log "[Secrets] Gitleaks over commits ${DIFF_BASE}..HEAD"
  gitleaks git "${GL_ARGS[@]}" --log-opts="${DIFF_BASE}..HEAD" "${WORKSPACE}"
fi

# ---------------------------------------------------------------------------
# 6. Duplication: jscpd (repository-wide, filtered to clones touching changes)
# ---------------------------------------------------------------------------
log "[Duplication] jscpd (repository-wide)"
JSCPD_IGNORE=""
for dir in "${EXCLUDES[@]}"; do [[ -n "${dir}" ]] && JSCPD_IGNORE+="**/${dir}/**,"; done
jscpd \
  --min-lines 5 \
  --min-tokens 50 \
  --format "c,cpp,python,bash" \
  --gitignore \
  --ignore "${JSCPD_IGNORE%,}" \
  --reporters console,sarif \
  --output "${TMP_DIR}/jscpd" \
  "${WORKSPACE}" | grep -vE 'Auto-refactor|Support jscpd' || true
[[ -f "${TMP_DIR}/jscpd/jscpd-sarif.json" ]] && mv -f "${TMP_DIR}/jscpd/jscpd-sarif.json" "${REPORT_DIR}/jscpd.sarif"

# ---------------------------------------------------------------------------
# Normalize, filter to changed code, evaluate gate
# ---------------------------------------------------------------------------
# Severity policy. Only level "error" blocks by default (GATE_LEVELS=error):
#   error   - memory safety, UB, taint, vulnerabilities, secrets, crashing Python bugs, dangerous shell
#   warning - likely issues worth a look (medium Bandit, most Ruff bug patterns, ShellCheck warnings)
#   note    - style, naming, complexity, duplication, dead code, MISRA, anything in test/example paths
# For each report the first matching --rule-level wins.
LEVEL_ARGS=(
  --rule-level "gitleaks:.*=error"
  --rule-level "ruff:${RUFF_BLOCKING_RULES}=error"
  --rule-level "ruff:${RUFF_ADVISORY_RULES}=note"
  --rule-level "ruff:.*=warning"
  --rule-level "bandit:${BANDIT_WARNING_RULES}=warning"
  --rule-level "shellcheck:${SHELLCHECK_BLOCKING_RULES}=error"
  --rule-level "shellcheck:${SHELLCHECK_ADVISORY_RULES}=note"
  --rule-level "opengrep:${OPENGREP_BLOCKING_RULES}=error"
  --rule-level "cppcheck:${CPPCHECK_ADVISORY_RULES}=note"
)
[[ "${FAIL_ON_DUPLICATION}" == "true" ]] && LEVEL_ARGS+=(--rule-level "jscpd:.*=error")
# Build output and generated files (configure, libtool, ...) are not part of the code under review.
git ls-files > "${TMP_DIR}/tracked-files.txt"
to_sarif.py normalize --report-dir "${REPORT_DIR}" --workspace "${WORKSPACE}" \
  --tracked-files "${TMP_DIR}/tracked-files.txt" \
  --demote cppcheck:warning=note \
  "${LEVEL_ARGS[@]}" \
  --advisory-paths "${ADVISORY_PATHS}"
if [[ "${SCAN_SCOPE}" != "full" ]]; then
  to_sarif.py filter --report-dir "${REPORT_DIR}" --workspace "${WORKSPACE}" \
    --diff-base "${DIFF_BASE}" --scope "${SCAN_SCOPE}" --exempt gitleaks
fi
to_sarif.py gate --report-dir "${REPORT_DIR}" --levels "${GATE_LEVELS}" --advisory "${ADVISORY_TOOLS}" \
  --scope "${SCAN_SCOPE}" --summary "${REPORT_DIR}/summary.md"
GATE_RC=$?
{
  echo
  echo "<sub>Unified static scanner \`${SCANNER_VERSION:-dev}\` · configuration: \`${CONFIG_SOURCE}\` ·"
  echo "[how to read and suppress findings](${SCANNER_DOCS_URL:-docs/USAGE.md}#suppressing-findings)</sub>"
} >> "${REPORT_DIR}/summary.md"

chmod -R a+rwX "${REPORT_DIR}" 2>/dev/null || true
exit "${GATE_RC}"
