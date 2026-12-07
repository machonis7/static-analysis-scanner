#!/usr/bin/env bash
set -uo pipefail

WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
cd "${WORKSPACE}"

git config --global --add safe.directory "${WORKSPACE}"

REPORT_DIR="${WORKSPACE}/sarif-reports"
TMP_DIR="$(mktemp -d)"
BUILD_DIR="${WORKSPACE}/.scanner-build"
FAIL_ON_DUPLICATION="${FAIL_ON_DUPLICATION:-false}"

cleanup() {
  rm -rf "${TMP_DIR}" "${BUILD_DIR}"
}
trap cleanup EXIT

mkdir -p "${REPORT_DIR}"
rm -f "${REPORT_DIR}"/*.sarif

# Determine diff base ref
BASE_BRANCH="${BASE_REF:-${GITHUB_BASE_REF:-main}}"
if git rev-parse --verify "origin/${BASE_BRANCH}" >/dev/null 2>&1; then
  DIFF_BASE="origin/${BASE_BRANCH}"
elif git rev-parse --verify "${BASE_BRANCH}" >/dev/null 2>&1; then
  DIFF_BASE="${BASE_BRANCH}"
elif git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
  DIFF_BASE="HEAD~1"
else
  DIFF_BASE="$(git hash-object -t tree /dev/null)"
fi

echo "==> Scanning repository: ${WORKSPACE}"
echo "==> Diff base: ${DIFF_BASE}"

mapfile -t CHANGED_FILES < <(git diff --name-only --diff-filter=ACMR "${DIFF_BASE}...HEAD" 2>/dev/null || git ls-files)

if [[ ${#CHANGED_FILES[@]} -eq 0 ]]; then
  echo "No changed files detected against ${DIFF_BASE}. Nothing to scan."
  exit 0
fi

echo "==> Changed files (${#CHANGED_FILES[@]}):"
printf '    %s\n' "${CHANGED_FILES[@]}"

CPP_FILES=()
PY_FILES=()
SH_FILES=()
HEADER_CHANGED=0

for f in "${CHANGED_FILES[@]}"; do
  [[ -f "${f}" ]] || continue
  case "${f}" in
    *.c|*.cc|*.cpp|*.cxx)
      CPP_FILES+=("${f}")
      ;;
    *.h|*.hh|*.hpp|*.hxx)
      HEADER_CHANGED=1
      ;;
    *.py)
      PY_FILES+=("${f}")
      ;;
    *.sh|*.bash)
      SH_FILES+=("${f}")
      ;;
    *)
      if head -n 1 "${f}" 2>/dev/null | grep -qE '^#!.*\b(bash|sh)\b'; then
        SH_FILES+=("${f}")
      fi
      ;;
  esac
done

# If any C/C++ header changed, expand scan to all tracked C/C++ translation units
if [[ "${HEADER_CHANGED}" -eq 1 ]]; then
  echo "==> C/C++ header changed; expanding scan to all tracked C/C++ source files."
  mapfile -t ALL_CPP < <(git ls-files '*.c' '*.cc' '*.cpp' '*.cxx')
  CPP_FILES=("${ALL_CPP[@]}")
fi

GATE_FAILED=0

# 1. C/C++: clang-tidy + Cppcheck
if [[ ${#CPP_FILES[@]} -gt 0 ]]; then
  echo "==> [C/C++] Configuring clang-tidy & Cppcheck for ${#CPP_FILES[@]} file(s)..."
  CLANG_TIDY_EXTRA_ARGS=()
  if [[ -f "${WORKSPACE}/CMakeLists.txt" ]]; then
    if cmake -S "${WORKSPACE}" -B "${BUILD_DIR}" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null 2>&1; then
      CLANG_TIDY_EXTRA_ARGS=(-p "${BUILD_DIR}")
    else
      echo "::warning::CMake configure failed; running clang-tidy without compile_commands.json"
    fi
  fi

  CLANG_CHECKS="clang-analyzer-*,bugprone-*,cert-*,readability-function-cognitive-complexity"
  CLANG_WERROR="clang-analyzer-*,bugprone-use-after-move,bugprone-dangling-handle,cert-err*,cert-mem*,cert-str*"

  clang-tidy \
    "${CLANG_TIDY_EXTRA_ARGS[@]}" \
    --checks="-*,${CLANG_CHECKS}" \
    --warnings-as-errors="${CLANG_WERROR}" \
    "${CPP_FILES[@]}" \
    > "${TMP_DIR}/clang-tidy.txt" 2>&1
  CLANG_RC=$?
  cat "${TMP_DIR}/clang-tidy.txt"

  to_sarif.py \
    --tool clang-tidy \
    --input "${TMP_DIR}/clang-tidy.txt" \
    --output "${REPORT_DIR}/clang-tidy.sarif" \
    --workspace "${WORKSPACE}"

  if [[ ${CLANG_RC} -ne 0 ]]; then
    echo "::error::clang-tidy detected critical memory/UB/CERT issues."
    GATE_FAILED=1
  fi

  CPPCHECK_ARGS=(
    --enable=warning,performance,portability
    --inline-suppr
    --suppress=missingIncludeSystem
    --error-exitcode=2
    --output-format=sarif
    --output-file="${REPORT_DIR}/cppcheck.sarif"
  )
  if [[ -d "${WORKSPACE}/include" ]]; then
    CPPCHECK_ARGS+=(-I "${WORKSPACE}/include")
  fi

  cppcheck "${CPPCHECK_ARGS[@]}" "${CPP_FILES[@]}"
  CPPCHECK_RC=$?

  if [[ ${CPPCHECK_RC} -ne 0 ]]; then
    echo "::error::Cppcheck detected warnings/UB/portability defects."
    GATE_FAILED=1
  fi
fi

# 2. Python: Ruff + Bandit
if [[ ${#PY_FILES[@]} -gt 0 ]]; then
  echo "==> [Python] Running Ruff & Bandit on ${#PY_FILES[@]} file(s)..."
  ruff check \
    --select E,F,W,B,S,C90,UP,SIM \
    --output-format=sarif \
    --output-file="${REPORT_DIR}/ruff.sarif" \
    "${PY_FILES[@]}"
  RUFF_RC=$?
  if [[ ${RUFF_RC} -ne 0 ]]; then
    echo "::error::Ruff detected lint/bug/complexity issues."
    GATE_FAILED=1
  fi

  bandit \
    -ll -ii \
    -f sarif \
    -o "${REPORT_DIR}/bandit.sarif" \
    "${PY_FILES[@]}"
  BANDIT_RC=$?
  if [[ ${BANDIT_RC} -ne 0 ]]; then
    echo "::error::Bandit detected medium/high security issues."
    GATE_FAILED=1
  fi
fi

# 3. Bash: ShellCheck
if [[ ${#SH_FILES[@]} -gt 0 ]]; then
  echo "==> [Bash] Running ShellCheck on ${#SH_FILES[@]} file(s)..."
  shellcheck --severity=warning -f json "${SH_FILES[@]}" > "${TMP_DIR}/shellcheck.json"
  SHELLCHECK_RC=$?

  to_sarif.py \
    --tool shellcheck \
    --input "${TMP_DIR}/shellcheck.json" \
    --output "${REPORT_DIR}/shellcheck.sarif" \
    --workspace "${WORKSPACE}"

  if [[ ${SHELLCHECK_RC} -ne 0 ]]; then
    echo "::error::ShellCheck detected warnings/errors."
    GATE_FAILED=1
  fi
fi

# 4. Secrets: Gitleaks over PR commit range
echo "==> [Secrets] Running Gitleaks over ${DIFF_BASE}..HEAD..."
gitleaks git \
  --no-banner \
  --redact \
  --report-format sarif \
  --report-path "${REPORT_DIR}/gitleaks.sarif" \
  --log-opts="${DIFF_BASE}..HEAD" \
  "${WORKSPACE}"
GITLEAKS_RC=$?
if [[ ${GITLEAKS_RC} -ne 0 ]]; then
  echo "::error::Gitleaks detected exposed secrets in PR commits."
  GATE_FAILED=1
fi

# 5. Duplication: jscpd across changed files (advisory by default)
echo "==> [Duplication] Running jscpd..."
JSCPD_TARGETS=()
for f in "${CHANGED_FILES[@]}"; do
  [[ -f "${f}" ]] && JSCPD_TARGETS+=("${f}")
done

if [[ ${#JSCPD_TARGETS[@]} -gt 0 ]]; then
  jscpd \
    --min-lines 5 \
    --min-tokens 30 \
    --reporters console,sarif \
    --output "${REPORT_DIR}" \
    --ignore "**/.git/**,**/sarif-reports/**,**/.scanner-build/**" \
    "${JSCPD_TARGETS[@]}" || true

  if [[ -f "${REPORT_DIR}/jscpd-sarif.json" ]]; then
    mv -f "${REPORT_DIR}/jscpd-sarif.json" "${REPORT_DIR}/jscpd-report.sarif"
  fi

  if [[ "${FAIL_ON_DUPLICATION}" == "true" ]] && [[ -f "${REPORT_DIR}/jscpd-report.sarif" ]]; then
    DUP_COUNT="$(jq '[.runs[].results[]] | length' "${REPORT_DIR}/jscpd-report.sarif" 2>/dev/null || echo 0)"
    if [[ "${DUP_COUNT}" -gt 0 ]]; then
      echo "::error::jscpd detected ${DUP_COUNT} duplicated code block(s)."
      GATE_FAILED=1
    fi
  fi
fi

# Sanitize empty/invalid SARIF artifacts and normalize URIs before upload-sarif
to_sarif.py --prune-empty "${REPORT_DIR}" --workspace "${WORKSPACE}"
chmod -R a+rwX "${REPORT_DIR}" || true

echo "==> Generated SARIF artifacts:"
ls -la "${REPORT_DIR}" || true

if [[ ${GATE_FAILED} -ne 0 ]]; then
  echo "==> Static analysis gate FAILED."
  exit 1
fi

echo "==> Static analysis gate PASSED."
exit 0
