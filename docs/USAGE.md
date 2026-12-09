# Using the static analysis gate

For developers and repository owners. Maintaining the scanner itself: [MAINTENANCE.md](MAINTENANCE.md).

- [Onboarding a repository](#onboarding-a-repository)
- [Where the results are](#where-the-results-are)
- [What blocks a pull request](#what-blocks-a-pull-request)
- [Suppressing findings](#suppressing-findings)
- [Repository configuration (`.scanner.env`)](#repository-configuration-scannerenv)
- [C/C++ projects with a real build](#cc-projects-with-a-real-build)
- [Jenkins and local runs](#jenkins-and-local-runs)
- [Evaluating a repository without changing it](#evaluating-a-repository-without-changing-it)
- [Troubleshooting](#troubleshooting)

## Onboarding a repository

1. Copy [`templates/static-analysis.yml`](../templates/static-analysis.yml) to `.github/workflows/static-analysis.yml`.
   Pull requests get the blocking gate; pushes to `main` and a nightly run produce a report-only full scan.
2. Open a pull request with that file. The first run shows how noisy the repository is.
   Optional: run the [False-Positive Benchmark](../.github/workflows/benchmark.yml) with `repository: owner/name`
   for a full report before enabling the gate.
3. If needed, add a [`.scanner.env`](../templates/scanner.env) (for example `GATE_LEVELS=none` for a report-only
   introduction phase, `EXCLUDE_DIRS` for generated code, `COMPILE_COMMANDS_DIR` for C/C++).
4. Protect the configuration: add the lines from [`templates/CODEOWNERS`](../templates/CODEOWNERS) to
   `.github/CODEOWNERS`.
5. Make the check required: *Settings → Rules → Rulesets → New branch ruleset* targeting the default branch,
   *Require status checks to pass* → `static-analysis / Unified Static Scanner`.
   (Rulesets are enforced on organization repositories and on public repositories.)

Only code changed by a pull request is judged, so existing technical debt never blocks unrelated work.

## Where the results are

| Where | What you see |
|---|---|
| PR → **Conversation**, checks list | One check per tool (`clang-tidy`, `ruff`, `gitleaks`, …) plus the gate `static-analysis / Unified Static Scanner`. Red = blocking findings. *Details* opens the tool's findings. |
| PR → **Files changed** | Annotations on the affected lines. *Failure* blocks; *notice* is advisory. |
| Workflow run → **Summary** | Gate result, table per tool (findings in scanned files / new in this change / blocking), list of blocking findings with file and line, scanner version and configuration used. |
| Workflow run → **Artifacts** → `sarif-reports` | SARIF per tool (filtered to the change), `full/` (unfiltered), `summary.md`. Open with any SARIF viewer (e.g. the VS Code *SARIF Viewer* extension). |
| **Security → Code scanning** | Only with `upload-code-scanning: true` on public repositories or with GitHub Code Security. |

Data-flow (taint) findings contain the full path from the untrusted source to the dangerous call in the SARIF
file (`codeFlows`); the annotation is placed on the sink.

## What blocks a pull request

Every finding has one of three levels. Only **error** blocks (default `GATE_LEVELS=error`), and only when it is on a
line added or changed by the pull request (for data-flow findings: any step of the flow; for clones: either copy).

| Level | Meaning | In the PR | Blocks |
|---|---|---|---|
| **error** | Defect, vulnerability or secret | red *failure* annotation, tool check red | ✅ |
| **warning** | Likely issue, worth a look | yellow *warning* annotation | ❌ |
| **note** | Style or quality hint | grey *notice* annotation | ❌ |

| Tool | error (blocks) | warning | note |
|---|---|---|---|
| clang-tidy | Clang Static Analyzer defects (null deref, leaks, use-after-free, uninitialized values, division by zero) and selected CERT/bugprone checks (`CLANG_TIDY_WERROR`) | – | all other checks (`insecureAPI`, complexity, unused code, …) |
| Cppcheck | errors and warnings: out-of-bounds, leaks, double free, overflow, uninitialized variables | – | style, performance, portability, `CPPCHECK_ADVISORY_RULES` |
| Opengrep | rules with severity ERROR: command/SQL injection, unsafe deserialization, format string, buffer overflow from untrusted input; `curl \| bash`, use-after-free (`OPENGREP_BLOCKING_RULES`) | path traversal, other WARNING rules | INFO rules |
| Bandit | high severity (`shell=True`, …) | medium severity, `BANDIT_WARNING_RULES` (weak hash) | – |
| Ruff | crashing bugs: syntax errors, undefined names, mutable defaults (`RUFF_BLOCKING_RULES`) | other selected rules (unused variables, `lru_cache` on methods, …) | style, PEP 8, naming, imports, complexity (`RUFF_ADVISORY_RULES`) |
| ShellCheck | error-level checks and destructive/unchecked commands: `rm -rf "$VAR"/*`, `cd` without check (`SHELLCHECK_BLOCKING_RULES`) | other warnings (unused variables, …) | info/style (SC2086 quoting), cannot follow `source` (`SHELLCHECK_ADVISORY_RULES`) |
| Gitleaks | every secret, also in tests | – | – |
| jscpd, Vulture, MISRA | – (jscpd with `FAIL_ON_DUPLICATION=true`) | shown | shown |

Anything in tests, fuzzing and examples (`ADVISORY_PATHS`) is a note, except secrets.
`GATE_LEVELS=error,warning` makes the gate stricter; `GATE_LEVELS=none` turns it into a report.

## Suppressing findings

Fix the code when possible. For a false positive or an accepted risk, suppress it **at the line, with the rule
id and a reason**, so the decision is reviewed in the pull request:

| Tool | Inline suppression | Repository-wide |
|---|---|---|
| clang-tidy | `// NOLINT(bugprone-xyz): reason` or `// NOLINTNEXTLINE(rule)` | `.clang-tidy` (`Checks: -rule`) |
| Cppcheck (incl. MISRA) | `// cppcheck-suppress nullPointer` on the line above | `CPPCHECK_ADVISORY_RULES` in `.scanner.env` |
| Ruff | `# noqa: B006` | `ruff.toml` / `[tool.ruff]` (`per-file-ignores`) |
| Bandit | `# nosec B602` | `[tool.bandit]` in `pyproject.toml` (`skips`) |
| Vulture | – | `vulture_whitelist.py` in the repository root |
| ShellCheck | `# shellcheck disable=SC2086` above the line | `.shellcheckrc` |
| Opengrep (taint) | `# nosemgrep: py-taint-command-injection` / `// nosemgrep: rule-id` | – |
| Gitleaks | `# gitleaks:allow` at the end of the line | `.gitleaksignore` (finding fingerprint) |
| jscpd | `// jscpd:ignore-start` … `// jscpd:ignore-end` | `EXCLUDE_DIRS` |

Changes to repository-wide configuration should be approved via CODEOWNERS.

## Repository configuration (`.scanner.env`)

Optional `KEY=VALUE` file in the repository root ([template](../templates/scanner.env)). In pull requests it is
**read from the target branch**: a pull request cannot weaken its own gate; changes apply after merge.
Precedence: workflow inputs > `.scanner.env` > defaults. The file and configuration in use are printed in the
job summary.

| Setting | Default | Purpose |
|---|---|---|
| `GATE_LEVELS` | `error` | SARIF levels that fail the gate; `error,warning` = stricter; `none` = report only |
| `EXCLUDE_DIRS` | `.git,build,third_party,vendor,node_modules,.venv,venv,…` | Directories skipped by all tools |
| `ADVISORY_PATHS` | tests, fuzz(ing), examples, `test_*.py`, `*_test.*` | Regex of paths whose findings never block (secrets excepted); empty disables |
| `ADVISORY_TOOLS` | `jscpd,vulture,cppcheck-misra` | Reports that never block |
| `FAIL_ON_DUPLICATION` | `false` | Make jscpd blocking |
| `ENABLE_MISRA` | `false` | Cppcheck MISRA C:2012 addon on `.c` files (advisory) |
| `COMPILE_COMMANDS_DIR` | – | Directory with `compile_commands.json` from the real build |
| `CLANG_TIDY_CHECKS`, `CLANG_TIDY_WERROR` | see `entrypoint.sh` | Used when the repository has no `.clang-tidy` |
| `CPPCHECK_ADVISORY_RULES` | `^(nullPointerRedundantCheck)$` | Cppcheck rule-id regex reported as note |
| `RUFF_SELECT` | `E,W,F,B,C90,N,UP,SIM` | Used when the repository has no Ruff configuration |
| `RUFF_BLOCKING_RULES` | `^(E9\|F63\|F7\|F82\|B006\|B012\|B023\|B026)` | Ruff rule-id regex reported as error (other selected rules are warnings) |
| `RUFF_ADVISORY_RULES` | style, naming, imports, complexity, opinionated Bugbear | Ruff rule-id regex reported as note |
| `BANDIT_WARNING_RULES` | `^(B324)$` | Bandit rules never above warning (high severity otherwise blocks) |
| `SHELLCHECK_BLOCKING_RULES` | `^SC(2114\|2115\|2164\|2294)$` | ShellCheck warnings raised to error |
| `SHELLCHECK_ADVISORY_RULES` | `^SC(1090\|1091)$` | ShellCheck checks reported as note |
| `OPENGREP_BLOCKING_RULES` | `curl \| bash`, C use-after-free | Opengrep rules raised to error (rules with severity ERROR always block) |
| `SHELLCHECK_SEVERITY` | `info` | Minimum ShellCheck severity reported |
| `VULTURE_MIN_CONFIDENCE` | `60` | Vulture threshold |
| `OPENGREP_INTERFILE_DEPTH` | `5` | Call hops followed by cross-file taint analysis |

Native tool configuration in the repository is respected as well: `.clang-tidy`, `ruff.toml`/`[tool.ruff]`,
`[tool.bandit]`, `.gitleaks.toml` (replaces the scanner's Gitleaks rules), `.opengrep/` (additional Opengrep
rules), `vulture_whitelist.py`.

Reusable workflow inputs: `image`, `scan-scope` (`lines`/`files`/`full`), `gate-levels`, `fail-on-duplication`,
`enable-misra`, `reviewdog-reporter` (`github-pr-check`/`github-pr-review`/`none`), `upload-code-scanning`,
`extra-env`, `timeout-minutes`.

## C/C++ projects with a real build

Without help the scanner configures `CMakeLists.txt` itself with clang, which is enough for self-contained
projects. Projects with dependencies (Conan, vcpkg, SDKs, generated headers) should give the scanner the
`compile_commands.json` of their real configure step. Run that step in the same job, then the image directly:

```yaml
jobs:
  static-analysis:
    runs-on: ubuntu-latest
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - name: Configure (project-specific: install dependencies, generate headers)
        run: cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
      - name: Static analysis
        run: |
          # The checkout is mounted at the same path, so paths in compile_commands.json stay valid.
          docker run --rm -v "$PWD:$PWD" -w "$PWD" -e GITHUB_WORKSPACE="$PWD" \
            -e BASE_REF="${{ github.base_ref || 'main' }}" -e COMPILE_COMMANDS_DIR=build \
            ghcr.io/machonis7/unified-static-scanner:1
      - if: always()
        uses: actions/upload-artifact@v7
        with: { name: sarif-reports, path: sarif-reports/ }
```

Headers of third-party dependencies must be readable inside the container (inside the checkout, or mount their
install prefix at the same path with an extra `-v`).

## Jenkins and local runs

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace -e GITHUB_WORKSPACE=/workspace \
  -e BASE_REF=main -e SCAN_SCOPE=lines ghcr.io/machonis7/unified-static-scanner:1
```

- Exit code: `0` passed, `1` gate failed, `2` configuration error.
- Reports: `sarif-reports/`. The analysis runs as the owner of the mounted directory (never root).
- `SCAN_SCOPE=full GATE_LEVELS=none` produces a full technical-debt report.
- Jenkins pipeline: [`templates/Jenkinsfile`](../templates/Jenkinsfile) (Warnings NG plugin shows the SARIF).

## Evaluating a repository without changing it

Before onboarding, scan a repository locally (Docker required). Nothing is committed or pushed and the source
checkout is untouched: a temporary clone is scanned and reports are written outside it.

```bash
# Full report (technical debt overview, never fails)
scripts/scan-local.sh git@github.com:org/service.git --keep

# As a pull request would see it: changes of a branch against main
scripts/scan-local.sh ~/src/service --ref origin/feature/x --pr main

# C/C++ with a compile database (configure runs inside the scanner image; add --configure-on-host
# when the build needs the host toolchain or dependencies)
scripts/scan-local.sh ~/src/firmware --configure "cmake -S . -B build -G Ninja -DCMAKE_EXPORT_COMPILE_COMMANDS=ON"

# autotools/make projects: configure in a throw-away build image, capture flags with bear
scripts/scan-local.sh ~/src/lib --configure-image ubuntu:24.04 --configure \
  "apt-get update -qq && apt-get install -y -qq autoconf automake libtool make gcc pkg-config bear && autoreconf -i && ./configure && bear -- make -k"

# Group findings by rule, show code lines, fill in TP/FP -> <report-dir>/triage.md
scripts/triage.py scan-results/service-<timestamp> --source <clone printed by --keep>
```

Settings can be tried without a `.scanner.env`, e.g. `EXCLUDE_DIRS=.git,build,gen scripts/scan-local.sh …`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "Base ref … not available; falling back to a full scan" | Checkout without history. Use `fetch-depth: 0` (the reusable workflow does). |
| `clang-diagnostic-error` notes, missing headers | No usable `compile_commands.json`; see [C/C++ projects](#cc-projects-with-a-real-build). |
| Workspace not writable | Do not pass `--user`, or pass the uid that owns the checkout. |
| No PR annotations, only the summary | Fork pull requests get a read-only token; the gate result is still enforced. |
| Check never appears on a pull request | The pull request has merge conflicts; GitHub does not run workflows until they are resolved. |
| Setting in `.scanner.env` has no effect in the PR | Intended: the target-branch version is used until the change is merged. |
