# Unified Static Analysis Scanner

> Tool evaluation, coverage matrix, false-positive benchmark and recommendation: [docs/EVALUATION.md](docs/EVALUATION.md)

Zero-license-cost, PR-native static analysis for **C, C++, Python and Bash**, packaged as one container image
(`ghcr.io/machonis7/unified-static-scanner`) plus a reusable GitHub Actions workflow. It replaces SonarQube /
GitHub Advanced Security for pull-request gating, emits SARIF 2.1.0, and runs the same way in Jenkins.

## What is scanned

| Concern | C / C++ | Python | Bash |
|---|---|---|---|
| Memory safety (overflow, UAF, null deref, leaks) | clang-tidy `clang-analyzer-*`, Cppcheck, Opengrep UAF/double-free | – | – |
| Undefined behaviour / runtime errors (uninit, overflow, div-by-zero) | clang-analyzer, Cppcheck | Ruff `F`/`B` | ShellCheck |
| Taint / data-flow (untrusted input → dangerous call) | Opengrep custom taint rules (cross-function; cross-file for C++) | Opengrep taint rules (cross-file) | Opengrep `curl-eval`, `curl-pipe-bash` |
| Security patterns | clang-tidy `cert-*`, `bugprone-*` | Bandit (`-ll -ii`) | ShellCheck |
| Coding standards | CERT C/C++ (clang-tidy `cert-*`), MISRA C:2012 via Cppcheck addon (opt-in) | PEP 8 (Ruff `E`/`W`/`N`) | ShellCheck |
| Code quality (complexity, smells, dead code) | `readability-function-cognitive-complexity`, `misc-unused-*`, Cppcheck style | Ruff `C90`/`SIM`/`UP`, Vulture | ShellCheck |
| Duplication | jscpd | jscpd | jscpd |
| Hardcoded secrets | Gitleaks (+ URL credentials, password literals) | Gitleaks | Gitleaks |

All tool versions are pinned in [`.scanner/Dockerfile`](.scanner/Dockerfile).

## How the gate works

1. **Target files** – files changed in the PR (`git diff --diff-filter=ACMR $BASE...HEAD`). A changed C/C++ header
   expands the C/C++ analysis to every translation unit.
2. **Repository-wide tools** – Opengrep (cross-file taint), jscpd (clones of existing code) and Vulture (dead code)
   always analyse the whole repository; their results are filtered afterwards.
3. **New-code filter** (`SCAN_SCOPE=lines`, default for PRs) – only findings touching lines added/changed in the PR
   are kept. A finding counts as new if *any* of its locations does: primary location, related locations
   (e.g. the other half of a clone) or data-flow steps (a new taint source reaching an old sink).
   Gitleaks findings are never filtered: a secret committed and later removed in the same PR is still leaked.
4. **Severity policy** – blocking: bugs, vulnerabilities, taint, secrets, shell correctness.
   Advisory (`level: note`, shown but not failing): style/PEP 8 naming, modernisation, complexity, Cppcheck style,
   clang-analyzer `insecureAPI`/`optin.performance` hotspots, duplication (jscpd), dead code (Vulture), MISRA,
   and every finding (except secrets) located in test/fuzz/example code (`ADVISORY_PATHS`).
   Identical findings (e.g. a file compiled twice in `compile_commands.json`) are reported once.
5. **Outputs** – `sarif-reports/*.sarif` (filtered), `sarif-reports/full/*.json` (unfiltered),
   `sarif-reports/summary.md` (Markdown table used as the GitHub job summary). Exit code 1 when the gate fails.

## Usage in GitHub Actions

```yaml
# .github/workflows/pr-gate.yml
name: Static Analysis Gate
on:
  pull_request:
    branches: [ main ]
permissions:
  contents: read
  pull-requests: write
  checks: write
jobs:
  static-analysis:
    uses: machonis7/static-analysis-scanner/.github/workflows/scan.yml@v1
```

PR annotations are posted by [reviewdog](https://github.com/reviewdog/reviewdog) with the default `GITHUB_TOKEN`,
so they work on **private repositories without GitHub Code Security**. `upload-sarif` to GitHub Code Scanning is
optional (`upload-code-scanning: true`) because it requires a public repository or a GitHub Code Security license.

Make the check blocking with a branch ruleset that requires `static-analysis / Unified Static Scanner`.

Workflow inputs: `image`, `scan-scope`, `gate-levels`, `fail-on-duplication`, `enable-misra`,
`reviewdog-reporter` (`github-pr-check` | `github-pr-review` | `none`), `upload-code-scanning`, `extra-env`.

## Usage anywhere else (Jenkins, local)

```bash
docker run --rm -v "$PWD:/workspace" -w /workspace -e GITHUB_WORKSPACE=/workspace \
  -e BASE_REF=main -e SCAN_SCOPE=lines \
  ghcr.io/machonis7/unified-static-scanner:1.1.1
```

The analysis never runs as root: the entrypoint drops privileges to the owner of the mounted workspace, so
reports belong to the caller without extra flags. Environments that forbid starting as root can pass
`--user "$(id -u):$(id -g)"` instead.

Extending the image (extra linters or plugins) works as usual:

```dockerfile
FROM ghcr.io/machonis7/unified-static-scanner:1.1.1
RUN /opt/scanner-venv/bin/pip install --no-cache-dir flake8-bugbear \
 && npm install -g some-package
```

In Jenkins, publish `sarif-reports/*.sarif` with the Warnings Next Generation plugin (`recordIssues(tools: [sarif(pattern: 'sarif-reports/*.sarif')])`).

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `BASE_REF` | `$GITHUB_BASE_REF` or `main` | Target branch for the diff |
| `SCAN_SCOPE` | `lines` | `lines`, `files` or `full` (baseline / nightly scan) |
| `GATE_LEVELS` | `error,warning` | SARIF levels that fail the gate; empty never fails |
| `ADVISORY_TOOLS` | `jscpd,vulture,cppcheck-misra` | Reports that never fail the gate |
| `FAIL_ON_DUPLICATION` | `false` | Make jscpd blocking |
| `ENABLE_MISRA` | `false` | Run the Cppcheck MISRA C:2012 addon on `.c` files |
| `COMPILE_COMMANDS_DIR` | – | Use a pre-generated `compile_commands.json` (recommended for real C/C++ projects) |
| `EXCLUDE_DIRS` | `.git,build,third_party,vendor,…` | Directories skipped by all tools |
| `ADVISORY_PATHS` | `tests/`, `fuzz(ing)/`, `examples/`, `test_*.py`, `*_test.*` … | Regex of paths whose findings never block (secrets excepted); empty disables |
| `OPENGREP_INTERFILE_DEPTH` | `5` | Call hops followed by cross-file taint analysis |
| `SHELLCHECK_SEVERITY` | `info` | Minimum ShellCheck severity; `info`/`style` findings (e.g. SC2086 quoting) are advisory, `warning`/`error` block |
| `CLANG_TIDY_CHECKS`, `CLANG_TIDY_WERROR` | see `entrypoint.sh` | Ignored when the repository has a `.clang-tidy` |
| `RUFF_SELECT` | `E,W,F,B,C90,N,UP,SIM` | Rules when the repository has no Ruff config |
| `RUFF_ADVISORY_RULES` | style, naming, modernisation, imports, complexity, opinionated Bugbear (`B007-B010`, `B028`, `B9xx`), `F401/F403/F405/F541` | Ruff rule-id regex reported as advisory (also applied to repository Ruff config) |
| `CPPCHECK_ADVISORY_RULES` | `^(nullPointerRedundantCheck)$` | Cppcheck rule-id regex reported as advisory (noisy with defensive NULL-check macros) |
| `VULTURE_MIN_CONFIDENCE` | `60` | Vulture threshold; add `vulture_whitelist.py` for false positives |

Repository-level configuration is respected: `.clang-tidy`, `ruff.toml` / `[tool.ruff]`, `[tool.bandit]`,
`.gitleaks.toml`, `.opengrep/` (extra rules), `vulture_whitelist.py`, inline suppressions
(`// cppcheck-suppress`, `// NOLINT`, `# noqa`, `# nosec`, `# shellcheck disable=`, `# nosemgrep`).

## Rules

- [`.scanner/rules/`](.scanner/rules) – custom Opengrep taint rules for Python and C/C++
  (command injection, SQL injection, unsafe deserialization, format string, buffer overflow, path traversal).
  Python sources: process input (`sys.argv`, `input()`, stdin, environment) and inbound web requests
  (Flask, Django, Starlette/FastAPI); path traversal only considers web input. C/C++ sources: `argv`, `getenv`,
  `fgets`/`read`/`recv`/`scanf`/`std::cin`. Cross-file flows are followed for Python and C++; for plain C
  only flows within one file (across functions) are tracked.
- [`.scanner/gitleaks.toml`](.scanner/gitleaks.toml) – Gitleaks defaults plus `url-embedded-credentials`
  (`scheme://user:pass@host`) and `hardcoded-password` (password/secret literals with special characters), which the
  built-in rules miss. A repository `.gitleaks.toml` replaces it; use `.gitleaksignore` for accepted fixtures.
- [`.scanner/registry-rules.txt`](.scanner/registry-rules.txt) – curated subset of
  [opengrep-rules](https://github.com/opengrep/opengrep-rules) (pinned commit, LGPL-2.1 + Commons Clause:
  free for internal use, may not be resold). All Python taint rules are included; pattern rules that duplicate
  ShellCheck/Bandit/clang-tidy are excluded.

## Image security and supply chain

- Base `ubuntu:24.04` pinned by digest; every downloaded artifact (Node.js, ShellCheck, Opengrep, Cppcheck and
  Gitleaks sources, Opengrep rules) is verified against a SHA-256 checksum in the [Dockerfile](.scanner/Dockerfile).
- No compiler toolchain beyond clang (no gcc/build-essential); `tini` as PID 1; analysis runs as the workspace
  owner (never root unless the workspace itself is root-owned); `pip` and `npm` kept for derived images.
- Gitleaks is rebuilt from its release source with a current Go toolchain and patched modules, because the
  upstream binary embeds vulnerable Go libraries.
- Every build: unit tests → image build → end-to-end test ([tests/e2e/run.sh](tests/e2e/run.sh)) → Trivy
  vulnerability scan (publishing is blocked by fixable CRITICAL findings; results in the Security tab) → push with
  SBOM and SLSA provenance attestations.
- Third-party actions are pinned by commit SHA; Dependabot updates actions and the base image weekly.

## Releasing

Push a tag `vX.Y.Z` → images `X.Y.Z`, `X.Y`, `X` are published. Update the default `image` in
[`scan.yml`](.github/workflows/scan.yml) and move the `v1` tag so callers using `@v1` get the new version.

## Development

```bash
python3 -m unittest discover -s tests -v
shellcheck .scanner/entrypoint.sh
```
