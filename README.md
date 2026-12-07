# Unified Static Analysis Scanner

PR-native, zero-license-cost static analysis container image (`ghcr.io/machonis7/unified-static-scanner:latest`) replacing SonarQube across **C, C++, Python, and Bash**.

## Included Tools (`ubuntu:24.04`)

- **C/C++:** `clang-tidy` (`clang-analyzer-*`, `bugprone-*`, `cert-*`, `readability-function-cognitive-complexity`) + `Cppcheck` (`2.22.0`, native SARIF output)
- **Python:** `Ruff` (lint, bugs, complexity, security rules) + `Bandit` (`-ll -ii -f sarif`)
- **Bash:** `ShellCheck` (`--severity=warning`, converted to SARIF 2.1.0)
- **Secrets:** `Gitleaks` (scanning PR commit range `${BASE_REF}..HEAD`)
- **Duplication:** `jscpd` (SARIF 2.1.0 report)
