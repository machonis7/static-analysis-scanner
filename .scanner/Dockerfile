# syntax=docker/dockerfile:1
# Unified static scanner image.
#
# Reproducibility: the base image is pinned by digest, every tool by version, and every
# downloaded artifact is verified against a SHA-256 checksum. Bump deliberately (Dependabot
# updates the base digest in all three stages; tool versions are bumped together with their checksums).
# Platform: linux/amd64.

# ---------------------------------------------------------------------------
# Cppcheck (built from source for native SARIF output and the MISRA addon)
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS cppcheck-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates cmake curl g++ ninja-build \
    && rm -rf /var/lib/apt/lists/*

ARG CPPCHECK_VERSION=2.22.0
ARG CPPCHECK_SHA256=d74945deb2d50393430e07596b766f8a779512c7f60dac2a30ea64e059ece57b
RUN curl -fsSL "https://github.com/danmar/cppcheck/archive/refs/tags/${CPPCHECK_VERSION}.tar.gz" -o /tmp/cppcheck.tar.gz \
    && echo "${CPPCHECK_SHA256}  /tmp/cppcheck.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/cppcheck.tar.gz -C /tmp \
    && cmake -S "/tmp/cppcheck-${CPPCHECK_VERSION}" -B /tmp/cppcheck-build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DFILESDIR=/usr/local/share/Cppcheck \
    && cmake --build /tmp/cppcheck-build -j"$(nproc)" \
    && DESTDIR=/opt/cppcheck-install cmake --install /tmp/cppcheck-build \
    && strip /opt/cppcheck-install/usr/local/bin/cppcheck \
    && rm -rf /tmp/cppcheck*

# ---------------------------------------------------------------------------
# Downloaded tools (checksum-verified) and Opengrep community rules
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS downloads
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
    && rm -rf /var/lib/apt/lists/*

ARG NODE_VERSION=22.23.5
ARG NODE_SHA256=cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8
ARG JSCPD_VERSION=4.3.0
ARG SHELLCHECK_VERSION=0.12.0
ARG SHELLCHECK_SHA256=28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OPENGREP_VERSION=2.1.0
ARG OPENGREP_SHA256=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_RULES_SHA=f1d2b562b414783763fd02a6ed2736eaed622efa
ARG OPENGREP_RULES_SHA256=9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /tmp/dl
# Node.js is only the runtime for jscpd: npm, corepack, headers and docs are dropped.
RUN fetch() { curl -fsSL "$1" -o "$2" && echo "$3  $2" | sha256sum -c -; } \
    && export PATH="/out/node/bin:${PATH}" \
    && mkdir -p /out/bin /out/node /out/rules \
    && fetch "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" node.tar.xz "${NODE_SHA256}" \
    && tar -xJf node.tar.xz -C /out/node --strip-components=1 \
    && /out/node/bin/npm install -g --prefix /out/jscpd --omit=dev --no-audit --no-fund "jscpd@${JSCPD_VERSION}" \
    && rm -rf /out/node/lib/node_modules /out/node/include /out/node/share /out/node/bin/npm /out/node/bin/npx \
        /out/node/bin/corepack /out/node/*.md /out/node/LICENSE \
    && find /out/jscpd -type f \( -name '*.md' -o -name '*.map' -o -name '*.ts' \) -delete \
    && fetch "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz" shellcheck.tar.xz "${SHELLCHECK_SHA256}" \
    && tar -xJf shellcheck.tar.xz && install -m 0755 "shellcheck-v${SHELLCHECK_VERSION}/shellcheck" /out/bin/shellcheck \
    && fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" gitleaks.tar.gz "${GITLEAKS_SHA256}" \
    && tar -xzf gitleaks.tar.gz gitleaks && install -m 0755 gitleaks /out/bin/gitleaks \
    && fetch "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_x86" opengrep "${OPENGREP_SHA256}" \
    && install -m 0755 opengrep /out/bin/opengrep \
    && fetch "https://github.com/opengrep/opengrep-rules/archive/${OPENGREP_RULES_SHA}.tar.gz" rules.tar.gz "${OPENGREP_RULES_SHA256}" \
    && mkdir -p rules && tar -xzf rules.tar.gz -C rules --strip-components=1 \
    && rm -rf /tmp/dl/*.tar.* /tmp/dl/opengrep /tmp/dl/gitleaks /tmp/dl/shellcheck-*

COPY .scanner/registry-rules.txt /tmp/registry-rules.txt
WORKDIR /tmp/dl/rules
RUN { grep -rlE '^\s*mode:\s*taint' python --include='*.yaml' | grep -vE '\.test\.yaml$|\.fixed\.' ; \
      grep -vE '^\s*(#|$)' /tmp/registry-rules.txt ; } \
    | while read -r rule; do mkdir -p "/out/rules/$(dirname "${rule}")" && cp "${rule}" "/out/rules/${rule}"; done \
    && cp LICENSE /out/rules/LICENSE

# ---------------------------------------------------------------------------
# Final image
# ---------------------------------------------------------------------------
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

ARG SCANNER_VERSION=dev
ARG LLVM_VERSION=18
ARG RUFF_VERSION=0.17.6
ARG BANDIT_VERSION=1.9.4
ARG VULTURE_VERSION=2.16

LABEL org.opencontainers.image.title="unified-static-scanner" \
      org.opencontainers.image.source="https://github.com/machonis7/static-analysis-scanner" \
      org.opencontainers.image.description="PR-native static analysis for C/C++, Python and Bash (memory safety, UB, taint, standards, quality, secrets, duplication)" \
      org.opencontainers.image.version="${SCANNER_VERSION}" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    SCANNER_VERSION=${SCANNER_VERSION} \
    PATH="/opt/scanner-venv/bin:/opt/jscpd/bin:/opt/node/bin:/usr/local/bin:${PATH}" \
    CC=clang \
    CXX=clang++ \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# No gcc/build-essential: clang is the compiler for CMake configure; libstdc++/libc headers
# keep the analysis identical to a GCC-based build environment.
RUN apt-get update && apt-get install -y --no-install-recommends \
        binutils \
        ca-certificates \
        "clang-${LLVM_VERSION}" \
        "clang-tidy-${LLVM_VERSION}" \
        cmake \
        git \
        jq \
        libc6-dev \
        libstdc++-13-dev \
        ninja-build \
        python3 \
        python3-venv \
        tini \
    && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* /usr/share/info/* \
    && ln -sf "/usr/bin/clang-tidy-${LLVM_VERSION}" /usr/local/bin/clang-tidy \
    && ln -sf "/usr/bin/clang-${LLVM_VERSION}" /usr/local/bin/clang \
    && ln -sf "/usr/bin/clang++-${LLVM_VERSION}" /usr/local/bin/clang++

RUN python3 -m venv /opt/scanner-venv \
    && /opt/scanner-venv/bin/pip install --no-cache-dir \
        "ruff==${RUFF_VERSION}" \
        "bandit[sarif]==${BANDIT_VERSION}" \
        "vulture==${VULTURE_VERSION}" \
    && /opt/scanner-venv/bin/pip uninstall -y pip \
    && find /opt/scanner-venv -type d -name '__pycache__' -prune -exec rm -rf {} +

COPY --from=cppcheck-builder /opt/cppcheck-install/usr/local /usr/local
COPY --from=downloads /out/node /opt/node
COPY --from=downloads /out/jscpd /opt/jscpd
COPY --from=downloads /out/bin/ /usr/local/bin/
COPY --from=downloads /out/rules /opt/scanner/rules/registry
COPY .scanner/rules /opt/scanner/rules/custom
COPY .scanner/gitleaks.toml /opt/scanner/gitleaks.toml
COPY --chmod=0755 .scanner/to_sarif.py /usr/local/bin/to_sarif.py
COPY --chmod=0755 .scanner/entrypoint.sh /usr/local/bin/entrypoint.sh

# Self-test: every tool starts and the rule set is valid.
RUN mkdir -p /tmp/empty \
    && opengrep scan --validate --config /opt/scanner/rules /tmp/empty \
    && clang-tidy --version && clang++ --version && cppcheck --version \
    && ruff --version && bandit --version && vulture --version \
    && shellcheck --version && gitleaks version && jscpd --version \
    && test -f /usr/local/share/Cppcheck/addons/misra.py \
    && rm -rf /tmp/empty /root/.opengrep /root/.semgrep

# Runs as an unprivileged user. In CI pass `--user "$(id -u):$(id -g)"` so reports written
# to the mounted workspace belong to the caller (the reusable workflow does this).
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin scanner
USER 10001:10001
WORKDIR /workspace

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
