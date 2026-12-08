# syntax=docker/dockerfile:1
# Unified static scanner image. Every tool version is pinned for reproducible results;
# bump versions deliberately and release a new image tag.
ARG UBUNTU_VERSION=24.04

# ---------------------------------------------------------------------------
# Cppcheck (built from source for native SARIF output and the MISRA addon)
# ---------------------------------------------------------------------------
FROM ubuntu:${UBUNTU_VERSION} AS cppcheck-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates cmake curl g++ ninja-build \
    && rm -rf /var/lib/apt/lists/*

ARG CPPCHECK_VERSION=2.22.0
RUN curl -fsSL "https://github.com/danmar/cppcheck/archive/refs/tags/${CPPCHECK_VERSION}.tar.gz" -o /tmp/cppcheck.tar.gz \
    && tar -xzf /tmp/cppcheck.tar.gz -C /tmp \
    && cmake -S "/tmp/cppcheck-${CPPCHECK_VERSION}" -B /tmp/cppcheck-build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DFILESDIR=/usr/local/share/Cppcheck \
        -DBUILD_TESTS=OFF \
    && cmake --build /tmp/cppcheck-build -j"$(nproc)" \
    && DESTDIR=/opt/cppcheck-install cmake --install /tmp/cppcheck-build \
    && rm -rf /tmp/cppcheck*

# ---------------------------------------------------------------------------
# Opengrep community rules (curated subset, pinned commit; LGPL-2.1 + Commons Clause)
# ---------------------------------------------------------------------------
FROM ubuntu:${UBUNTU_VERSION} AS rules
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
ARG OPENGREP_RULES_SHA=f1d2b562b414783763fd02a6ed2736eaed622efa
COPY .scanner/registry-rules.txt /tmp/registry-rules.txt
RUN mkdir -p /src /out \
    && curl -fsSL "https://github.com/opengrep/opengrep-rules/archive/${OPENGREP_RULES_SHA}.tar.gz" \
        | tar -xz -C /src --strip-components=1 \
    && cd /src \
    && { grep -rlE '^\s*mode:\s*taint' python --include='*.yaml' | grep -vE '\.test\.yaml$|\.fixed\.' ; \
         grep -vE '^\s*(#|$)' /tmp/registry-rules.txt ; } \
       | while read -r rule; do mkdir -p "/out/$(dirname "${rule}")" && cp "${rule}" "/out/${rule}"; done \
    && cp /src/LICENSE /out/LICENSE

# ---------------------------------------------------------------------------
# Final image
# ---------------------------------------------------------------------------
FROM ubuntu:${UBUNTU_VERSION}

ARG SCANNER_VERSION=dev
ARG LLVM_VERSION=18
ARG NODE_VERSION=22.23.5
ARG JSCPD_VERSION=4.3.0
ARG RUFF_VERSION=0.17.6
ARG BANDIT_VERSION=1.9.4
ARG VULTURE_VERSION=2.16
ARG SHELLCHECK_VERSION=0.12.0
ARG GITLEAKS_VERSION=8.30.1
ARG OPENGREP_VERSION=2.1.0

LABEL org.opencontainers.image.source="https://github.com/machonis7/static-analysis-scanner" \
      org.opencontainers.image.description="Unified PR-native static analysis scanner (C/C++, Python, Bash, taint, secrets, duplication)" \
      org.opencontainers.image.version="${SCANNER_VERSION}"

ENV DEBIAN_FRONTEND=noninteractive \
    SCANNER_VERSION=${SCANNER_VERSION} \
    PATH="/opt/scanner-venv/bin:/opt/node/bin:/usr/local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        "clang-${LLVM_VERSION}" \
        "clang-tidy-${LLVM_VERSION}" \
        cmake \
        curl \
        git \
        jq \
        ninja-build \
        python3 \
        python3-venv \
        xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf "/usr/bin/clang-tidy-${LLVM_VERSION}" /usr/local/bin/clang-tidy \
    && ln -sf "/usr/bin/clang-${LLVM_VERSION}" /usr/local/bin/clang \
    && ln -sf "/usr/bin/clang++-${LLVM_VERSION}" /usr/local/bin/clang++

COPY --from=cppcheck-builder /opt/cppcheck-install/usr/local /usr/local

RUN python3 -m venv /opt/scanner-venv \
    && /opt/scanner-venv/bin/pip install --no-cache-dir \
        "ruff==${RUFF_VERSION}" \
        "bandit[sarif]==${BANDIT_VERSION}" \
        "vulture==${VULTURE_VERSION}"

RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
        amd64) node_arch=x64;   sc_arch=x86_64;  gl_arch=x64;   og_arch=x86 ;; \
        arm64) node_arch=arm64; sc_arch=aarch64; gl_arch=arm64; og_arch=aarch64 ;; \
        *) echo "Unsupported architecture" >&2; exit 1 ;; \
    esac; \
    mkdir -p /opt/node; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" \
        | tar -xJ -C /opt/node --strip-components=1; \
    npm install -g "jscpd@${JSCPD_VERSION}"; \
    npm cache clean --force; \
    curl -fsSL "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.${sc_arch}.tar.xz" \
        | tar -xJ -C /tmp; \
    install -m 0755 "/tmp/shellcheck-v${SHELLCHECK_VERSION}/shellcheck" /usr/local/bin/shellcheck; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz" \
        | tar -xz -C /usr/local/bin gitleaks; \
    curl -fsSL "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${og_arch}" \
        -o /usr/local/bin/opengrep; \
    chmod 0755 /usr/local/bin/gitleaks /usr/local/bin/opengrep; \
    rm -rf /tmp/shellcheck-*

COPY .scanner/gitleaks.toml /opt/scanner/gitleaks.toml
COPY .scanner/rules /opt/scanner/rules/custom
COPY --from=rules /out /opt/scanner/rules/registry
COPY .scanner/to_sarif.py /usr/local/bin/to_sarif.py
COPY .scanner/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/to_sarif.py /usr/local/bin/entrypoint.sh \
    && mkdir -p /tmp/empty \
    && opengrep scan --validate --config /opt/scanner/rules /tmp/empty \
    && clang-tidy --version && cppcheck --version && ruff --version && bandit --version \
    && vulture --version && shellcheck --version && gitleaks version && jscpd --version \
    && test -f /usr/local/share/Cppcheck/addons/misra.py

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
