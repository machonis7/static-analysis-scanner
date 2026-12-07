FROM ubuntu:24.04 AS cppcheck-builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    cmake \
    curl \
    g++ \
    ninja-build \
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


FROM ubuntu:24.04

LABEL org.opencontainers.image.source="https://github.com/machonis7/static-analysis-scanner"
LABEL org.opencontainers.image.description="Unified PR-native static analysis scanner (C/C++, Python, Bash, Secrets, Duplication)"

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/opt/scanner-venv/bin:/usr/local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    clang \
    clang-tidy \
    cmake \
    curl \
    git \
    gnupg \
    jq \
    ninja-build \
    python3 \
    python3-pip \
    python3-venv \
    shellcheck \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Install Cppcheck >= 2.16 for native --output-format=sarif support
COPY --from=cppcheck-builder /opt/cppcheck-install/usr/local /usr/local

# Install Python analyzers (Ruff + Bandit with SARIF support)
RUN python3 -m venv /opt/scanner-venv \
    && /opt/scanner-venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/scanner-venv/bin/pip install --no-cache-dir \
        "ruff>=0.8.0" \
        "bandit[sarif]>=1.8.0"

# Install jscpd for cross-language copy-paste detection (built-in SARIF reporter)
RUN npm install -g jscpd@4 \
    && npm cache clean --force

# Install Gitleaks CLI
ARG GITLEAKS_VERSION=8.30.1
RUN arch="$(dpkg --print-architecture)" \
    && case "${arch}" in \
        amd64) gl_arch="x64" ;; \
        arm64) gl_arch="arm64" ;; \
        *) echo "Unsupported architecture: ${arch}" && exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz" -o /tmp/gitleaks.tar.gz \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks \
    && rm -f /tmp/gitleaks.tar.gz

COPY .scanner/to_sarif.py /usr/local/bin/to_sarif.py
COPY .scanner/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/to_sarif.py /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
