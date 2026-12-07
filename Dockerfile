# JMo Security Suite - Docker Image
# Base: Ubuntu 24.04 with every scanner in scripts/core/tool_registry.py TOOL_MATRIX
# pre-installed, plus the OPA policy engine | Multi-arch: amd64, arm64

#
# Stage 1: Builder - Download and extract tools
#
FROM ubuntu:24.04 AS builder

ARG TARGETARCH

# Each scanner's licence files go to /licenses/<tool>/, which the runtime stage
# copies to /usr/share/doc/jmo-security/scanners/ (#1830). Most release archives
# carry them; for a bare binary they are fetched from the repository at the
# pinned tag. A copyleft tool also gets SOURCE.txt, naming its version and where
# its source is. Every step fails the build if its licence file is missing.
# Install download dependencies (curl for downloads, unzip for nuclei, xz for shellcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    unzip \
    xz-utils \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Download TruffleHog (Secrets - working tree and git history)
RUN TRUFFLEHOG_VERSION="3.100.1" && \
    TRUFFLEHOG_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "amd64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_${TRUFFLEHOG_ARCH}.tar.gz" \
    -o /tmp/trufflehog.tar.gz && \
    gzip -t /tmp/trufflehog.tar.gz && \
    tar -xzf /tmp/trufflehog.tar.gz -C /tmp && \
    mv /tmp/trufflehog /usr/local/bin/trufflehog && \
    chmod +x /usr/local/bin/trufflehog && \
    mkdir -p /licenses/trufflehog && \
    mv /tmp/LICENSE /licenses/trufflehog/LICENSE && \
    printf '%s\n' "trufflehog ${TRUFFLEHOG_VERSION}, the release binary from" \
        "https://github.com/trufflesecurity/trufflehog/releases/tag/v${TRUFFLEHOG_VERSION}" \
        "Its complete source code at that version:" \
        "https://github.com/trufflesecurity/trufflehog/tree/v${TRUFFLEHOG_VERSION}" \
        > /licenses/trufflehog/SOURCE.txt

# Download Gitleaks (Secrets - working tree and git history); amd64 is "x64"
RUN GITLEAKS_VERSION="8.30.1" && \
    GITLEAKS_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "x64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GITLEAKS_ARCH}.tar.gz" \
    -o /tmp/gitleaks.tar.gz && \
    gzip -t /tmp/gitleaks.tar.gz && \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && \
    chmod +x /usr/local/bin/gitleaks && \
    mkdir -p /licenses/gitleaks && \
    tar -xzf /tmp/gitleaks.tar.gz -C /licenses/gitleaks LICENSE

# Download Syft (SBOM)
RUN SYFT_VERSION="1.57.2" && \
    SYFT_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "amd64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${SYFT_ARCH}.tar.gz" \
    -o /tmp/syft.tar.gz && \
    gzip -t /tmp/syft.tar.gz && \
    tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft && \
    mkdir -p /licenses/syft && \
    tar -xzf /tmp/syft.tar.gz -C /licenses/syft LICENSE

# Download Trivy (SCA + Vuln)
RUN TRIVY_VERSION="0.74.0" && \
    TRIVY_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "ARM64" || echo "64bit") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz" \
    -o /tmp/trivy.tar.gz && \
    gzip -t /tmp/trivy.tar.gz && \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy && \
    mkdir -p /licenses/trivy && \
    tar -xzf /tmp/trivy.tar.gz -C /licenses/trivy LICENSE && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/aquasecurity/trivy/v${TRIVY_VERSION}/NOTICE" \
    -o /licenses/trivy/NOTICE

# Download Hadolint (Dockerfile)
RUN HADOLINT_VERSION="2.15.1" && \
    HADOLINT_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "x86_64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-Linux-${HADOLINT_ARCH}" \
    -o /usr/local/bin/hadolint && \
    chmod +x /usr/local/bin/hadolint && \
    mkdir -p /licenses/hadolint && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/hadolint/hadolint/v${HADOLINT_VERSION}/LICENSE" \
    -o /licenses/hadolint/LICENSE && \
    printf '%s\n' "hadolint ${HADOLINT_VERSION}, the release binary from" \
        "https://github.com/hadolint/hadolint/releases/tag/v${HADOLINT_VERSION}" \
        "Its complete source code at that version:" \
        "https://github.com/hadolint/hadolint/tree/v${HADOLINT_VERSION}" \
        > /licenses/hadolint/SOURCE.txt

# Download shfmt (Shell formatting)
RUN SHFMT_VERSION="3.14.1" && \
    SHFMT_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "amd64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/mvdan/sh/releases/download/v${SHFMT_VERSION}/shfmt_v${SHFMT_VERSION}_linux_${SHFMT_ARCH}" \
    -o /usr/local/bin/shfmt && \
    chmod +x /usr/local/bin/shfmt && \
    mkdir -p /licenses/shfmt && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/mvdan/sh/v${SHFMT_VERSION}/LICENSE" \
    -o /licenses/shfmt/LICENSE

# Download OWASP ZAP (DAST)
RUN ZAP_VERSION="2.17.0" && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
    -o /tmp/zap.tar.gz && \
    gzip -t /tmp/zap.tar.gz && \
    tar -xzf /tmp/zap.tar.gz -C /opt && \
    mv /opt/ZAP_${ZAP_VERSION} /opt/zaproxy

# Download Nuclei (DAST + API Security)
RUN NUCLEI_VERSION="3.11.1" && \
    TARGETARCH=$(dpkg --print-architecture) && \
    NUCLEI_ARCH=$(case ${TARGETARCH} in amd64) echo "amd64";; arm64) echo "arm64";; *) echo "amd64";; esac) && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NUCLEI_ARCH}.zip" \
    -o /tmp/nuclei.zip && \
    unzip -t /tmp/nuclei.zip > /dev/null && \
    unzip -q /tmp/nuclei.zip -d /usr/local/bin && \
    chmod +x /usr/local/bin/nuclei && \
    mkdir -p /licenses/nuclei && \
    unzip -q /tmp/nuclei.zip LICENSE.md -d /licenses/nuclei && \
    rm /tmp/nuclei.zip && \
    nuclei -update-templates -tl cves,misconfigurations,exposures,vulnerabilities,apis -silent

# Download OPA (Policy-as-Code engine)
RUN OPA_VERSION="1.23.0" && \
    OPA_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "amd64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/open-policy-agent/opa/releases/download/v${OPA_VERSION}/opa_linux_${OPA_ARCH}_static" \
    -o /usr/local/bin/opa && \
    chmod +x /usr/local/bin/opa && \
    mkdir -p /licenses/opa && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/open-policy-agent/opa/v${OPA_VERSION}/LICENSE" \
    -o /licenses/opa/LICENSE

# Download ShellCheck (pinned version instead of apt)
RUN SHELLCHECK_VERSION="0.11.0" && \
    SHELLCHECK_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "aarch64" || echo "x86_64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.${SHELLCHECK_ARCH}.tar.xz" \
    -o /tmp/shellcheck.tar.xz && \
    xz -t /tmp/shellcheck.tar.xz && \
    tar -xJf /tmp/shellcheck.tar.xz -C /tmp && \
    mv /tmp/shellcheck-v${SHELLCHECK_VERSION}/shellcheck /usr/local/bin/shellcheck && \
    chmod +x /usr/local/bin/shellcheck && \
    mkdir -p /licenses/shellcheck && \
    mv /tmp/shellcheck-v${SHELLCHECK_VERSION}/LICENSE.txt /licenses/shellcheck/LICENSE.txt && \
    printf '%s\n' "shellcheck ${SHELLCHECK_VERSION}, the release binary from" \
        "https://github.com/koalaman/shellcheck/releases/tag/v${SHELLCHECK_VERSION}" \
        "Its complete source code at that version:" \
        "https://github.com/koalaman/shellcheck/tree/v${SHELLCHECK_VERSION}" \
        > /licenses/shellcheck/SOURCE.txt

# Download zizmor (GitHub Actions); assets are named by target triple, no version
RUN ZIZMOR_VERSION="1.33.1" && \
    ZIZMOR_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "aarch64" || echo "x86_64") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/zizmorcore/zizmor/releases/download/v${ZIZMOR_VERSION}/zizmor-${ZIZMOR_ARCH}-unknown-linux-gnu.tar.gz" \
    -o /tmp/zizmor.tar.gz && \
    gzip -t /tmp/zizmor.tar.gz && \
    tar -xzf /tmp/zizmor.tar.gz -C /usr/local/bin zizmor && \
    chmod +x /usr/local/bin/zizmor && \
    mkdir -p /licenses/zizmor && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/zizmorcore/zizmor/v${ZIZMOR_VERSION}/LICENSE" \
    -o /licenses/zizmor/LICENSE

# Download opengrep (SAST); a static binary named by arch, no archive, no
# version in the name. No checksum file is published: each asset
# has a cosign .sig and .cert beside it, which this build does not check.
RUN OPENGREP_VERSION="2.1.0" && \
    OPENGREP_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "aarch64" || echo "x86") && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${OPENGREP_ARCH}" \
    -o /usr/local/bin/opengrep && \
    chmod +x /usr/local/bin/opengrep && \
    mkdir -p /licenses/opengrep && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/opengrep/opengrep/v${OPENGREP_VERSION}/LICENSE" \
    -o /licenses/opengrep/LICENSE && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/opengrep/opengrep/v${OPENGREP_VERSION}/COPYRIGHT" \
    -o /licenses/opengrep/COPYRIGHT && \
    printf '%s\n' "opengrep ${OPENGREP_VERSION}, the release binary from" \
        "https://github.com/opengrep/opengrep/releases/tag/v${OPENGREP_VERSION}" \
        "Its complete source code at that version:" \
        "https://github.com/opengrep/opengrep/tree/v${OPENGREP_VERSION}" \
        > /licenses/opengrep/SOURCE.txt

# Download osv-scanner (dependency lockfiles); a raw binary, so it is checked
# against the release's SHA256SUMS before use. The image carries no offline
# database: `jmo tools update` fetches it into ~/.jmo/osv-db
RUN OSV_SCANNER_VERSION="2.7.1" && \
    OSV_SCANNER_ARCH=$([ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "amd64") && \
    OSV_SCANNER_ASSET="osv-scanner_linux_${OSV_SCANNER_ARCH}" && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/${OSV_SCANNER_ASSET}" \
    -o "/tmp/${OSV_SCANNER_ASSET}" && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_SHA256SUMS" \
    -o /tmp/osv-scanner_SHA256SUMS && \
    awk -v f="${OSV_SCANNER_ASSET}" '$2 == f {print $1 "  /tmp/" f}' /tmp/osv-scanner_SHA256SUMS > /tmp/osv-scanner.sha256 && \
    test -s /tmp/osv-scanner.sha256 && \
    sha256sum -c /tmp/osv-scanner.sha256 && \
    mv "/tmp/${OSV_SCANNER_ASSET}" /usr/local/bin/osv-scanner && \
    chmod +x /usr/local/bin/osv-scanner && \
    mkdir -p /licenses/osv-scanner && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "https://raw.githubusercontent.com/google/osv-scanner/v${OSV_SCANNER_VERSION}/LICENSE" \
    -o /licenses/osv-scanner/LICENSE

#
# Stage 2: Runtime - Complete runtime environment with ALL tools
#
FROM ubuntu:24.04 AS runtime

LABEL org.opencontainers.image.title="JMo Security Suite"
LABEL org.opencontainers.image.description="Terminal-first security audit toolkit: every TOOL_MATRIX scanner plus the OPA policy engine"
# org.opencontainers.image.version is set after this stage's last RUN, from the
# JMO_VERSION build argument (#1341).
LABEL org.opencontainers.image.authors="James Moceri <general@jmogaming.com>"
LABEL org.opencontainers.image.url="https://jmotools.com"
LABEL org.opencontainers.image.source="https://github.com/jimmy058910/jmo-security-repo"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"

# Prevent interactive prompts during apt installation
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PATH="/root/.local/bin:${PATH}" \
    DOCKER_CONTAINER=1

# Install ONLY runtime dependencies (no wget, tar, build-essential)
# Combined in single RUN to reduce layers, with aggressive cache cleanup
# Java is for ZAP.
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    git \
    ca-certificates \
    jq \
    openjdk-17-jre-headless \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Git history (G1): a mounted repository belongs to another UID (a CI runner's
# 1001; this image runs as 1000), and git refuses it as "dubious ownership", so
# every scan here skipped the secrets in its history. Trust every directory:
# the image reads what it is handed, and git then honours that repository's
# own .git/config (decided 2026-09-26; docs/KNOWN_LIMITATIONS.md).
RUN git config --system --add safe.directory '*'

# Man pages and locales go. /usr/share/doc and the Java runtime's legal/ stay:
# they hold the licence notices of the packages installed above (#1830).
RUN rm -rf /usr/lib/jvm/java-17-openjdk-*/man \
    /usr/share/man \
    /usr/share/locale

# Install Python security tools (pip)
# Install build deps temporarily for packages that may need compilation
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    g++ \
    python3-dev \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# checkov in a virtual environment of its own (#1436), the shape `jmo tools
# install` gives it. Installed over the system's packages, it needs pip to
# replace a Debian-packaged dependency, which pip cannot uninstall: an Ubuntu
# 26.04 base failed here on `packaging` ("no RECORD file"). A venv never has to.
RUN python3 -m venv /opt/checkov && \
    /opt/checkov/bin/pip install --no-cache-dir checkov==3.4.11 && \
    ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov && \
    checkov --version && \
    echo "✓ checkov installed"

RUN python3 -m pip install --no-cache-dir --break-system-packages ruff==0.17.6 && \
    echo "✓ ruff installed"

# Clean up build dependencies to reduce image size
RUN apt-get update && apt-get purge -y gcc g++ python3-dev libffi-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/* \
    && find /usr/local/lib/python3* /opt/checkov -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true \
    && find /usr/local/lib/python3* /opt/checkov -type f -name '*.pyc' -delete 2>/dev/null || true

# Copy compiled binaries from builder stage
COPY --from=builder /usr/local/bin/trufflehog /usr/local/bin/trufflehog
COPY --from=builder /usr/local/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=builder /usr/local/bin/syft /usr/local/bin/syft
COPY --from=builder /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=builder /usr/local/bin/hadolint /usr/local/bin/hadolint
COPY --from=builder /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=builder /usr/local/bin/shfmt /usr/local/bin/shfmt
COPY --from=builder /usr/local/bin/opa /usr/local/bin/opa
COPY --from=builder /usr/local/bin/shellcheck /usr/local/bin/shellcheck
COPY --from=builder /usr/local/bin/zizmor /usr/local/bin/zizmor
COPY --from=builder /usr/local/bin/opengrep /usr/local/bin/opengrep
COPY --from=builder /usr/local/bin/osv-scanner /usr/local/bin/osv-scanner
COPY --from=builder /opt/zaproxy /opt/zaproxy
# Their licence files (#1830). ZAP's are in /opt/zaproxy/license/, from its archive.
COPY --from=builder /licenses /usr/share/doc/jmo-security/scanners

# Binary stripping (Phase 1 optimization: 15 MB savings)
RUN strip /usr/local/bin/trufflehog \
    /usr/local/bin/syft \
    /usr/local/bin/trivy \
    /usr/local/bin/hadolint \
    /usr/local/bin/nuclei \
    /usr/local/bin/opa \
    2>/dev/null || true

# Create a symlink for easier invocation
RUN ln -s /opt/zaproxy/zap.sh /usr/local/bin/zap && \
    chmod +x /usr/local/bin/zap

# Create working directory
WORKDIR /scan

# =============================================================================
# CACHE OPTIMIZATION: Use .dockerignore to minimize context (Phase 2)
# This reduces context transfer time and improves cache efficiency
# Combined with GitHub Actions cache-from/cache-to for layer caching
# =============================================================================
COPY . /opt/jmo-security/

# Copy default config to WORKDIR
RUN cp /opt/jmo-security/jmo.yml /scan/jmo.yml

# Install JMo Security Suite with the yara extra, the YARA engine (#1577): the
# image is the way on platforms yara-x publishes no wheel for.
# Clean up pip cache and bytecode immediately after install (Phase 1: 40 MB savings)
RUN python3 -m pip install --no-cache-dir --break-system-packages -e "/opt/jmo-security[yara]" && \
    find /usr/local/lib/python3* -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true && \
    find /usr/local/lib/python3* -type f -name '*.pyc' -delete 2>/dev/null || true

# yara-x's rules (#1282): the engine ships no detection content, and with no
# rules it reports every scan clean. Fetched by the command a user runs, `jmo
# tools install yara-x` (pinned commit, its content checked before extraction,
# retried like every download here, non-DRL rules dropped, manifest written),
# under a scratch HOME, then moved
# out of ~/.jmo: that is the documented persistence mount, and a volume there
# hides whatever the image put beneath it. scripts/core/paths.py reads
# /opt/jmo/yara-rules whenever ~/.jmo/yara-rules is absent. Root's and
# world-readable: any --user can read the rules, and none can replace them.
RUN HOME=/tmp/jmo-rules-home jmo tools install yara-x && \
    mkdir -p /opt/jmo && \
    mv /tmp/jmo-rules-home/.jmo/yara-rules /opt/jmo/yara-rules && \
    rm -rf /tmp/jmo-rules-home && \
    chmod -R a+rX /opt/jmo

# Verify every scanner and the policy engine are installed and accessible.
# yara-x is checked with an empty HOME, as under an empty ~/.jmo mount, so it
# can only be ready by reading the image's rules.
RUN echo "=== Verifying tools ===" && \
    python3 --version && \
    jmo --help > /dev/null && \
    python3 -c "from scripts.core.schema_validator import load_schema; load_schema()" && \
    jmo tools --help > /dev/null && \
    trufflehog --version && \
    XDG_CACHE_HOME=/tmp/opengrep-cache opengrep --version && \
    rm -rf /tmp/opengrep-cache /root/.opengrep && \
    syft version && \
    trivy --version && \
    checkov --version && \
    hadolint --version && \
    zap -version && \
    nuclei -version && \
    python3 -c "import yara_x" && \
    mkdir /tmp/jmo-empty-home && \
    HOME=/tmp/jmo-empty-home jmo tools check yara-x && \
    rm -rf /tmp/jmo-empty-home && \
    shellcheck --version && \
    shfmt --version && \
    opa version && \
    echo "=== All tools verified ==="

# Create non-root user and set ownership (Security best practice)
# Note: Ubuntu 24.04 pre-creates 'ubuntu' user with UID 1000, must remove first
# /home/jmo/.jmo must exist, owned by jmo: an empty named volume mounted there
# (DOCKER_README's osv-scanner database setup) takes this directory's
# ownership, and without it comes up root:root and unwritable. So must
# /home/jmo/.cache/trivy, DOCKER_README's trivy-cache volume (#1375): mount it
# with -v trivy-cache:/home/jmo/.cache/trivy. The image declares no VOLUME:
# the root one it had was never used, and made an anonymous volume per run.
RUN userdel -r ubuntu 2>/dev/null || true && \
    useradd -m -u 1000 -s /bin/bash jmo && \
    mkdir -p /root/.local /home/jmo/.cache/trivy /home/jmo/.jmo /home/jmo/.local && \
    chown -R jmo:jmo /opt/jmo-security /scan /root/.local /home/jmo && \
    chmod -R 755 /opt/jmo-security

# The image's version label (#1341), from the build argument JMO_VERSION:
# release.yml, the Makefile's docker-build targets and `jmo build` pass
# pyproject.toml's version. Built without it, the label says unknown rather
# than a wrong number.
# Declared after the last RUN on purpose: every RUN after an ARG sees it as an
# environment variable, so a new value runs every later RUN again, even one
# that does not name it. Each release builds with a new version, and with the
# ARG near the top of this stage each build would install everything again.
ARG JMO_VERSION=unknown
LABEL org.opencontainers.image.version="${JMO_VERSION}"

# Update PATH environment variable for non-root user
# Set DOCKER_CONTAINER=1 to enable Docker-specific behaviors (skip first-run prompts)
ENV PATH="/home/jmo/.local/bin:${PATH}" \
    DOCKER_CONTAINER=1

# Switch to non-root user
USER jmo

# Set default entrypoint to jmo CLI
ENTRYPOINT ["jmo"]

# Default command: show help
CMD ["--help"]

# Health check: verify jmo command works
# Exec form with an explicit shell. hadolint 2.15.0 extended DL3025 to cover
# HEALTHCHECK, and this probe genuinely needs a shell for the redirect and the
# `||`. Naming /bin/sh keeps the behaviour identical to the shell form Docker
# would otherwise have wrapped it in.
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["/bin/sh", "-c", "jmo --help > /dev/null || exit 1"]

# Usage examples (documented in metadata):
# Basic scan:
# docker run --rm -v $(pwd):/scan ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan --results-dir /scan/results
#
# Usage: docker run --rm -v "$(pwd)/.jmo:/scan/.jmo" -v "$(pwd):/scan" \
#   ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan --fail-on HIGH
# The .jmo mount persists the SQLite history DB between runs so `jmo history`, `jmo diff`, and `jmo trends` work.
#
# CI mode with caching (30s faster on subsequent runs):
# docker run --rm -v $(pwd):/scan -v trivy-cache:/home/jmo/.cache/trivy \
#   ghcr.io/jimmy058910/jmo-security:latest ci --repo /scan --fail-on HIGH
#
# Size optimizations:
# - Multi-stage builds: download tooling stays in the builder stage
# - Nuclei template filtering, Python bytecode cleanup, binary stripping, Java cleanup, Git metadata exclusion
# - Volume mounting: Use -v trivy-cache:/home/jmo/.cache/trivy for persistent caching
