# Installation Guide

Complete reference for installing JMo Security and its external security tools.

## Table of Contents

- [Quick Start](#quick-start)
- [JMo Security Installation](#jmo-security-installation)
- [External Tool Installation](#external-tool-installation)
- [Platform-Specific Guide](#platform-specific-guide)
- [Troubleshooting](#troubleshooting)

---

## Quick Start

**Fastest option (Docker - zero installation):**

```bash
# All tools pre-installed, works on all platforms
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest \
  scan --repo /scan --results-dir /scan/results
```

**Native installation:**

```bash
# 1. Install JMo Security
pip install "jmo-security[yara]"

# 2. Check tool status
jmo tools check

# 3. Install missing tools (cross-platform)
jmo tools install

# 4. Verify installation
jmo tools check
```

Steps 2 to 4 can wait: a first scan offers to install the tools it is missing, and installs them when nobody can answer ([Pre-Scan Tool Checks](USER_GUIDE.md#pre-scan-tool-checks)).

---

## JMo Security Installation

### pip (All Platforms)

```bash
pip install "jmo-security[yara]"
```

`[yara]` adds the engine of the YARA-X scanner. On Alpine and other musl Linux, glibc older than 2.28 or macOS 13, leave it out: YARA-X has no wheel there, and JMo installs and runs without it ([Known Limitations](KNOWN_LIMITATIONS.md#the-yara-x-scanner-runs-only-where-yara-x-has-a-wheel)).

### Winget (Windows)

This repository keeps WinGet manifests for versions 0.9.0 and 1.0.0 only, and no release workflow submits newer ones. Use pip:

```powershell
pip install "jmo-security[yara]"
```

### From Source

```bash
git clone https://github.com/jimmy058910/jmo-security-repo.git
cd jmo-security-repo
pip install -e .
```

---

## External Tool Installation

JMo Security orchestrates the external security tools in the [tool matrix](TOOLS.md#the-tool-matrix), plus OPA for policy-as-code. Use the built-in tool manager or install manually.

### Automated Installation (Recommended)

**Using `jmo tools` (All Platforms):**

```bash
# Check what's installed and what's missing
jmo tools check

# Install missing tools (auto-detects platform)
jmo tools install

# Or install specific tools
jmo tools install trivy opengrep
```

**Installation methods by platform:**

| Platform | Methods (in priority order) |
|----------|----------------------------|
| Linux | pip, binary download |
| macOS | pip, binary download |
| Windows | pip, binary download |

Checkov always goes into an isolated virtual environment, opengrep is a release binary in `~/.jmo/bin/`, and ZAP is always an extracted archive, whatever the platform. [TOOLS.md](TOOLS.md#installation) lists where each tool ends up.

**Windows (PowerShell):**

```powershell
jmo tools install
```

### Manual Tool Installation

JMo uses a tool you install by hand when it has no copy of its own: an isolated virtual environment (Checkov) comes first, then `~/.jmo/bin/`, then your `PATH` ([which copy JMo runs](TOOLS.md#which-copy-jmo-runs)).

#### Secrets Scanning

**TruffleHog** (Verified secrets detection):

```bash
# macOS/Linux
brew install trufflesecurity/trufflehog/trufflehog

# Windows (Scoop)
scoop install trufflehog
```

#### SAST (Static Analysis)

**Opengrep** (Multi-language SAST; it replaced Semgrep in v2.0.0):

```bash
# Any platform: JMo downloads the pinned release binary into ~/.jmo/bin/
jmo tools install opengrep

# By hand on Linux or macOS: take the asset for your platform from
# https://github.com/opengrep/opengrep/releases/tag/v2.1.0
# (opengrep_linux_x86, opengrep_linux_aarch64, opengrep_osx_x86 or
# opengrep_osx_arm64), name it `opengrep`, make it executable and put it on
# your PATH.
# By hand on Windows: unzip opengrep_windows_x86.zip and keep every file in
# it together: opengrep.exe does not start without the DLLs beside it. Put
# that folder on your PATH.
```

#### Vulnerabilities + SBOM

**Trivy** (Comprehensive vulnerability scanner):

```bash
# macOS/Linux
brew install aquasecurity/trivy/trivy

# Windows (Scoop)
scoop install trivy

# Ubuntu/Debian
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" | sudo tee -a /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install trivy
```

**Syft** (SBOM generation):

```bash
# macOS/Linux
brew install syft

# Windows (Scoop)
scoop install syft
```

#### IaC Security

**Checkov** (Infrastructure as Code):

```bash
pip install checkov
# or
brew install checkov
```

#### Dockerfile Linting

**Hadolint** (Dockerfile best practices):

```bash
# macOS/Linux
brew install hadolint

# Windows: Download from https://github.com/hadolint/hadolint/releases
```

#### Shell Script Linting

**ShellCheck** (Shell script static analysis):

```bash
# macOS
brew install shellcheck

# Linux
jmo tools install shellcheck

# Windows (Chocolatey)
choco install shellcheck -y
```

#### Malware Detection

**YARA-X** (Malware pattern matching):

```bash
jmo tools install yara-x
```

The engine, `yara-x`, is the optional extra `jmo-security[yara]`: install JMo with `pip install "jmo-security[yara]"` to have it. It carries no rules, and with no rules it matches nothing, so `jmo tools install yara-x` downloads JMo's pinned rule bundle (signature-base, only its rules under the Detection Rule License) into `~/.jmo/yara-rules/`. The Docker image carries its own copy, in `/opt/jmo/yara-rules/`. To use your own rules instead, point `per_tool.yara-x.rules_path` in `jmo.yml` at a rule set.

#### DAST (Dynamic Analysis)

**OWASP ZAP** (Web application security):

```bash
# macOS
brew install --cask owasp-zap

# Linux/Windows: https://www.zaproxy.org/download/
```

**Nuclei** (Fast vulnerability scanner):

```bash
# macOS/Linux
brew install nuclei

# Windows (Go)
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

#### Java for ZAP

**OWASP ZAP** requires **Java 17+**. It is the only tool in the matrix that needs Java; `jmo tools install zap` installs ZAP itself but not Java.

**Install Java:**

```bash
# Windows (Chocolatey)
choco install openjdk17 -y

# Windows (Winget)
winget install Microsoft.OpenJDK.17

# macOS
brew install openjdk@17

# Linux (Ubuntu/Debian)
sudo apt install openjdk-17-jre -y

# Linux (RHEL/CentOS)
sudo dnf install java-17-openjdk -y
```

**Verify Java installation:**

```bash
java -version
# Should show: openjdk version "17.x.x" or similar
```

> **Note:** The wizard will automatically detect if Java is missing and offer to **auto-install** it using your system's package manager (Chocolatey/winget on Windows, apt/dnf on Linux, Homebrew on macOS). If auto-install fails, it shows clear manual installation instructions.

### Tool Compatibility Matrix

| Tool | macOS | Linux | Windows | Docker |
|------|-------|-------|---------|--------|
| TruffleHog | ✅ | ✅ | ✅ | ✅ |
| Gitleaks | ✅ | ✅ | ✅ | ✅ |
| Opengrep | ✅ | ✅ | ⚠️ | ✅ |
| Trivy | ✅ | ✅ | ✅ | ✅ |
| Syft | ✅ | ✅ | ✅ | ✅ |
| Checkov | ✅ | ✅ | ✅ | ✅ |
| Hadolint | ✅ | ✅ | ✅ | ✅ |
| ShellCheck | ✅ | ✅ | ✅ | ✅ |
| zizmor | ✅ | ✅ | ✅ | ✅ |
| OSV-Scanner | ✅ | ✅ | ✅ | ⚠️ |
| jmo-native | ✅ | ✅ | ✅ | ✅ |
| YARA-X | ✅ | ✅ | ✅ | ✅ |
| Nuclei | ✅ | ✅ | ✅ | ✅ |
| OWASP ZAP | ✅ | ✅ | ✅ | ✅ |

**Legend:** ✅ Full support | ⚠️ Limited support

The Docker image carries OSV-Scanner without its vulnerability databases: fill them on a volume first ([Docker: osv-scanner's Offline Databases](DOCKER_README.md#osv-scanners-offline-databases)).

---

## Platform-Specific Guide

### macOS

**Prerequisites:**

- macOS 14 or newer (on macOS 13, leave out `[yara]` in the command below)
- Python 3.12 to 3.14
- Homebrew

**Installation:**

```bash
# Install Homebrew
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install Python 3.12
brew install python@3.12

# Install JMo Security
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
uv tool install --python 3.12 "jmo-security[yara]"
jmo tools install
```

**M1/M2 Apple Silicon:**

Every release binary that `jmo tools install` downloads for macOS has a native ARM64 build. OWASP ZAP is a Java application and needs Java 17+ (see [Java for ZAP](#java-for-zap)).

**PATH Configuration:**

```bash
# Add to ~/.zshrc
export PATH="/opt/homebrew/bin:$PATH"
export PATH="/opt/homebrew/opt/python@3.12/libexec/bin:$PATH"
```

### Windows (Native)

**Prerequisites:**

- Windows 10 version 1809+ or Windows 11
- Winget or Scoop package manager
- PowerShell 5.1+ (7.x recommended)

**Installation:**

```powershell
# Install Python 3.12
winget install Python.Python.3.12

# Install JMo Security
pip install "jmo-security[yara]"
jmo tools install
```

**PATH Configuration:**

Add to Environment Variables:
`C:\Users\<username>\AppData\Local\Programs\Python\Python312\Scripts`

**Execution Policy:**

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

**Windows Defender:**

Security tools may be flagged as false positives. Add exclusion:

```powershell
Add-MpPreference -ExclusionPath "$env:USERPROFILE\AppData\Local\Programs\Python\Python312\Scripts"
```

**Note:** Every tool in the [tool matrix](TOOLS.md#the-tool-matrix) installs natively on Windows. ZAP additionally needs Java 17+ (see [Java for ZAP](#java-for-zap)).

### Windows WSL

**Prerequisites:**

- Windows 10 version 2004+ or Windows 11
- WSL2 enabled
- Ubuntu 24.04 LTS recommended

**Installation:**

```bash
# Install WSL2 (from PowerShell as Administrator)
wsl --install -d Ubuntu-24.04

# From WSL Ubuntu terminal
sudo apt update && sudo apt upgrade -y
# JMo needs python3-venv to build Checkov's environment when uv uses the system's Python 3.12
sudo apt install -y python3-venv git curl
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
uv tool install --python 3.12 "jmo-security[yara]"
jmo tools install
```

**Docker Desktop Integration:**

Enable WSL2 integration: Docker Desktop → Settings → Resources → WSL Integration

**Accessing Windows Files:**

```bash
# Windows drives at /mnt/<drive-letter>
cd /mnt/c/Users/<username>/Projects/myrepo
jmo scan --repo .

# For better performance, copy to WSL2 native filesystem
cp -r /mnt/c/Users/<username>/Projects/myrepo ~/myrepo
```

**Memory Limits:**

Create `C:\Users\<username>\.wslconfig`:

```ini
[wsl2]
memory=4GB
processors=2
```

### Linux

**Ubuntu/Debian:**

```bash
sudo apt update && sudo apt upgrade -y
# JMo needs python3-venv to build Checkov's environment when uv uses the system's Python 3.12
sudo apt install -y python3-venv git curl
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
uv tool install --python 3.12 "jmo-security[yara]"
jmo tools install
```

**RHEL/CentOS/Fedora:**

```bash
sudo dnf update -y
sudo dnf install -y git curl
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
uv tool install --python 3.12 "jmo-security[yara]"
jmo tools install
```

**Alpine Linux:**

```bash
apk update && apk upgrade
apk add git curl bash
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
uv tool install --python 3.12 jmo-security  # without [yara]: YARA-X has no build for Alpine
```

**User vs System Installation:**

With a Python 3.12 to 3.14 of your own, you can install JMo without uv:

```bash
# User installation (recommended)
pipx install "jmo-security[yara]"
export PATH="$HOME/.local/bin:$PATH"

# Virtual environment
python3 -m venv ~/.jmo-venv
source ~/.jmo-venv/bin/activate
pip install "jmo-security[yara]"
```

**SELinux (RHEL/CentOS):**

```bash
# Temporarily set permissive mode
sudo setenforce 0

# Or add policy
sudo ausearch -c 'jmo' --raw | audit2allow -M jmo-policy
sudo semodule -i jmo-policy.pp
```

**Docker Permissions:**

```bash
sudo usermod -aG docker $USER
newgrp docker
```

---

## Troubleshooting

### "jmo: command not found"

**All Platforms:**

```bash
# Verify installation
pip3 show jmo-security

# Check PATH
echo $PATH | grep -i python  # Linux/macOS
$env:Path -split ";" | Select-String "Python"  # Windows

# Add to PATH
export PATH="$HOME/.local/bin:$PATH"  # Linux/macOS
```

### "Tool not found: trivy"

```bash
# Option 1: Check and install tools
jmo tools check
jmo tools install

# Option 2: Use Docker (all tools included)
docker run --rm -v "$(pwd):/scan" ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan

# Option 3: Allow missing tools
jmo scan --repo . --allow-missing-tools
```

### "Tool outdated" warnings

```bash
# Check outdated tools
jmo tools outdated

# Update all outdated tools
jmo tools update

# Update only critical tools
jmo tools update --critical-only
```

### Docker Permission Denied (Linux)

```bash
sudo usermod -aG docker $USER
newgrp docker
docker ps  # Should work without sudo
```

### Slow Scans on WSL2

```bash
# Copy to WSL2 native filesystem
cp -r /mnt/c/Users/<user>/Projects/myrepo ~/myrepo
jmo scan --repo ~/myrepo
```

### Windows Defender False Positives

```powershell
# Add exclusion
Add-MpPreference -ExclusionPath "$env:USERPROFILE\scoop\apps"

# Or use Docker mode
docker run --rm -v "${PWD}:/scan" ghcr.io/jimmy058910/jmo-security:latest scan --repo /scan
```

---

## Platform Comparison

| Feature | macOS | Windows | WSL | Linux | Docker |
|---------|-------|---------|-----|-------|--------|
| **Setup Time** | 5 min | 10 min | 15 min | 5 min | 2 min |
| **Tool Support** | All | All (Opengrep has no arm64 build) | All | All | All |
| **Performance** | Fast | Fast | Fast | Fast | Fast |
| **CI/CD Ready** | Yes | Limited | Yes | Yes | Yes |
| **Recommended** | Local dev | Docker | Full tooling | Servers | All |

---

## Additional Resources

- **Docker Guide:** [DOCKER_README.md](DOCKER_README.md)
- **User Guide:** [USER_GUIDE.md](USER_GUIDE.md)
- **Quick Start:** [QUICKSTART.md](../QUICKSTART.md)

---

**Last Updated:** February 2026
