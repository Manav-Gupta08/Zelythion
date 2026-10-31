# Deployment and Release Guide

## 1. Overview

Zelythion is distributed as a standalone Python CLI tool and container image.
This guide details installation options, container execution, and deployment best practices
for CI/CD pipelines and security assessment environments.

---

## 2. Local Installation

### Prerequisites
- Python 3.11 or later
- `pip` and virtual environment support (`venv`)

### Installation via Wheel / Editable Package
```bash
# Clone the repository
git clone https://github.com/Manav-Gupta08/Zelythion.git
cd Zelythion

# Create and activate an isolated virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install package with dependencies
pip install -e .

# Verify installation
zelythion --version
```

### Building the Distribution Wheel
```bash
python -m pip install --upgrade build
python -m build

# Installs the built wheel
pip install dist/zelythion-0.1.0-py3-none-any.whl
```

---

## 3. Container Deployment (Docker)

Zelythion provides a hardened, non-root Dockerfile for containerized execution.

### 3.1 Building the Docker Image
```bash
docker build -t zelythion:latest -f docker/Dockerfile .
```

### 3.2 Running Scans in Docker
Mount a local directory to receive generated JSON or HTML reports:

```bash
docker run --rm -v "$(pwd)/reports:/app/reports" \
    zelythion:latest scan https://your-authorized-target.example \
    --yes \
    --format html \
    --output /app/reports/scan-report.html
```

### 3.3 Hardened Container Configuration
The container image follows strict security practices:
- **Non-Root Execution**: Runs under a dedicated unprivileged user (`zelythion:zelythion`, UID 10001).
- **Minimal Base Image**: Uses `python:3.12-slim-bookworm` to minimize attack surface.
- **Read-Only Root Filesystem Compatible**: Output files are restricted to designated volume mounts.
- **No Insecure Capabilities**: Drops `ALL` Linux capabilities when deployed in Kubernetes/Docker:
  ```bash
  docker run --rm --cap-drop=ALL --security-opt=no-new-privileges \
      -v "$(pwd)/reports:/app/reports" \
      zelythion:latest scan https://example.com --yes
  ```

---

## 4. CI/CD Pipeline Integration

Zelythion can be integrated into automated security verification workflows.

### Example GitHub Actions Workflow Step
```yaml
- name: Run Zelythion Security Scan
  run: |
    pip install .
    zelythion scan https://staging.authorized-target.example \
      --yes \
      --profile passive \
      --format json \
      --output zelythion-report.json

- name: Archive Scan Report
  uses: actions/upload-artifact@v4
  with:
    name: security-report
    path: zelythion-report.json
```

### Exit Codes for CI/CD Gates
Zelythion produces deterministic exit codes to allow pipeline gating:
- `0`: Scan completed with **no critical or high severity findings**.
- `1`: Scan completed with **high severity findings**.
- `2`: Scan completed with **critical severity findings**.
- `10`: Configuration or target validation error (e.g., SSRF destination rejected).
- `11`: Scan execution error or network failure.

---

## 5. Security Recommendations for Scanning Environments

1. **Network Egress Controls**:
   - Ensure scanning runners have egress firewalls configured so they can only contact approved
     target IP ranges and cannot access internal management planes.
2. **Dedicated Scanning Runner**:
   - Run scans on isolated, ephemeral runners to prevent cross-scan contamination or persistent state leakage.
3. **Artifact Protection**:
   - Store output reports in secure object storage with strict access control; scan reports contain
     valuable security intelligence about target vulnerabilities.
