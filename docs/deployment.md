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

### Scanning Pages Built with JavaScript
`--render` needs an additional package and a browser:

```bash
pip install -e ".[browser]"
playwright install --with-deps --only-shell chromium
```

`--with-deps` also installs the system libraries that the browser needs on Linux, and asks for
administrator rights to do so. See the
[README](../README.md#pages-built-with-javascript) for the browser's sandbox on Ubuntu.

### Building the Distribution Wheel
```bash
python -m pip install --upgrade build
python -m build

# Installs the built wheel
pip install dist/zelythion-0.3.0-py3-none-any.whl
```

---

## 3. Container Deployment (Docker)

Zelythion provides a hardened, non-root Dockerfile for containerized execution.

### 3.1 Building the Docker Image
```bash
docker build -t zelythion:latest -f docker/Dockerfile .
```

### 3.2 Running Scans in Docker
Mount a local directory to receive generated reports:

```bash
mkdir -p reports
docker run --rm --user "$(id -u):$(id -g)" -v "$(pwd)/reports:/app/reports" \
    zelythion:latest scan https://your-authorized-target.example \
    --yes \
    --output /app/reports/scan-report.html
```

`--user` runs the scanner with your own user ID. Without it, the container's user (UID
10001) usually has no permission to write to a mounted directory on Linux.

Reports are written to stdout by default, so a volume is not needed for a single file:

```bash
docker run --rm zelythion:latest scan https://your-authorized-target.example \
    --yes --format json > scan-report.json
```

### 3.3 Hardened Container Configuration
The container image follows strict security practices:
- **Non-Root Execution**: Runs under a dedicated unprivileged user (`zelythion:zelythion`, UID 10001).
- **Minimal Base Image**: Uses `python:3.12-slim-bookworm` to minimize attack surface.
- **No Capabilities Needed**: The scanner runs with all Linux capabilities dropped:
  ```bash
  docker run --rm --cap-drop=ALL --security-opt=no-new-privileges \
      zelythion:latest scan https://your-authorized-target.example --yes
  ```

The image contains no browser, so `--render` is not available in it. Browsers need more
privileges for their sandbox than this image is meant to have.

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
      --output zelythion-report.json

- name: Archive Scan Report
  if: always()  # Findings make the previous step fail.
  uses: actions/upload-artifact@v7
  with:
    name: security-report
    path: zelythion-report.json
```

To scan behind a login, store the header as a secret and pass it through a file:

```yaml
- name: Scan behind a login
  env:
    SCAN_LOGIN: ${{ secrets.SCAN_LOGIN }}  # For example "Cookie: session=..."
  run: |
    printf '%s\n' "$SCAN_LOGIN" > "$RUNNER_TEMP/login"
    zelythion scan https://staging.authorized-target.example/account \
      --yes --auth-header "@$RUNNER_TEMP/login" --output zelythion-report.json
```

To scan a site that is built with JavaScript, install a browser first:

```yaml
- name: Scan with JavaScript
  run: |
    pip install ".[browser]"
    playwright install --with-deps --only-shell chromium
    # Ubuntu blocks the namespaces that the browser's sandbox needs.
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    zelythion scan https://staging.authorized-target.example \
      --yes --render --output zelythion-report.json
```

To fail only on new problems, commit a JSON report as the baseline:

```yaml
- name: Scan for new problems
  run: |
    zelythion scan https://staging.authorized-target.example \
      --yes --baseline security/baseline.json --output zelythion-report.json
```

A report lists the weaknesses of the target, so commit one only to a private repository. The new
report must have another name than the baseline.

### GitHub Code Scanning

A SARIF report shows findings in the Security tab of a repository. GitHub offers this for public
repositories, and for private ones with GitHub Code Security.

```yaml
permissions:
  contents: read
  security-events: write
  actions: read  # Only needed in private repositories.

steps:
  # ... check out the repository and install Zelythion ...
  - name: Scan
    run: |
      zelythion scan https://staging.authorized-target.example \
        --yes --output zelythion.sarif

  - name: Check that the scan was complete
    id: complete
    if: always()  # Findings make the previous step fail.
    run: |
      jq -e '.runs[0].invocations[0]
        | .executionSuccessful and all(.toolExecutionNotifications[]; .level == "note")' \
        zelythion.sarif

  - name: Upload findings
    if: always() && steps.complete.outcome == 'success'
    uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: zelythion.sarif
```

- Locations are URLs without the scheme, such as `staging.authorized-target.example/login`,
  because GitHub expects paths. They do not lead to files in the repository.
- GitHub closes alerts that a new report does not contain, also if a page only failed to load. The
  workflow therefore uploads a report only if the scan ran to its end, every page loaded, and no
  page was beyond a limit. If it never uploads, the notifications in the report say why. Raise
  `--max-pages` and `--max-requests` for large sites.

### Exit Codes for CI/CD Gates
Zelythion produces deterministic exit codes to allow pipeline gating:
- `0`: Scan completed with **no critical or high severity findings**.
- `1`: The worst finding has **high severity**.
- `2`: The worst finding has **critical severity**.
- `10`: The target or configuration was rejected, or authorization was not confirmed.
- `11`: The scan failed or stopped early, the login was not accepted, or the report could not be written.

If a scan stops early but has already found high or critical issues, it exits with `1` or
`2`. The JSON report's `status` field shows whether the scan was complete.

Mistyped options also exit with `2`, which is the convention for command-line tools. In
that case no report is written.

With `--baseline`, only new findings count for `1` and `2`. A scan that stopped early still
exits with `11`.

---

## 5. Security Recommendations for Scanning Environments

1. **Network Egress Controls**:
   - Ensure scanning runners have egress firewalls configured so they can only contact approved
     target IP ranges and cannot access internal management planes.
   - The scanner ignores `HTTP_PROXY` and `HTTPS_PROXY`, so runners need direct access to
     the target.
2. **Dedicated Scanning Runner**:
   - Run scans on isolated, ephemeral runners to prevent cross-scan contamination or persistent state leakage.
3. **Artifact Protection**:
   - Store output reports in secure object storage with strict access control; scan reports contain
     valuable security intelligence about target vulnerabilities.
