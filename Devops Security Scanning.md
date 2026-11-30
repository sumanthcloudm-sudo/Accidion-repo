# Accidion DevSecOps Security Scanning Guide

## 1. Purpose of the Security Scripts

The Accidion security scanning script helps developers identify security vulnerabilities in application code, dependencies, container images and infrastructure before deployment.

The script detects the environment, checks prerequisites, runs applicable security scanners and generates reports to help developers identify and resolve security issues.

| Scanner | Purpose |
|---|---|
| Gitleaks | Detect exposed credentials and secrets. |
| Semgrep | Detect insecure source-code patterns. |
| OWASP Dependency-Check | Identify known vulnerabilities in Java dependencies. |
| Syft | Generate an inventory of software components (SBOM). |
| Grype | Identify vulnerable application packages and Docker image packages. |
| Checkov | Detect infrastructure and Dockerfile misconfigurations. |

## 2. Security Scanning Script (security-scan.sh)

The standalone `security-scan.sh` script runs applicable security scans and generates JSON reports and an HTML security dashboard using a single command.

The script is available in the **Accidion DevSecOps Scanner Kit** folder.

```text
Accidion DevSecOps Scanner Kit/
├── Devops Security Scanning.md
└── security-scan.sh
```

After the scan, developers can open `reports/security-dashboard.html`, when generated, to review security findings, severity levels and recommended fixes. A private copy is also available in the scan's private report directory.

## 3. Steps to Run the Security Scan

1. Copy the standalone `security-scan.sh` from the **Accidion DevSecOps Scanner Kit** folder and paste it into your application root directory.
2. Open the terminal in your application root directory.
3. Execute the following command:

   ```bash
   bash security-scan.sh
   ```

**Note:** The first security scan may take longer due to security tool downloads and vulnerability database updates. If required Ubuntu system prerequisites are missing and cannot be installed automatically, contact the system administrator.

## 4. Properties File Configuration

The `security-scan.properties` file allows developers to configure the application root path, report output path, scanner selection and Docker image inputs without modifying the scanning script.

### Step 1: Execute the Security Scan

Run the following command from your application root directory:

```bash
bash security-scan.sh
```

During the first normal run, the script automatically creates `security-scan.properties` in the application root if it is missing, then executes the applicable scanners using the default settings. **Only one command is required; manual file creation is not necessary.**

**Default Properties Configuration:**

```properties
PROJECT_ROOT=.
OUTPUT_DIR=
SCANNERS=all
DOCKER_IMAGE=
BUILD_IMAGE=false
```

### Step 2: Customize the Automatically Created Properties (Optional)

Developers do not need to manually create `security-scan.properties` for a normal first run. The single command above creates it automatically if it is missing, with the defaults shown in Step 1. Developers can then edit that generated file to configure their application requirements. If the file already exists, the script uses the existing settings instead of replacing them.

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=gitleaks,semgrep
DOCKER_IMAGE=
BUILD_IMAGE=false
```

| Property | Description |
|---|---|
| `PROJECT_ROOT` | Application root path. Use `.` for the directory containing the properties file. |
| `OUTPUT_DIR` | Private report parent directory outside the application, with write access. Leave blank to use the default private location (`~/.accidion/reports/`). |
| `SCANNERS` | Use `all` or select individual or multiple scanners: `gitleaks`, `semgrep`, `dependency-check`, `syft`, `grype`, `checkov`. Separate multiple scanners with commas. |
| `DOCKER_IMAGE` | Specify the local image name and tag, such as `payment-service:latest`. Use `docker images` to identify the image and select `grype` or `all`. Ensure Docker is running. Leave blank if not required. |
| `BUILD_IMAGE` | Set `true` to build and scan a Docker image or `false` to skip building. Select `grype` or `all` when building and leave `DOCKER_IMAGE` blank. |

### Step 3: Run with the Updated Configuration

Save `security-scan.properties` and execute:

```bash
bash security-scan.sh
```

The script automatically reads the saved configuration and runs the applicable scanners. Developers continue to use the same single command, `bash security-scan.sh`, for subsequent scans; no script edits or extra setup commands are required for properties-file configuration.

## 5. Understanding the Security Reports

After a completed scan, generated reports are exported to the application's `reports/` directory. Private per-run reports are also stored under `~/.accidion/reports/` by default or under the custom parent directory specified using `OUTPUT_DIR` in `security-scan.properties`. The script prints the exact private report location.

Open `reports/security-dashboard.html`, if generated, in a web browser to view security findings, severity levels and recommended fixes. Alternatively, open the dashboard from the private run directory.

### Generated Security Reports

| Scanner | Report | Description |
|---|---|---|
| Gitleaks | `gitleaks-report.json` | Detects exposed secrets, passwords and credentials. |
| Semgrep | `semgrep-report.json` | Identifies security issues in source code. |
| OWASP Dependency-Check | `dependency-check-report.json` | Identifies vulnerabilities in application dependencies. |
| Syft | `syft-sbom.json` | Lists application software components and versions (SBOM). |
| Grype | `grype-report.json` | Identifies vulnerabilities in application packages and Docker images. |
| Checkov | `checkov-report.json` | Identifies security issues in infrastructure configurations and Dockerfiles. |
| Security Dashboard | `security-dashboard.html` | Displays security findings in a readable format. |
| Security Summary | `security-summary.json` | Provides consolidated scanner statuses, findings and remediation details. |

**Note:** Reports depend on scanner selection, applicability and execution status. Review findings and failed or skipped scans, fix confirmed vulnerabilities and rescan. Store reports securely and do not commit sensitive results.
