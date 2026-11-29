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

The `security-scan.sh` script runs all applicable security scans and generates JSON reports and an HTML security dashboard using a single command.

The script is available in the **Accidion DevSecOps Scanner Kit** folder.

```text
Accidion DevSecOps Scanner Kit/
├── Devops Security Scanning.md
└── security-scan.sh
```

After the scan, developers can open `reports/security-dashboard.html`, when generated, to review security findings, severity levels and recommended fixes.

## 3. Steps to Run the Security Scan

1. Copy `security-scan.sh` from the **Accidion DevSecOps Scanner Kit** folder and paste it into your application root directory.
2. Open the terminal in your application root directory.
3. Execute the following command:

   ```bash
   bash security-scan.sh
   ```

## 4. Properties File Configuration

The `security-scan.properties` file allows developers to pass application root path, report output path, scanner selection and Docker image inputs without modifying the scanning script.

### Step 1: Execute the Security Scan

Run the following command from your application root directory:

```bash
bash security-scan.sh
```

**Default Properties Configuration:**

```properties
PROJECT_ROOT=.
OUTPUT_DIR=
SCANNERS=all
DOCKER_IMAGE=
BUILD_IMAGE=false
```

### Step 2: Configure the Required Inputs

Developers can customize the properties based on their application requirements. If the properties file is not present, save the configuration as `security-scan.properties` in the application root directory.

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=gitleaks,semgrep
DOCKER_IMAGE=
BUILD_IMAGE=false
```

| Property | Description |
|---|---|
| `PROJECT_ROOT` | Enter your application root path. Use `.` for the directory containing the properties file. |
| `OUTPUT_DIR` | Enter your preferred private report output path outside the application, with write access. Leave blank to use the default location. |
| `SCANNERS` | Use `all` to run all applicable scanners or specify the required scanners separated by commas. |
| `DOCKER_IMAGE` | Enter your local Docker image name and tag, such as `payment-service:latest`. Leave blank if not required. |
| `BUILD_IMAGE` | Set `true` to build and scan a Docker image or `false` to skip building. Leave `DOCKER_IMAGE` blank when building. |

**Available scanners:** `gitleaks`, `semgrep`, `dependency-check`, `syft`, `grype`, `checkov`.

| Scanner configuration | Description |
|---|---|
| `SCANNERS=all` | Run all applicable security scanners. |
| `SCANNERS=gitleaks` | Run a single scanner. |
| `SCANNERS=gitleaks,semgrep` | Run multiple selected scanners. |
| `SCANNERS=grype` | Run Grype for package or Docker image vulnerability scanning. |

Select any individual scanner or combination of scanners based on your application requirements. Separate multiple scanner names with commas.

For Docker image scanning, use `docker images` to identify the image name and tag, then configure `DOCKER_IMAGE` and select `grype` or `all`. Ensure Docker is running.

### Step 3: Run with the Updated Configuration

Save `security-scan.properties` and execute:

```bash
bash security-scan.sh
```

The script automatically reads the configured inputs and runs the applicable security scanners.

## 5. Understanding the Security Reports

After the security scan, reports are available in the application's `reports/` directory.

Open `reports/security-dashboard.html`, if generated, in a web browser to view security findings, severity levels and recommended fixes.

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
