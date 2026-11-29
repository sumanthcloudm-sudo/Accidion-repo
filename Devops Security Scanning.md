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

### Step 1: Configure the Properties File

Open or create `security-scan.properties` in your application root directory and configure the required inputs.

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=all
DOCKER_IMAGE=
BUILD_IMAGE=false
```

| Property | Description |
|---|---|
| `PROJECT_ROOT` | Application root path. Use `.` for the directory containing the properties file. |
| `OUTPUT_DIR` | Private report output path outside the application, with write access. Leave blank to use the default location. |
| `SCANNERS` | Run all applicable scanners or select specific scanners. |
| `DOCKER_IMAGE` | Local Docker image name and tag. Leave blank if not required. |
| `BUILD_IMAGE` | Set `true` to build and scan an image or `false` to skip building. Leave `DOCKER_IMAGE` blank when building. |

### Step 2: Select the Required Scanners

**Run all applicable scanners:**

```properties
SCANNERS=all
```

**Run specific scanners:**

```properties
SCANNERS=gitleaks,semgrep
```

Available scanners: `gitleaks`, `semgrep`, `dependency-check`, `syft`, `grype`, `checkov`.

**Scan an existing Docker image:**

Run `docker images` to identify the local image name and tag, then update the following properties:

```properties
SCANNERS=grype
DOCKER_IMAGE=payment-service:latest
BUILD_IMAGE=false
```

Replace `payment-service:latest` with your actual Docker image name and tag. Ensure Docker is running.

### Step 3: Execute the Security Scan

Save the properties file and execute:

```bash
bash security-scan.sh
```

The script automatically reads the configured inputs and runs the applicable security scanners.

Alternatively, developers can select specific scanners directly using the following command:

```bash
bash security-scan.sh --scanner gitleaks,semgrep
```

For Docker image scanning:

```bash
bash security-scan.sh --scanner grype --image payment-service:latest
```

If Docker image scanning is configured, the scanner selection must include Grype (or `all`).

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
