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

The `security-scan.properties` file allows developers to pass inputs without modifying the scanning script.

### Steps to Configure

**Step 1: Generate the Properties File**

Run the following command from your application root directory:

```bash
bash security-scan.sh
```

The script automatically creates `security-scan.properties` if it does not exist.

**Step 2: Review the Default Configuration**

Open the generated `security-scan.properties` file.

```properties
PROJECT_ROOT=.
OUTPUT_DIR=
SCANNERS=all
DOCKER_IMAGE=
BUILD_IMAGE=false
```

**Step 3: Update the Required Inputs**

Modify the properties based on your requirements.

**Example 1: Custom Application and Output Paths**

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=all
DOCKER_IMAGE=
BUILD_IMAGE=false
```

Replace the sample paths with your actual paths.

**Example 2: Run Specific Scanners**

```properties
SCANNERS=gitleaks,semgrep
```

**Available scanners:** `gitleaks`, `semgrep`, `dependency-check`, `syft`, `grype`, `checkov`.

Use `SCANNERS=all` for all applicable scanners or specify individual scanners separated by commas.

**Example 3: Scan an Existing Local Docker Image**

```properties
PROJECT_ROOT=.
OUTPUT_DIR=
SCANNERS=all
DOCKER_IMAGE=payment-service:latest
BUILD_IMAGE=false
```

Replace `payment-service:latest` with your local Docker image name and tag. Ensure Docker is running. Use `SCANNERS=grype` for Grype-only scanning.

**Step 4: Execute the Security Scan**

Save the properties file and run:

```bash
bash security-scan.sh
```

The script automatically reads the configured inputs from the properties file.

### Property Description

| Property | Description |
|---|---|
| `PROJECT_ROOT` | Application path to scan. |
| `OUTPUT_DIR` | Optional report output path outside the application directory, with write access. |
| `SCANNERS` | Select all or specific security scanners. |
| `DOCKER_IMAGE` | Existing local Docker image to scan. |
| `BUILD_IMAGE` | Build and scan a Docker image. Leave `DOCKER_IMAGE` blank when enabled. |


## 5. Understanding the Security Reports

After the security scan, available application reports are automatically exported to the application's `reports/` directory.

Open `reports/security-dashboard.html`, when available, in a web browser to review the security findings, severity levels and recommended fixes.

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

### Understanding Scanner Status

| Status | Meaning |
|---|---|
| Success | Scanner completed successfully. Findings may still exist. |
| Skipped | Scanner was not selected or had no applicable inputs. |
| Unavailable | Scanner or required prerequisites were unavailable. |
| Failed | Scanner execution did not complete successfully. |

### Understanding Severity Levels

| Severity | Recommended Action |
|---|---|
| Critical | Prioritize immediate remediation. |
| High | Investigate and fix as a high priority. |
| Medium | Review and fix according to security policy. |
| Low | Review and address according to risk. |
| Unknown | Investigate to determine the security risk. |

### Steps to Review and Fix Findings

1. Open the security dashboard or JSON summary report.
2. Review scanner statuses and vulnerability severity.
3. Identify the affected file, dependency or component.
4. Review the recommended remediation and fix the issue.
5. Rebuild, test and rerun the security scan to verify the fix.

### Example: Dependency Vulnerability

If a report identifies a HIGH severity vulnerability in an application dependency, review the affected dependency, installed version and available CVE details. Update to a compatible fixed version, rebuild, test and rerun the security scan.

**Note:** A successful scan does not mean the application is vulnerability-free. Review all actionable findings and escalate unresolved security risks according to the security policy.

