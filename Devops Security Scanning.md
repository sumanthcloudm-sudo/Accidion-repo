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

### Step 1: Create the Properties File

Create `security-scan.properties` in your application root directory.

### Step 2: Configure the Required Inputs

**Example 1: Run All Applicable Scanners**

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=all
DOCKER_IMAGE=
BUILD_IMAGE=false
```

**Example 2: Run Specific Scanners**

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=gitleaks,semgrep
DOCKER_IMAGE=
BUILD_IMAGE=false
```

**Available scanners:** `gitleaks`, `semgrep`, `dependency-check`, `syft`, `grype`, `checkov`.

Specify a single scanner or multiple scanners separated by commas. Required supporting tools may also run, such as Syft for Grype application package scanning.

**Example 3: Scan an Existing Local Docker Image**

Check available local Docker images:

```bash
docker images
```

Illustrative output:

```text
REPOSITORY        TAG       IMAGE ID
payment-service   latest    a1b2c3d4e5f6
```

Pass the image name and tag in the properties file:

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=grype
DOCKER_IMAGE=payment-service:latest
BUILD_IMAGE=false
```

**Docker image input format:** `DOCKER_IMAGE=image-name:tag`.

| Docker image | Property input |
|---|---|
| payment-service | `DOCKER_IMAGE=payment-service:latest` |
| order-service | `DOCKER_IMAGE=order-service:1.0` |
| nginx | `DOCKER_IMAGE=nginx:latest` |

Use `SCANNERS=all` to run all applicable scanners along with Docker image scanning, or `SCANNERS=grype` to select Grype. Ensure Docker is running and the specified image exists locally.

### Property Description

| Property | Description |
|---|---|
| `PROJECT_ROOT` | Application path to scan. Use `.` for the directory containing the properties file. |
| `OUTPUT_DIR` | Custom private report output path outside the application, with write access. Leave blank to use the default private report location. |
| `SCANNERS` | Select all applicable scanners or specific scanners separated by commas. |
| `DOCKER_IMAGE` | Existing local Docker image name and tag. Leave blank if not required. |
| `BUILD_IMAGE` | Set `true` to build and scan a Docker image or `false` to skip building. Leave `DOCKER_IMAGE` blank when building. |

### Step 3: Execute the Security Scan

Replace the sample inputs with your actual values, save the properties file and run:

```bash
bash security-scan.sh
```

The script automatically reads the configured inputs and runs the selected applicable scanners.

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
