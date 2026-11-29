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

To execute specific security scanners, update the `SCANNERS` property in `security-scan.properties`.

```properties
PROJECT_ROOT=.
OUTPUT_DIR=
SCANNERS=gitleaks,semgrep
DOCKER_IMAGE=
BUILD_IMAGE=false
```

| Property | Input explanation |
|---|---|
| `PROJECT_ROOT=.` | Scan the directory containing the properties file. Specify an absolute path to scan another application. |
| `OUTPUT_DIR=` | Leave blank to use the default private report location or specify a custom output directory outside the application. |
| `SCANNERS=gitleaks,semgrep` | Run Gitleaks and Semgrep scanners. |
| `DOCKER_IMAGE=` | Leave blank when Docker image scanning is not required. |
| `BUILD_IMAGE=false` | Do not build a Docker image. |

**Example with custom application path, output path and specific scanners:**

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=gitleaks,semgrep
DOCKER_IMAGE=
BUILD_IMAGE=false
```

Replace the sample paths with your actual application and output directory paths.

The following table shows how to select individual or multiple scanners.

| Configuration | Scanner execution |
|---|---|
| `SCANNERS=all` | All applicable scanners |
| `SCANNERS=gitleaks` | Secret scanning |
| `SCANNERS=semgrep` | Source code scanning |
| `SCANNERS=dependency-check` | Dependency vulnerability scanning |
| `SCANNERS=syft` | SBOM generation |
| `SCANNERS=grype` | Package or container vulnerability scanning |
| `SCANNERS=checkov` | Infrastructure security scanning |
| `SCANNERS=gitleaks,semgrep` | Secret and source code scanning |
| `SCANNERS=dependency-check,syft,grype` | Dependency scanning, SBOM generation and vulnerability scanning |

Save the properties file and execute:

```bash
bash security-scan.sh
```

The script automatically reads the configured inputs and runs the selected applicable scanners. Required supporting tools may also run, such as Syft for Grype application package scanning.

**Example 3: Scan an Existing Local Docker Image**

```properties
PROJECT_ROOT=.
OUTPUT_DIR=
SCANNERS=all
DOCKER_IMAGE=payment-service:latest
BUILD_IMAGE=false
```

| Property | Input explanation |
|---|---|
| `PROJECT_ROOT=.` | Scan the directory containing the properties file or specify an absolute application path. |
| `OUTPUT_DIR=` | Use the default private report location or specify a custom output directory outside the application. |
| `SCANNERS=all` | Run all applicable security scanners, including Grype for Docker image scanning. |
| `DOCKER_IMAGE=payment-service:latest` | Specify the existing local Docker image name and tag. |
| `BUILD_IMAGE=false` | Scan the existing Docker image without building a new image. |

**Example with custom application and output paths:**

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=all
DOCKER_IMAGE=payment-service:latest
BUILD_IMAGE=false
```

Replace the sample paths and Docker image name with your actual values. Ensure Docker is running and the image exists locally.

To select only Grype for Docker image scanning, specify:

```properties
SCANNERS=grype
```

Save the properties file and execute:

```bash
bash security-scan.sh
```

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
