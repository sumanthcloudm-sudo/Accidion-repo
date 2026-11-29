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

1. Run `bash security-scan.sh` from the application root directory. On the first normal run, the script automatically creates `security-scan.properties` if it does not exist.
2. Open the generated properties file and update the required input values. The default configuration is:

   ```properties
   PROJECT_ROOT=.
   OUTPUT_DIR=
   SCANNERS=all
   DOCKER_IMAGE=
   BUILD_IMAGE=false
   ```

### Example: Custom Application and Output Paths

For a Java application named `payment-service`, update the generated properties file as follows:

```properties
PROJECT_ROOT=/home/developer/payment-service
OUTPUT_DIR=/home/developer/security-reports
SCANNERS=all
DOCKER_IMAGE=
BUILD_IMAGE=false
```

Replace the sample paths with your actual paths. Application reports are exported to `/home/developer/payment-service/reports/`, while detailed scan history and logs are stored under `/home/developer/security-reports/`.

### Example: Run Specific Scanners

To run only secret scanning and code security scanning, set:

```properties
SCANNERS=gitleaks,semgrep
```

Available scanner names: `gitleaks`, `semgrep`, `dependency-check`, `syft`, `grype`, `checkov`. Use `SCANNERS=all` to run all applicable scanners. Keep the other properties as required. Grype may also require Syft for application SBOM scanning.

| Property | Description | Default |
| --- | --- | --- |
| `PROJECT_ROOT` | Application path to scan. Use `.` or an absolute path. | `.` |
| `OUTPUT_DIR` | Writable private report and log output path outside the scanned application. | `~/.accidion/reports/` when blank |
| `SCANNERS` | Use `all` or a comma-separated list of scanner names: `gitleaks`, `semgrep`, `dependency-check`, `syft`, `grype`, `checkov`. | `all` |
| `DOCKER_IMAGE` | Existing local Docker image to scan with Grype. | Blank |
| `BUILD_IMAGE` | Build and scan a Docker image with Grype. Leave `DOCKER_IMAGE` blank when enabled. | `false` |

3. Save the properties file and run the script again to apply the updated configuration:

   ```bash
   bash security-scan.sh
   ```

The script automatically reads the configured inputs. Application reports are exported to the scanned application's `reports/` directory. Relative paths are resolved from the properties file's directory.

## 5. Explain the security reports

Open `reports/security-summary.json` in the scanned application root. The `reports/` folder contains sanitized JSON exports from successful scanners and the HTML dashboard when generated. Open `reports/security-dashboard.html` in a web browser for a human-readable view of the scan. Accidion also prints the private run location, which defaults to `~/.accidion/reports/<application-name>/scan-<timestamp>-<id>/`. Set `OUTPUT_DIR` to change the private report parent. Each private run directory contains `run.log` and any available diagnostics, which can include partial scanner output.

| Scanner | Report | What it contains |
|---|---|---|
| Gitleaks | `gitleaks-report.json` | Potential secrets and credentials in application files, with rule and file location details. |
| Semgrep | `semgrep-report.json` | Static analysis findings from bundled Java and SQL rules, with affected files and lines where available. |
| OWASP Dependency-Check | `dependency-check-report.json` | Known vulnerabilities in dependencies identified from applicable builds and archives, with affected dependencies and available CVE details. |
| Syft | `syft-sbom.json` | CycloneDX JSON inventory of detected components and versions. |
| Grype | `grype-report.json` | Known vulnerabilities in packages from the application SBOM or a requested Docker image. When both are scanned, application package results may also appear in `grype-sbom-report.json`. |
| Checkov | `checkov-report.json` | Policy check results for supported infrastructure definitions and Dockerfiles, including failed checks and affected resources or files. |
| HTML dashboard | `security-dashboard.html` | Human-readable scanner results, severity, grouped findings and review dispositions. |
| Consolidated summary | `security-summary.json` | Scanner statuses and reasons, finding counts by scanner and severity, and issues with available evidence and remediation guidance. |

Check each scanner's status first. A status of `success` means the scanner completed and can still have findings. A `skipped`, `unavailable`, or `failed` status explains why coverage is missing. A scanner may be skipped because it was outside the configured selection or because it had no applicable inputs. For example, Checkov needs supported infrastructure files or Dockerfiles, and Grype needs supported package inputs or a requested Docker image. Native OpenTofu files (`.tofu` and `.tofu.json`) do not enable Checkov coverage in this launcher.

Review the summary's `issues` for severity, affected files and lines, affected dependencies or components, and recommended remediation. Package findings may identify a component and version without a source line. Open the scanner report for additional evidence, then fix confirmed issues and rerun the scan.

### How to interpret findings

| Term | Meaning |
|---|---|
| Critical / High | Prioritize investigation and remediation according to the security policy. |
| Medium / Low | Review and address according to risk and policy. |
| Unknown | Severity is not established; investigate rather than ignore. |
| Unique findings | Grouped findings that help avoid counting repeated evidence as separate issues. |
| Actionable findings | Findings requiring attention, including pending reviews. |
| Pending review | A finding awaiting review or approval; it remains actionable. |
| Confirmed false positive | A finding with verified approval; excluded from actionable counts, not erased from observed findings. |

**Illustrative example (not an actual scan result):** A dependency finding reports a HIGH severity vulnerability in a library used by the application. Identify the affected component and installed version, check the CVE and fixed version if available, update the dependency to a compatible fixed version, rebuild and test the application, then rerun the scan. For source-code findings, use the affected file and line number where available to locate and correct the issue.

Review all actionable findings, investigate missing scanner coverage, and escalate unresolved risks according to the security policy. Do not treat a suspected false positive as approved. A successful scan means execution completed; it does not mean the application is vulnerability-free.
