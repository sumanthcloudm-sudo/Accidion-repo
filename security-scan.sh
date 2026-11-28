#!/usr/bin/env bash
# Standalone scanner with an embedded toolkit.
extract_payload() {
  command cat > "$1/starter_kit.py" <<'ACCIDION_abf13c74799f6539cec81d65c2c204a8a012603b0236fc9afb9ca7409e1cde73'
"""Discover and scan an existing Java project, with private per-run JSON reports."""
import argparse
import base64
import csv
from collections import Counter, defaultdict
from contextlib import ExitStack
import functools
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from urllib.parse import quote, urlsplit
from xml.etree import ElementTree

from starter_install import CommandTimeout, Installer, detect, recover_dependency_check_lock, refresh_windows_path, run
from starter_findings import (
    NAMES, NORMALIZE, SEVERITIES, Redactor, capture_secrets, evidence_digest, find_maven_declaration, issue_identifier,
    brief, dependency_remediation, project_source, source_label, source_remediation, technology, terminal_field,
    terminal_groups, terminal_package, terminal_severity, terminal_summary, verification_commands,
)

KIT = Path(__file__).resolve().parent
TOOLKIT_FILES = ("starter_kit.py", "starter_install.py", "starter_findings.py",
                 ".gitleaks.toml", "semgrep.yml", ".checkov.yml", "accidion-dependencies.gradle")
REPORTS = {
    "gitleaks": "gitleaks-report.json", "semgrep": "semgrep-report.json",
    "dependency-check": "dependency-check-report.json", "syft": "syft-sbom.json",
    "grype": "grype-report.json", "checkov": "checkov-report.json",
}
GENERATED_JSON = (*REPORTS.values(), "grype-sbom-report.json", "security-summary.json")
DASHBOARD = "security-dashboard.html"
GENERATED_REPORTS = (*GENERATED_JSON, DASHBOARD)
IGNORED = {".git", ".gradle", ".venv", "venv", "node_modules", ".terraform",
           ".cache", "__pycache__", ".pytest_cache"}
MANIFESTS = {
    "package.json": "javascript", "package-lock.json": "javascript", "yarn.lock": "javascript",
    "pnpm-lock.yaml": "javascript", "tsconfig.json": "typescript",
    "pyproject.toml": "python", "pipfile.lock": "python", "poetry.lock": "python", "uv.lock": "python",
    "go.mod": "go", "go.sum": "go", "packages.lock.json": "dotnet", "packages.config": "dotnet",
    "cargo.toml": "rust", "cargo.lock": "rust", "gemfile.lock": "ruby", "composer.lock": "php",
}
INFRA = (".tf", ".tf.json", ".bicep")
IAC_MARKERS = re.compile(r'(?m)^\s*(?:apiVersion|AWSTemplateFormatVersion|Resources)\s*:|'
                         r'"(?:apiVersion|AWSTemplateFormatVersion|Resources|[$]schema)"\s*:')


def infrastructure_file(path):
    if path.name.lower().endswith(INFRA):
        return True
    if path.suffix.lower() not in {".json", ".yaml", ".yml", ".template"}:
        return False
    with path.open(encoding="utf-8-sig", errors="replace") as source:
        return bool(IAC_MARKERS.search(source.read(256 * 1024)))


def discover(project):
    files = {kind: [] for kind in ("java", "maven", "gradle", "jars", "dockerfiles", "iac", "opentofu", "sql",
                                     *sorted(set(MANIFESTS.values())))}

    def raise_walk_error(error):
        raise error

    for directory, dirs, names in os.walk(project, onerror=raise_walk_error):
        base = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in IGNORED and d.casefold() != "reports"
                         and not (base / d).is_symlink())
        generated = bool(set(base.relative_to(project).parts) & {"build", "target"})
        for name in sorted(names):
            path = base / name
            if name in GENERATED_JSON or path.is_symlink() or not path.is_file():
                continue
            lower = name.lower()
            if lower.endswith((".jar", ".war", ".ear")):
                if name not in {"gradle-wrapper.jar", "maven-wrapper.jar"}:
                    files["jars"].append(path)
            elif generated:
                continue
            elif lower in MANIFESTS:
                files[MANIFESTS[lower]].append(path)
            elif lower.startswith("requirements") and lower.endswith(".txt"):
                files["python"].append(path)
            elif lower.endswith((".csproj", ".fsproj", ".vbproj", ".deps.json")):
                files["dotnet"].append(path)
            elif lower.endswith(".sql"):
                files["sql"].append(path)
            elif lower.endswith(".java"):
                files["java"].append(path)
            elif name == "pom.xml":
                files["maven"].append(path)
            elif name in {"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"}:
                files["gradle"].append(path)
            elif lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
                files["dockerfiles"].append(path)
            elif lower.endswith((".tofu", ".tofu.json")):
                files["opentofu"].append(path)
            elif infrastructure_file(path):
                files["iac"].append(path)
    return files


def build_roots(files, family):
    candidates = sorted({p.parent for p in files[family]}, key=lambda p: (len(p.parts), str(p)))
    roots = []
    for parent in candidates:
        if not any(parent.is_relative_to(root) for root in roots):
            roots.append(parent)
    return roots


def application_name(project, roots):
    maven = roots["maven"]
    candidates = [project] if project in maven else maven if len(maven) == 1 else []
    for root in candidates:
        try:
            pom = ElementTree.parse(root / "pom.xml").getroot()
        except (OSError, ElementTree.ParseError):
            continue
        for field in ("name", "artifactId"):
            if value := (pom.findtext(f"{{*}}{field}") or "").strip():
                return value
    gradle = roots["gradle"]
    candidates = [project] if project in gradle else gradle if len(gradle) == 1 else []
    for root in candidates:
        for name in ("settings.gradle", "settings.gradle.kts"):
            try:
                with (root / name).open(encoding="utf-8", errors="replace") as settings:
                    match = re.search(r"""(?m)^\s*rootProject\.name\s*=\s*(['"])([^'"\r\n]+)\1""",
                                      settings.read(256 * 1024))
            except OSError:
                continue
            if match:
                return match[2]
    return project.name


def wrapper_for(root, family, system):
    name = ("mvnw.cmd" if family == "maven" else "gradlew.bat") if system == "windows" else (
        "mvnw" if family == "maven" else "gradlew"
    )
    path = root / name
    if path.is_file() and not path.is_symlink():
        return [str(path)] if system == "windows" else ["bash", str(path)]
    return None


def write_json(path, content):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as output:
        json.dump(content, output, indent=2, ensure_ascii=False)
        output.write("\n")
    temporary.replace(path)


def report_application_directory(name):
    label = re.sub(r"[^A-Za-z0-9_-]+", "-", name).strip("-_").lower()[:80].rstrip("-_")
    if re.fullmatch(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", label):
        label = f"app-{label}"
    return label or "application"


def private_run_path(parent):
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = Path(tempfile.mkdtemp(prefix=f"scan-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-", dir=parent))
    if os.name == "nt":
        try:
            system = Path(os.environ["SystemRoot"]) / "System32"
            identity = run([system / "whoami.exe", "/user", "/fo", "csv", "/nh"], capture=True, timeout=30)
            sid = next(csv.reader(identity.splitlines()))[-1]
            if not sid.startswith("S-1-"):
                raise RuntimeError("Could not confirm the current Windows account SID")
            run([system / "icacls.exe", path, "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
                capture=True, timeout=30)
        except Exception:
            path.rmdir()
            raise
    else:
        path.chmod(0o700)
    return path



GIB = 1024 ** 3


def volatile_filesystem(path):
    """Recognize Linux memory-backed mounts, including a WSL /tmp override."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    except OSError:
        return False
    best = (0, "")
    for record in mounts:
        mount, _, filesystem = record.partition(" - ")
        if not filesystem:
            continue
        name = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), mount.split()[4])
        if path.is_relative_to(Path(name)) and len(name) >= best[0]:
            best = len(name), filesystem.split()[0]
    return best[1] in {"tmpfs", "ramfs"}


def grype_cache_path(home, environ):
    configured = environ.get("GRYPE_DB_CACHE_DIR")
    database = Path(configured).expanduser().resolve() if configured else (home / "grype-db").resolve()
    if not configured and (volatile_filesystem(database) or database.is_relative_to(Path(tempfile.gettempdir()).resolve())):
        database = (Path.home() / ".accidion" / "grype-db").resolve()
    if volatile_filesystem(database):
        raise ValueError(f"Grype database directory uses a memory-backed filesystem: {database}. "
                         "Set GRYPE_DB_CACHE_DIR to a writable persistent volume outside the application.")
    return database


def check_grype_space(database, auto_update):
    largest = max((path.stat().st_size for path in database.glob("*/vulnerability.db")
                   if path.is_file()), default=0)
    # An update can keep the existing database, an extracted replacement and a compressed
    # archive on the same filesystem. Free space already excludes the existing database.
    required = max(8 * GIB, 2 * largest + GIB) if auto_update or not largest else GIB // 2
    free = shutil.disk_usage(database).free
    if free < required:
        raise RuntimeError(f"Grype needs {required / GIB:.1f} GiB free in {database}; "
                           f"{free / GIB:.1f} GiB available. Free space or set GRYPE_DB_CACHE_DIR "
                           "to a writable persistent volume outside the application. Existing caches were preserved.")
    return free, required


def windows_short_root(cache, report_dir, project, environ):
    if max(len(str(cache)), len(str(report_dir))) <= 115:
        return None
    local = environ.get("LOCALAPPDATA")
    if not local or not Path(local).is_absolute():
        raise ValueError("A short Windows cache needs LOCALAPPDATA. Set ACCIDION_HOME and --report-dir to shorter paths.")
    base = Path(local).resolve()
    root = base / "Accidion"
    if root.resolve() != root or root.is_relative_to(project) or len(str(root)) > 115:
        raise ValueError("No safe short Windows cache is available. Set ACCIDION_HOME and --report-dir to shorter paths outside the application.")
    return root


def dependency_check_settings(environ, redactor, dotnet=None):
    settings = {"connection.timeout": "20000", "connection.read.timeout": "60000",
                "analyzer.central.retry.count": "2", "nvd.api.max.retry.count": "3"}
    for suffix, key in (("CONNECT_TIMEOUT_MS", "connection.timeout"),
                        ("READ_TIMEOUT_MS", "connection.read.timeout"), ("PROXY_PORT", "proxy.port")):
        name = f"ACCIDION_DC_{suffix}"
        if value := environ.get(name):
            maximum = 65535 if suffix == "PROXY_PORT" else 120000
            if not re.fullmatch(r"[0-9]{1,6}", value) or not 1 <= int(value) <= maximum:
                raise ValueError(f"{name} must be an integer between 1 and {maximum}")
            settings[key] = value
    for suffix, key in (("PROXY_HOST", "proxy.server"), ("PROXY_USER", "proxy.username"),
                        ("PROXY_PASSWORD", "proxy.password"), ("NON_PROXY_HOSTS", "proxy.nonproxyhosts"),
                        ("CENTRAL_URL", "analyzer.central.url")):
        name = f"ACCIDION_DC_{suffix}"
        if value := environ.get(name):
            if any(ord(char) < 32 or ord(char) > 126 for char in value):
                raise ValueError(f"{name} must contain printable ASCII")
            if suffix == "CENTRAL_URL":
                url = urlsplit(value)
                if (url.scheme != "https" or not url.hostname or url.username is not None
                        or url.query or url.fragment or any(char.isspace() for char in value)):
                    raise ValueError(f"{name} requires an HTTPS endpoint without credentials, query, or fragment")
            if suffix in {"PROXY_USER", "PROXY_PASSWORD"}:
                redactor.add([value])
            settings[key] = value
    if key := environ.get("NVD_API_KEY"):
        if not re.fullmatch(r"[a-zA-Z0-9-]+", key):
            raise ValueError("NVD_API_KEY contains unexpected characters")
        redactor.add([key])
        settings["nvd.api.key"] = key
    properties = "".join(
        key + "=" + value.replace(chr(92), chr(92) * 2).replace(" ", chr(92) + " ") + "\n"
        for key, value in settings.items()
    )
    if dotnet is not None:
        # Java properties use Unicode escapes for paths outside ASCII.
        path = json.dumps(str(dotnet), ensure_ascii=True)[1:-1].replace(" ", r"\ ")
        properties += f"analyzer.assembly.dotnet.path={path}\n"
    return properties


def stage_application_archives(project, archives, destination):
    """Keep the scan argument list bounded, even for projects with many archives."""
    for archive in archives:
        target = destination / archive.relative_to(project)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            target.hardlink_to(archive)
        except OSError:
            shutil.copyfile(archive, target)


def restore_application_archive_paths(report, staging, project):
    prefix = staging.as_posix() + "/"
    for dependency in report.get("dependencies") or []:
        for entry in (dependency, *(dependency.get("relatedDependencies") or [])):
            path = entry.get("filePath")
            if not isinstance(path, str):
                continue
            normalized = path.replace(chr(92), "/")
            if os.path.normcase(normalized).startswith(os.path.normcase(prefix)):
                entry["filePath"] = str(project / normalized[len(prefix):])


def dependency_check_attempts(invoke, log, output, timeout, diagnostic):
    def run_attempt(budget):
        start = log.tell()
        invoke(budget)
        log.seek(start)
        try:
            # Dependency-Check can exit zero without an analysis exception when
            # assemblies were found but dotnet was missing from PATH.
            if any(line.startswith("[ERROR] .NET Assembly Analyzer could not be initialized") for line in log):
                raise RuntimeError("Dependency-Check coverage is incomplete. Install a working .NET 8 "
                                   "runtime or SDK and make dotnet available on PATH for assembly analysis.")
        finally:
            log.seek(0, os.SEEK_END)

    deadline = time.monotonic() + timeout
    offset = log.tell()
    try:
        run_attempt(timeout)
        return
    except CommandTimeout:
        raise
    except RuntimeError:
        log.seek(offset)
        transient = False
        rejected = False
        for line in log:
            transient |= bool(re.search(r"SocketTimeoutException|ConnectTimeoutException|ConnectionClosedException|Connection reset", line))
            rejected |= bool(re.search(r"SSLHandshakeException|PKIX path building failed|Proxy Authentication Required", line))
        log.seek(0, os.SEEK_END)
        remaining = int(deadline - time.monotonic())
        if not transient or rejected or remaining < 2:
            raise
    diagnostic("OWASP Dependency-Check | Retrying once after a transient network failure")
    previous = output.with_suffix(".first-attempt")
    if output.is_file():
        output.replace(previous)
    try:
        run_attempt(remaining)
    finally:
        if previous.is_file() and not output.is_file():
            previous.replace(output)


def deduplicated_findings(issues, metadata):
    groups, counts = terminal_groups(issues, metadata)
    unique_findings = [
        {"severity": min((terminal_severity(row) for row in rows), key=SEVERITIES.index),
         "advisoryIds": sorted(aliases),
         "issueIds": [row["issue_id"] for row in rows]}
        for _, findings in groups for rows, aliases in findings
    ]
    return {"uniqueFindingCount": len(unique_findings),
            "uniqueFindingsBySeverity": dict(counts),
            "uniqueFindings": unique_findings}


def review_fingerprint(group, issues_by_id, evidence_by_id, project):
    observations = []
    for issue_id in group["issueIds"]:
        issue = issues_by_id[issue_id]
        evidence = evidence_by_id[issue_id]
        observation = {key: value for key, value in issue.items()
                       if key not in {"issue_id", "issue_number"}}
        if issue["scanner_name"] == NAMES["semgrep"]:
            source = project_source(issue["relative_file_path"], project)
            if not source:
                return None
            try:
                contents = (project / source).read_text(encoding="utf-8")
                rules = (KIT / "semgrep.yml").read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                return None
            observation["rule_id"] = issue["rule_id"].rsplit(".", 1)[-1]
            observation["reviewEvidence"] = evidence_digest([contents, rules])
        else:
            if not evidence.get("reviewEvidence"):
                return None
            observation["reviewEvidence"] = evidence["reviewEvidence"]
            observation["packagePurl"] = evidence.get("package")
            observation["advisoryAliases"] = evidence.get("aliases", [])
        observations.append(evidence_digest(observation))
    # Changes to any observation, including newly corroborating evidence, require review.
    return evidence_digest([group["severity"], group["advisoryIds"], sorted(set(observations))])


def trusted_review_verifier():
    # The managed verifier is installed by the operating-system administrator.
    # No worktree file, environment setting or PATH entry can select it.
    if os.name == "nt":
        import ctypes
        buffer = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
        if not 0 < length < len(buffer):
            return None
        system = Path(buffer.value)
        directory = system / "Accidion"
        verifier = directory / "VerifyFindingReviews.exe"
        powershell = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        try:
            if any(safe_report_path(path, stat.S_ISDIR) is None for path in (system, directory)):
                return None
            if safe_report_path(verifier, stat.S_ISREG) is None:
                return None
            if safe_report_path(powershell, stat.S_ISREG) is None:
                return None
            paths = ",".join("'" + str(path).replace("'", "''") + "'"
                             for path in (system, directory, verifier))
            acl_check = r"""
$ErrorActionPreference = 'Stop'
$trusted = @('S-1-5-18', 'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$write = [int][System.Security.AccessControl.FileSystemRights]::Write
$write = $write -bor [int][System.Security.AccessControl.FileSystemRights]::Delete
$write = $write -bor [int][System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles
$write = $write -bor [int][System.Security.AccessControl.FileSystemRights]::ChangePermissions
$write = $write -bor [int][System.Security.AccessControl.FileSystemRights]::TakeOwnership
$write = $write -bor 0x50000000
$sid = [System.Security.Principal.SecurityIdentifier]
foreach ($path in @(__PATHS__)) {
    if ([System.IO.Directory]::Exists($path)) {
        $acl = [System.IO.Directory]::GetAccessControl($path)
    } else {
        $acl = [System.IO.File]::GetAccessControl($path)
    }
    if ($acl.GetOwner($sid).Value -notin $trusted) { exit 1 }
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $raw.DiscretionaryAcl) { exit 1 }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -isnot [System.Security.AccessControl.CommonAce]) { exit 1 }
        if ($ace.AceQualifier -eq 'AccessAllowed' -and
            ($ace.AccessMask -band $write) -and
            $ace.SecurityIdentifier.Value -notin $trusted) { exit 1 }
    }
}
exit 0
""".replace("__PATHS__", paths)
            subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", acl_check],
                           capture_output=True, check=True, timeout=10, cwd=system,
                           env={"SystemRoot": str(system.parent), "WINDIR": str(system.parent)})
            return verifier
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    try:
        directory = Path("/etc").resolve(strict=True) / "accidion"
        verifier = directory / "verify-finding-reviews"
        if safe_report_path(directory, stat.S_ISDIR) is None or safe_report_path(verifier, stat.S_ISREG) is None:
            return None
        if not os.access(verifier, os.X_OK):
            return None
        for path in (verifier, *verifier.parents):
            info = path.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                return None
        return verifier
    except (OSError, ValueError, RuntimeError):
        return None


def verified_review_approvals(project, digests, now):
    if not digests:
        return {}, "not_needed"
    verifier = trusted_review_verifier()
    if verifier is None:
        return {}, "unavailable"
    # The verifier independently resolves this project in its trusted application
    # registry and returns only decisions authenticated for that application.
    request = {"schemaVersion": 1, "projectPath": str(project),
               "reviewDigests": sorted(digests)}
    try:
        environment = {}
        if os.name == "nt":
            windows = str(verifier.parents[2])
            environment = {"SystemRoot": windows, "WINDIR": windows}
        result = subprocess.run([verifier], input=json.dumps(request), encoding="utf-8",
                                capture_output=True, check=True, timeout=15,
                                cwd=verifier.parent, env=environment)
        response = json.loads(result.stdout)
        application = response["applicationId"]
        if (response["schemaVersion"] != 1 or response["projectPath"] != request["projectPath"]
                or not isinstance(application, str) or not application.strip()
                or not isinstance(response["approvals"], dict)):
            return {}, "invalid"
        approvals = {}
        for digest, decision in response["approvals"].items():
            if digest not in digests or decision["applicationId"] != application:
                continue
            reviewer = decision["securityReviewer"]
            approved = datetime.fromisoformat(decision["approvedAt"])
            expires = datetime.fromisoformat(decision["expiresAt"])
            if isinstance(reviewer, str) and reviewer.strip() and approved <= now < expires:
                approvals[digest] = {"applicationId": application, "securityReviewer": reviewer,
                                     "approvedAt": decision["approvedAt"], "expiresAt": decision["expiresAt"],
                                     "reviewDigest": digest}
        return approvals, "verified"
    except (OSError, UnicodeError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        return {}, "invalid"


def load_finding_reviews(path):
    cases = {}
    suspected = set()
    try:
        if safe_report_path(path, stat.S_ISREG) is None:
            return cases, suspected, "missing"
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["schemaVersion"] != 1:
            raise ValueError("Unsupported finding review schema")
        for case in data["cases"]:
            evidence = {key: case[key] for key in ("id", "reason", "advisoryReferences", "findings")}
            if (not all(isinstance(evidence[key], str) and evidence[key].strip() for key in ("id", "reason"))
                    or not isinstance(evidence["advisoryReferences"], list)
                    or not evidence["advisoryReferences"]
                    or not all(isinstance(url, str) and url.strip() for url in evidence["advisoryReferences"])
                    or not isinstance(evidence["findings"], list) or not evidence["findings"]):
                raise ValueError("Incomplete finding review evidence")
            digest = evidence_digest(evidence)
            for finding in evidence["findings"]:
                fingerprint = finding["fingerprint"]
                if (not re.fullmatch(r"[a-f0-9]{64}", fingerprint) or fingerprint in cases
                        or not isinstance(finding["subject"], str) or not finding["subject"].strip()):
                    raise ValueError("Invalid or duplicate review finding")
                cases[fingerprint] = {
                    "caseId": evidence["id"], "reason": evidence["reason"],
                    "advisoryReferences": evidence["advisoryReferences"],
                    "evidence": finding, "reviewDigest": digest,
                    "approvalStatus": "pending", "approval": None,
                }
        if (not isinstance(data["suspectedFingerprints"], list)
                or not all(re.fullmatch(r"[a-f0-9]{64}", value) for value in data["suspectedFingerprints"])):
            raise ValueError("Invalid suspected finding fingerprints")
        suspected = set(data["suspectedFingerprints"])
        if suspected.intersection(cases):
            raise ValueError("Overlapping review dispositions")
    except (OSError, UnicodeError, KeyError, TypeError, ValueError):
        return {}, set(), "invalid"
    return cases, suspected, "loaded"


def finding_dispositions(groups, issues, metadata, project, review_path, now):
    cases, suspected, review_status = load_finding_reviews(review_path)
    approvals, verification_status = verified_review_approvals(
        project, {case["reviewDigest"] for case in cases.values()}, now
    )
    issues_by_id = {issue["issue_id"]: issue for issue in issues}
    evidence_by_id = {issue["issue_id"]: evidence for issue, evidence in zip(issues, metadata, strict=True)}
    actionable = Counter(dict.fromkeys(SEVERITIES, 0))
    false_positive = actionable.copy()
    pending = suspected_count = 0
    fingerprints = [
        review_fingerprint(group, issues_by_id, evidence_by_id, project) if cases or suspected else None
        for group in groups
    ]
    occurrences = Counter(fingerprints)
    for group, fingerprint in zip(groups, fingerprints, strict=True):
        review = cases.get(fingerprint) if occurrences[fingerprint] == 1 else None
        if review:
            approval = approvals.get(review["reviewDigest"])
            if approval:
                review = {**review, "approvalStatus": "approved", "approval": approval}
            group["review"] = review
        if review and review["approvalStatus"] == "approved":
            group["disposition"] = "confirmed_false_positive"
            false_positive[group["severity"]] += 1
            continue
        is_suspected = fingerprint in suspected
        group["disposition"] = "pending_review" if review or is_suspected else "actionable"
        if is_suspected:
            group["review"] = {"approvalStatus": "pending", "suspectedFalsePositive": True,
                               "evidence": {"fingerprint": fingerprint}}
        pending += group["disposition"] == "pending_review"
        suspected_count += is_suspected
        actionable[group["severity"]] += 1
    return {
        "findingReviewStatus": review_status,
        "findingApprovalVerificationStatus": verification_status,
        "observedFindingCount": len(groups),
        "actionableFindingCount": sum(actionable.values()),
        "confirmedFalsePositiveCount": sum(false_positive.values()),
        "suspectedFalsePositiveCount": suspected_count,
        "pendingReviewCount": pending,
        "actionableFindingsBySeverity": dict(actionable),
        "falsePositiveFindingsBySeverity": dict(false_positive),
    }


def native_finding_count(name, report):
    if name == "gitleaks":
        return len(report or [])
    if name == "semgrep":
        return len(report["results"])
    if name == "dependency-check":
        return sum(len(item.get("vulnerabilities") or []) for item in report["dependencies"])
    if name == "grype":
        return len(report["matches"])
    if name == "checkov":
        return sum(len(scan["results"].get("failed_checks") or [])
                   for scan in (report if isinstance(report, list) else [report]))
    return 0  # Syft reports inventory.


def report_error(name, report):
    if name == "dependency-check":
        scan_info = report.get("scanInfo")
        if not isinstance(scan_info, dict) or not scan_info.get("engineVersion"):
            return "Dependency-Check JSON report is missing engine metadata."
        if scan_info.get("analysisExceptions"):
            for record in scan_info["analysisExceptions"]:
                error = record.get("exception") if isinstance(record, dict) else None
                if isinstance(error, dict) and isinstance(error.get("message"), str):
                    message = " ".join(error["message"].split())[:240]
                    if message:
                        return f"Dependency-Check coverage is incomplete. {message}"
            return "Dependency-Check reported analysis exceptions. Coverage is incomplete."
    if name == "semgrep" and report.get("errors"):
        return "Semgrep reported scan errors. See the individual report."
    if name == "checkov" and any(scan["summary"].get("parsing_errors")
                                for scan in (report if isinstance(report, list) else [report])):
        return "Checkov reported parsing errors. See the individual report."
    return None


def select_dockerfile(files, project):
    dockerfiles = files["dockerfiles"]
    root = [p for p in dockerfiles if p.parent == project and p.name == "Dockerfile"]
    if len(root) == 1:
        return root[0]
    return dockerfiles[0] if len(dockerfiles) == 1 else None


MAVEN_DEPENDENCY_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.8.1"
MAVEN_EFFECTIVE_POM = "org.apache.maven.plugins:maven-help-plugin:3.5.1:effective-pom"


def maven_effective_projects(args, root, target, log, timeout, env):
    # The effective model can contain interpolated settings and credentials.
    # Keep it and the goal's raw output out of all published scanner artifacts.
    with tempfile.TemporaryDirectory(prefix="maven-model-", dir=target) as directory:
        output = Path(directory) / "effective-pom.xml"
        with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as model_log:
            try:
                run([*args, MAVEN_EFFECTIVE_POM, f"-Doutput={output.as_posix()}"],
                    cwd=root, log=model_log, timeout=timeout, env=env, progress="Maven effective project model")
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                model_log.seek(0)
                for line in model_log:
                    if line.startswith("[ERROR]"):
                        print(line.rstrip(), file=log)
                raise RuntimeError(f"Could not obtain Maven effective project model: {error}") from error
        model = ElementTree.parse(output).getroot()
    return [model] if model.tag.rsplit("}", 1)[-1] == "project" else model.findall("{*}project")


def verify_maven_tree_configuration(trees, projects):
    keys = ("groupId", "artifactId", "version")
    if Counter(tuple(tree[key] for key in keys) for tree in trees) != Counter(
        tuple(project.findtext(f"{{*}}{key}") for key in keys) for project in projects
    ):
        raise RuntimeError("Maven dependency graphs do not match the effective reactor projects")

    for project in projects:
        filters = set()
        for path in ("{*}build/{*}pluginManagement/{*}plugins/{*}plugin", "{*}build/{*}plugins/{*}plugin"):
            for plugin in project.findall(path):
                if (plugin.findtext("{*}artifactId") != "maven-dependency-plugin"
                        or plugin.findtext("{*}groupId", "org.apache.maven.plugins") != "org.apache.maven.plugins"):
                    continue
                configs = plugin.findall("{*}configuration")
                for execution in plugin.findall("{*}executions/{*}execution"):
                    if execution.findtext("{*}id") == "default-cli":
                        configs.extend(execution.findall("{*}configuration"))
                for config in configs:
                    for option in config:
                        name = option.tag.rsplit("}", 1)[-1]
                        value = "".join(option.itertext()).strip()
                        if (name in {"includes", "excludes"} and value
                                or name == "scope" and value not in {"", "test", "runtime"}):
                            filters.add(name)
        if filters:
            module = project.findtext("{*}artifactId")
            raise RuntimeError(f"Accidion cannot verify an unfiltered Maven dependency tree for {module}; "
                               f"effective Maven tree filters: {', '.join(sorted(filters))}")


def maven_tree_modules(log, offset):
    """Count the projects in which Maven actually ran the explicit tree goal."""
    heading = re.compile(r"^\[INFO\] --- (?:maven-)?dependency(?:-plugin)?:[^: ]+:tree"
                         r" \(default-cli\) @ (\S+) ---$")
    modules = Counter()
    log.seek(offset)
    try:
        for line in log:
            line = re.sub(r"\x1b\[[0-9;]*m", "", line.rstrip())
            if line == "[INFO] BUILD FAILURE":
                raise RuntimeError("Maven reported a failed build")
            if match := heading.fullmatch(line):
                modules[match[1]] += 1
    finally:
        log.seek(0, os.SEEK_END)
    if not modules:
        raise RuntimeError("Maven did not log dependency tree executions. Check Maven logging configuration")
    return modules


def maven_runtime_inventory(target, expected_modules, effective_projects=None):
    trees = []
    inventory = set()
    for graph in sorted(target.glob("maven-modules/*/*/*/graph.json")):
        data, = maven_trees(graph)
        trees.append(data)
        pending = [(node, True) for node in data.get("children") or []]
        matched = set()
        while pending:
            node, runtime_branch = pending.pop()
            required = runtime_branch and node["scope"] in {"compile", "runtime"}
            pending.extend((child, required) for child in node.get("children") or [])
            group, artifact, version = (node[key] for key in ("groupId", "artifactId", "version"))
            classifier = node.get("classifier") or ""
            directory = graph.parent.joinpath(*group.split("."), artifact, version)
            stem = f"{artifact}-{version}" + (f"-{classifier}" if classifier else "")
            artifacts = {
                path for path in (directory.iterdir() if directory.is_dir() else ())
                if path.name.startswith(stem + ".") and path.is_file()
                and (path.suffix == ".pom") == (node["type"] == "pom")
            }
            if required and not artifacts:
                raise RuntimeError(f"Maven did not stage {group}:{artifact}:{version}"
                                   f" for {data['groupId']}:{data['artifactId']}")
            matched.update(artifacts)
            if required:
                inventory.add((group, artifact, version, classifier, node["type"]))
        graph.unlink()
        # copy-dependencies can also stage companion POMs when configured to do so.
        companions = {path.parent / f"{path.parent.parent.name}-{path.parent.name}.pom" for path in matched}
        for path in graph.parent.rglob("*"):
            repository_stem = f"{path.parent.parent.name}-{path.parent.name}"
            # Maven repository metadata does not use artifact-version filenames.
            if (path.name.startswith((repository_stem + ".", repository_stem + "-"))
                    and path.is_file() and path not in matched and path not in companions):
                raise RuntimeError(f"Maven staged an artifact absent from the dependency graph for "
                                   f"{data['groupId']}:{data['artifactId']}: {path.name}")
    actual_modules = Counter(data["artifactId"] for data in trees)
    if missing := expected_modules - actual_modules:
        raise RuntimeError("Missing dependency graphs for Maven modules: " + ", ".join(sorted(missing.elements())))
    if actual_modules != expected_modules:
        raise RuntimeError("Maven dependency graphs do not match the logged module executions")
    if effective_projects is not None:
        verify_maven_tree_configuration(trees, effective_projects)
    write_json(target / "maven-dependency-tree.json", trees[0] if len(trees) == 1 else trees)
    return inventory


def resolve_dependencies(project, builds, out, log, diagnostic, *, timeout=3600, env=None):
    failures = []
    maven_inventory = set()
    for index, (family, root, tool) in enumerate(builds):
        try:
            if not tool:
                raise RuntimeError(f"No usable {family} build tool for {root.relative_to(project)}")
            target = out / str(index)
            target.mkdir()
            if family == "maven":
                pom = ElementTree.parse(root / "pom.xml").getroot()
                # Maven evaluates these expressions for each effective project, including
                # profile-selected and nested modules. Each module owns its output files.
                module_output = (
                    target.as_posix() + "/maven-modules/${project.groupId}/${project.artifactId}/${project.version}"
                )
                reactor = (pom.find("{*}modules/{*}module") is not None
                           or pom.find("{*}profiles/{*}profile/{*}modules/{*}module") is not None)
                lifecycle = ["package"] if reactor else []
                skip_tests = ["-DskipTests"] if reactor else []
                # Use the same properties in both invocations so they activate
                # the same Maven profiles. Explicit plugin filters are checked
                # against the effective model.
                verification_args = [
                    *tool, "-B", "-e", "-f", root / "pom.xml", *skip_tests,
                    "-Dincludes=", "-Dexcludes=", "-Dscope=test",
                    "-DincludeScope=runtime", "-Dmdep.useRepositoryLayout=true",
                    f"-DoutputDirectory={module_output}",
                    "-DoutputType=json", f"-DoutputFile={module_output}/graph.json",
                ]
                args = [*verification_args, *lifecycle,
                        f"{MAVEN_DEPENDENCY_PLUGIN}:copy-dependencies", f"{MAVEN_DEPENDENCY_PLUGIN}:tree"]
                print(f"\n--- Maven runtime dependency resolution in {root} ---", file=log, flush=True)
                maven_env = dict(os.environ if env is None else env)
                event_logger = "-Dorg.slf4j.simpleLogger.log.org.apache.maven.cli.event.ExecutionEventLogger=info"
                maven_env["MAVEN_OPTS"] = (maven_env.get("MAVEN_OPTS", "") + " " + event_logger).strip()
                started = time.monotonic()
                effective_projects = maven_effective_projects(verification_args, root, target, log, timeout, maven_env)
                remaining = int(timeout - (time.monotonic() - started))
                if remaining <= 0:
                    raise CommandTimeout(f"Maven dependency resolution exceeded the {timeout}-second timeout")
                offset = log.tell()
                run(args, cwd=root, log=log, timeout=remaining, env=maven_env, progress="Maven dependency resolution")
                maven_inventory.update(maven_runtime_inventory(target, maven_tree_modules(log, offset), effective_projects))
                continue

            args = [*tool, "--no-daemon", "--no-configuration-cache", "--console=plain", "--init-script",
                    KIT / "accidion-dependencies.gradle", f"-PaccidionDependencyDirectory={target}",
                    "accidionCollectDependencies"]
            if paths := os.getenv("ACCIDION_GRADLE_JDK_PATHS"):
                args.insert(len(tool), f"-Porg.gradle.java.installations.paths={paths}")
            run(args, cwd=root, log=log, timeout=timeout, env=env, progress="Gradle dependency resolution")
            try:
                run([*args[:-1], "accidionDependencyPaths"], cwd=root, log=log,
                    timeout=timeout, env=env, progress="Gradle dependency graph")
            except Exception as error:
                diagnostic(f"gradle dependency paths unavailable ({type(error).__name__})")
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, ElementTree.ParseError) as error:
            failure = f"{family} dependency resolution failed for {root.relative_to(project)}: {error}"
            if family == "maven":
                failure += ". See run.log for Maven output and stack traces"
            diagnostic(failure)
            failures.append(failure)
    if failures:
        raise RuntimeError("; ".join(failures))
    return maven_inventory


def include_maven_inventory(components, inventory):
    """Use Maven's resolved coordinates when an archive has no usable package metadata."""
    known = {row.get("purl", "") for row in components.values()}
    for group, artifact, version, classifier, kind in sorted(inventory):
        base = f"pkg:maven/{quote(group, safe='')}/{quote(artifact, safe='')}@{quote(version, safe='')}"
        qualifiers = []
        if classifier:
            qualifiers.append(f"classifier={quote(classifier, safe='')}")
        if kind != "jar":
            qualifiers.append(f"type={quote(kind, safe='')}")
        purl = base + ("?" + "&".join(qualifiers) if qualifiers else "")
        if purl in known or (not qualifiers and base + "?type=jar" in known):
            continue
        components[purl] = {"type": "library", "bom-ref": purl, "group": group,
                            "name": artifact, "version": version, "purl": purl}
        known.add(purl)


def maven_trees(path):
    data = path.read_text(encoding="utf-8").strip()
    decoder = json.JSONDecoder()
    while data:
        tree, offset = decoder.raw_decode(data)
        if isinstance(tree, list):
            yield from tree
        else:
            yield tree
        data = data[offset:].lstrip()


def gradle_source_label(project, source, coordinate, *, project_dependency=False):
    # Require a unique literal in a dependencies block. Dynamic declarations have no verified line.
    argument = re.escape(coordinate)
    if project_dependency:
        argument = r"""project\s*\(\s*['"]""" + argument + r"""['"]\s*\)"""
    else:
        argument = r"""['"]""" + argument + r"""(?=[:'"])"""
    literal = re.compile(r"\s*\w+\s*(?:\(\s*|\s+)" + argument)
    try:
        content = (project / source).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return None
    # Keep line offsets while excluding block comments.
    content = re.sub(r"/\*.*?\*/", lambda match: re.sub(r"[^\n]", " ", match[0]), content, flags=re.S)
    block = None
    depth = 0
    matches = []
    for number, raw in enumerate(content.splitlines(), 1):
        line = raw.split("//", 1)[0]
        if re.match(r"\s*dependencies\s*\{", line):
            block = depth
        if block is not None and literal.match(line):
            matches.append(number)
        structure = re.sub(r"""(['"]).*?\1""", "", line)
        depth += structure.count("{") - structure.count("}")
        if block is not None and depth <= block:
            block = None
    return source_label(source, matches[0]) if len(matches) == 1 else None


def dependency_contexts(project, builds, deps, diagnostic, poms, *,
                        maven_reports=None):
    modules = defaultdict(list)
    for pom in poms:
        try:
            root = ElementTree.parse(pom).getroot()
            group = root.findtext("{*}groupId") or root.findtext("{*}parent/{*}groupId")
            modules[group, root.findtext("{*}artifactId")].append(pom)
        except (OSError, ElementTree.ParseError):
            continue

    paths = defaultdict(list)

    @functools.cache
    def declaration(pom, coordinate, version):
        name, start, end = find_maven_declaration(project, coordinate, version, declaration_pom=pom)
        return source_label(name, start, end) if name else None

    def add(index, family, source, chain, declared, configuration=None, project_index=None):
        coordinate, version = chain[-1]
        entry = {
            "build": index, "family": family,
            "module": str(Path(source).parent.as_posix()) if source else None,
            "buildFile": source, "declaration": declared, "chain": chain,
            "configuration": configuration, "projectIndex": project_index,
        }
        if entry not in paths[coordinate, version]:
            paths[coordinate, version].append(entry)

    for index, (family, root, _) in enumerate(builds):
        target = deps / str(index)
        try:
            if family == "gradle":
                file = deps.parent / f"gradle-dependency-paths-{index}.json"
                for row in json.loads(file.read_text(encoding="utf-8")):
                    source = project_source(root / row["source"], project)
                    chain = [tuple(node) for node in row["chain"]]
                    add(index, family, source, chain,
                        gradle_source_label(project, source, row["requested"], project_dependency=row.get("requestedProject", False))
                        if source and row["requested"] else None,
                        row["configuration"], row.get("projectIndex"))
                continue

            tree = target / "maven-dependency-tree.json"
            trees = MavenTreeReport(tree) if maven_reports is None else maven_reports.get(tree)
            if trees is None:
                diagnostic(f"{family} dependency path evidence unavailable (FileNotFoundError)")
                continue
            for data in trees:
                candidates = [pom for pom in modules[data.get("groupId"), data.get("artifactId")]
                              if pom.is_relative_to(root)]
                pom = candidates[0] if len(candidates) == 1 else None
                source = project_source(pom, project)
                module = (f"{data['groupId']}:{data['artifactId']}", data["version"])
                for direct in data.get("children") or []:
                    coordinate = f"{direct['groupId']}:{direct['artifactId']}"
                    declared = declaration(pom, coordinate, direct["version"]) if pom else None
                    pending = [(direct, [module])]
                    while pending:
                        node, ancestors = pending.pop()
                        chain = [*ancestors, (f"{node['groupId']}:{node['artifactId']}", node["version"])]
                        add(index, family, source, chain, declared)
                        pending.extend((child, chain) for child in reversed(node.get("children") or []))
            if trees.error is not None:
                diagnostic(f"{family} dependency path evidence unavailable ({trees.error})")
        except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
            diagnostic(f"{family} dependency path evidence unavailable ({type(error).__name__})")
    return paths


class MavenTreeReport:
    """Retain parsed trees for terminal evidence, including any prefix before an error."""

    def __init__(self, path):
        self.trees = []
        self.error = None
        try:
            self.trees.extend(maven_trees(path))
        except (OSError, ValueError, TypeError, AttributeError) as error:
            self.error = type(error).__name__

    def __iter__(self):
        return iter(self.trees)


def archive_carriers(locations, deps, dependency_paths):
    """Match only artifacts staged under a build index in repository layout."""
    found = set()
    for location in locations:
        normalized = location.replace(chr(92), "/")
        prefix = deps.as_posix().rstrip("/") + "/"
        if normalized.startswith(prefix):
            normalized = normalized[len(prefix):]
        normalized = normalized.lstrip("/")
        archive = re.search(r"(?i)\.jar(?=$|[/!:])", normalized)
        if not archive:
            continue
        parts = normalized[:archive.end()].split("/")
        if len(parts) < 5 or not parts[0].isdigit():
            continue
        build = int(parts[0])
        # Both module layouts insert four path segments before the repository layout.
        group_start = {"gradle-modules": 5, "maven-modules": 5}.get(parts[1], 1)
        artifact, version, filename = parts[-3:]
        group = ".".join(parts[group_start:-3])
        coordinate = f"{group}:{artifact}"
        if (group and (filename == f"{artifact}-{version}.jar" or filename.startswith(f"{artifact}-{version}-"))
                and any(path["build"] == build for path in dependency_paths.get((coordinate, version), ()))):
            project_index = int(parts[2]) if parts[1] == "gradle-modules" and parts[2].isdigit() else None
            configuration = parts[3] if project_index is not None else None
            found.add((build, coordinate, version, project_index, configuration))
    return found


def enrich_dependency_finding(issue, evidence, dependency_paths, deps, target):
    package = terminal_package(issue, evidence.get("package"))
    coordinate, version = package[1:3] if package and package[0] == "maven" else (None, None)
    if not package and (native_coordinate := issue.get("maven_coordinate")):
        coordinate, _, version = native_coordinate.rpartition(":")
    locations = evidence.get("locations", [])
    nested = any(re.search(r"(?i)\.jar[!/:].*\.jar(?:$|[/!:])", path) for path in locations)
    carriers = archive_carriers(locations, deps, dependency_paths) if target != "container" else set()
    packaged = evidence.get("shaded") or nested
    if not coordinate and len(carriers) == 1 and not packaged and issue["scanner_name"] == NAMES["dependency-check"]:
        artifact = evidence.get("artifactName")
        if artifact and any(path.replace(chr(92), "/").endswith(f"/{artifact}") for path in locations):
            _, coordinate, version, _, _ = next(iter(carriers))
            issue.update(maven_coordinate=f"{coordinate}:{version}", installed_version=version,
                         affected_dependency=coordinate)
            issue["evidence_limitations"].pop("installed_version", None)
    different = [carrier for carrier in carriers if carrier[1:3] != (coordinate, version)]

    def graph_routes(artifact):
        build, name, installed, project_index, configuration = artifact
        return [path for path in dependency_paths[name, installed] if path["build"] == build
                and (project_index is None or path["projectIndex"] == project_index
                     and path["configuration"] == configuration)]
    paths = []
    if packaged:
        issue["packaged_dependency"] = "Shaded JAR" if evidence.get("shaded") else "Embedded JAR"
        issue["containing_artifacts"] = sorted({f"{carrier[1]}:{carrier[2]}" for carrier in different})
        for carrier in different:
            paths.extend(graph_routes(carrier))
    elif coordinate and target != "container":
        # A different staged archive without explicit packaging evidence is ambiguous.
        if carriers:
            for artifact in carriers:
                if artifact[1:3] == (coordinate, version):
                    paths.extend(graph_routes(artifact))
        else:
            paths = dependency_paths.get((coordinate, version), ())

    if locations:
        issue["scanner_artifact_locations"] = locations
    if artifact_name := evidence.get("artifactName"):
        issue["scanner_artifact_name"] = artifact_name
    limits = issue["evidence_limitations"]
    if not paths:
        limits["dependency_path"] = (
            "Container package evidence cannot establish the application build path." if target == "container"
            else "The containing artifact could not be tied to a resolved Maven or Gradle graph." if packaged
            else "No matching resolved Maven or Gradle coordinate and version was established. Check build resolution diagnostics and run dependency verification."
        )
        return

    paths = sorted({json.dumps(path, sort_keys=True): path for path in paths}.values(),
                   key=lambda path: (path["build"], path["module"] or "", str(path["chain"]), path["configuration"] or ""))
    issue["dependency_paths"] = paths
    issue["dependency_chains"] = list(dict.fromkeys(
        " -> ".join(f"{name}:{version}" if version else name for name, version in path["chain"]) for path in paths
    ))
    issue["dependency_type"] = " / ".join(sorted({
        "Direct" if len(path["chain"]) == 2 else "Transitive" for path in paths
    }))
    if packaged:
        issue["dependency_type"] = f"{issue['packaged_dependency']} via {issue['dependency_type'].lower()} carrier"
    direct = {tuple(path["chain"][1]) for path in paths}
    if len(direct) == 1:
        issue["direct_dependency"], issue["direct_dependency_version"] = next(iter(direct))
    parents = {tuple(path["chain"][-2]) for path in paths if len(path["chain"]) > 2}
    if len(parents) == 1 and all(len(path["chain"]) > 2 for path in paths):
        issue["parent_dependency"], issue["parent_version"] = next(iter(parents))
    declarations = {path["declaration"] for path in paths}
    if None in declarations:
        limits["dependency_declaration"] = (
            "At least one graph path has no unique literal declaration in its module build file. "
            "Check inherited POMs, profiles, Gradle version catalogs, and convention plugins."
        )
    if len(declarations) == 1 and None not in declarations:
        source, _, lines = next(iter(declarations)).rpartition(":")
        start, _, end = lines.partition("-")
        issue.update(source_file=source, relative_file_path=source, affected_filename=Path(source).name,
                     start_line=int(start), end_line=int(end or start))
        for field in ("source_file", "relative_file_path", "affected_filename", "start_line", "end_line"):
            limits.pop(field, None)


def scanner_selection(value):
    names = [name.strip().lower() for name in value.split(",")]

    invalid = [name for name in names
               if name != "all" and name not in REPORTS]

    if invalid:
        raise argparse.ArgumentTypeError(
            "Invalid scanner selection: " + ", ".join(invalid)
        )

    if "all" in names:
        if len(set(names)) != 1:
            raise argparse.ArgumentTypeError(
                "Use all by itself or select individual scanners"
            )
        return tuple(REPORTS)

    return tuple(dict.fromkeys(names))


def args_for(argv=None):
    def nonempty(value):
        if not value.strip():
            raise argparse.ArgumentTypeError("requires a non-empty value")
        return value

    def directory_path(value):
        return Path(nonempty(value))

    parser = argparse.ArgumentParser(prog="bash ./security-scan.sh", description=__doc__,
                                     allow_abbrev=False, add_help=False)
    parser.add_argument("-h", "--help", action="store_true", help="Show this help message and exit")
    parser.add_argument("--project-path", type=directory_path, default=Path.cwd(),
                        help="Application directory (default: current directory)")
    parser.add_argument("--report-dir", type=directory_path, help="Private report parent outside the application")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_true", help="Preview without installing tools or writing reports")
    modes.add_argument("--setup-only", action="store_true", help="Verify or install tools without running scans")
    parser.add_argument("--no-install", action="store_true", help="Use existing tools. Can be combined with either mode")
    images = parser.add_mutually_exclusive_group()
    images.add_argument("--image", type=nonempty, help="Scan a locally available Docker image")
    images.add_argument("--build-image", action="store_true", help="Build the discovered Dockerfile locally")
    parser.add_argument("--details", action="store_true", help="Show all findings and per-scanner evidence")
    parser.add_argument("--verbose", action="store_true", help="Show scanner and dependency-resolution diagnostics")
    parser.add_argument(
        "--scanner",
        type=scanner_selection,
        default=tuple(REPORTS),
        help="Select all or comma-separated scanner names"
    )
    options = parser.parse_args(argv)
    if options.help:
        parser.print_help()
        parser.exit()
    return options


def validate_report_directory(path, label):
    for parent in (path, *path.parents):
        if parent.exists():
            if not parent.is_dir():
                raise ValueError(f"{label} must be a directory: {parent}")
            if not os.access(parent, os.W_OK | os.X_OK):
                raise ValueError(f"{label} requires a writable directory: {parent}")
            return


def safe_report_path(path, expected_type):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not expected_type(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"Unsafe report path: {path}")
    return info


def protect_project_reports(project):
    git = shutil.which("git")
    if not git:
        if any(os.path.lexists(parent / ".git") for parent in (project, *project.parents)):
            raise ValueError("Git is required to protect project reports from accidental commits")
        return

    def git_call(*args, allowed=(0,), input=None):
        result = subprocess.run([git, "-C", project, *args], input=input, capture_output=True)
        if result.returncode not in allowed:
            raise ValueError(result.stderr.decode(errors="replace").strip() or f"git {args[0]} failed")
        return result

    if git_call("rev-parse", "--is-inside-work-tree", allowed=(0, 128)).stdout.strip() != b"true":
        if any(os.path.lexists(parent / ".git") for parent in (project, *project.parents)):
            raise ValueError("Git could not verify the application worktree")
        return
    paths = [f"reports/{name}" for name in GENERATED_REPORTS]
    pathspecs = [f":(icase,literal){path}" for path in paths]
    if git_call("ls-files", "-z", "--", *pathspecs).stdout:
        raise ValueError("A generated report path is tracked by Git. Remove it from the index before scanning")
    prefix = git_call("rev-parse", "--show-prefix").stdout.removesuffix(b"\n").removesuffix(b"\r")
    if b"\n" in prefix or b"\r" in prefix:
        raise ValueError("Cannot write literal Git exclusions for an application path containing a line break")
    exclude = project / os.fsdecode(git_call("rev-parse", "--git-path", "info/exclude")
                                    .stdout.removesuffix(b"\n").removesuffix(b"\r"))
    safe_report_path(exclude.parent, stat.S_ISDIR)
    exclude.parent.mkdir(exist_ok=True)
    info = safe_report_path(exclude, stat.S_ISREG)
    if info and info.st_nlink != 1:
        raise ValueError(f"Unsafe Git exclusion file: {exclude}")
    rules = {path.encode(): path.encode() for path in paths}
    rules[b"reports/.accidion-export-probe/report.json"] = b"reports/.accidion-export-*/"

    def ignored_paths(paths):
        result = git_call("check-ignore", "-z", "--stdin", allowed=(0, 1),
                          input=b"".join(path + b"\0" for path in paths))
        return set(result.stdout.split(b"\0"))

    missing = rules.keys() - ignored_paths(rules)
    if missing:
        with exclude.open("a+b") as output:
            output.seek(0)
            existing = set(output.read().splitlines())
            directory = re.sub(rb"([\\*?\[\] ])", rb"\\\1", prefix)
            new_rules = [b"/" + directory + rules[path] for path in sorted(missing)]
            lines = [rule for rule in new_rules if rule not in existing]
            if lines:
                output.write(b"\n" + b"\n".join(lines) + b"\n")
        if not missing.issubset(ignored_paths(missing)):
            raise ValueError("Git ignore rules override the local report exclusions")


def hold_report_directory(path, stack):
    identity = safe_report_path(path, stat.S_ISDIR)
    if identity is not None and sys.platform.startswith("linux"):
        identity = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, identity)
    if not report_directory_matches(path, identity):
        raise ValueError(f"Report directory changed during preparation: {path}")
    return identity


def report_directory_matches(path, identity):
    expected = os.fstat(identity) if isinstance(identity, int) else identity
    current = safe_report_path(path, stat.S_ISDIR)
    return current is not None and expected is not None and os.path.samestat(expected, current)


def report_directory_path(path, identity):
    return Path(f"/proc/self/fd/{identity}") if isinstance(identity, int) else path


def prepare_project_reports(project, home, stack):
    # Keep the kernel lock outside the worktree and release it even on scan errors.
    key = hashlib.sha256(os.fsencode(os.path.normcase(project))).hexdigest()
    locks = home / "report-locks"
    locks.mkdir(parents=True, exist_ok=True)
    safe_report_path(locks, stat.S_ISDIR)
    lock_path = locks / key
    safe_report_path(lock_path, stat.S_ISREG)
    lock = stack.enter_context(lock_path.open("ab"))
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        raise ValueError(f"Could not lock project reports for {project}: {error}") from error

    destination = project / "reports"
    safe_report_path(destination, stat.S_ISDIR)
    if os.path.lexists(destination / ".git"):
        raise ValueError(f"Project reports cannot be written to a separate Git repository: {destination}")
    protect_project_reports(project)
    destination.mkdir(exist_ok=True)
    identity = hold_report_directory(destination, stack)
    output_dir = report_directory_path(destination, identity)
    outputs = [output_dir / name for name in GENERATED_REPORTS]
    for output in outputs:
        safe_report_path(output, stat.S_ISREG)
    for output in reversed(outputs):
        output.unlink(missing_ok=True)
    return destination, identity


def export_project_reports(destination, identity, report_dir, statuses, *, project_identity=None):
    with ExitStack() as publication:
        project = destination.parent
        if project_identity is not None:
            if (not report_directory_matches(project, project_identity)
                    or project.resolve(strict=True) != project):
                raise ValueError(f"Application directory changed during the scan: {project}")
            # Recheck tracked paths in case the Git index changed during the scan.
            protect_project_reports(project)

        current = safe_report_path(destination, stat.S_ISDIR)
        if current is None and project_identity is not None:
            # The caller still holds the original project lock. Only recover an absent
            # directory in the same application, never adopt a replacement directory.
            destination.mkdir(mode=0o700)
            identity = hold_report_directory(destination, publication)
        if not report_directory_matches(destination, identity):
            raise ValueError(f"Project report directory changed during the scan: {destination}")
        output_dir = report_directory_path(destination, identity)
        if os.path.lexists(output_dir / ".git"):
            raise ValueError(f"Project reports cannot be written to a separate Git repository: {destination}")
        scanner_reports = [
            Path(path).name
            for entry in statuses.values() if entry["status"] == "success"
            for path in (entry["report"], *entry.get("additionalReports", ())) if path
        ]
        # Stage every sanitized report before publication and publish the summary last.
        with tempfile.TemporaryDirectory(prefix=".accidion-export-", dir=output_dir) as directory:
            staging = Path(directory)
            names = [*scanner_reports]
            if safe_report_path(report_dir / DASHBOARD, stat.S_ISREG) is not None:
                names.append(DASHBOARD)
            names.append("security-summary.json")
            for name in names:
                shutil.copyfile(report_dir / name, staging / name)
            if not report_directory_matches(destination, identity):
                raise ValueError(f"Project report directory changed while staging reports: {destination}")
            for name in names:
                safe_report_path(output_dir / name, stat.S_ISREG)
            for name in names:
                (staging / name).replace(output_dir / name)


def execute(options, system, arch, *, in_memory_preview=False):
    with ExitStack() as stack:
        return execute_with_reports(options, system, arch, stack, in_memory_preview=in_memory_preview)


def scanner_progress_message(label, status, duration=0, count=None, unit="finding", reason=None):
    if status == "running":
        result = "Scanning in progress"
    elif count is None:
        result = reason or "No results available"
    else:
        result = f"{count} {unit if count == 1 else unit + 's'}"
        if reason:
            result += f" | {reason}"
    return f"{label}: {status} | {duration:.2f}s | {result}"


def execute_with_reports(options, system, arch, stack, *, in_memory_preview=False):
    os.umask(0o077)
    for filename in (() if in_memory_preview and options.dry_run else TOOLKIT_FILES):
        path = KIT / filename
        if not path.is_file() or not os.access(path, os.R_OK):
            raise ValueError(f"Required toolkit file is missing or unreadable: {path}. "
                             "Restore the complete kit and retry.")
    project = options.project_path.resolve()
    if not project.is_dir():
        raise ValueError(f"Application path must be an accessible directory: {project}")
    timeout = int(os.getenv("ACCIDION_SCAN_TIMEOUT", "3600"))
    if timeout < 1:
        raise ValueError("ACCIDION_SCAN_TIMEOUT must be a positive number of seconds")
    nvd_mirror = os.getenv("ACCIDION_NVD_MIRROR")
    if not nvd_mirror:
        nvd_mirror = os.getenv("ACCIDION_NVD_DATAFEED_URL")
        if nvd_mirror is None and not os.getenv("NVD_API_KEY"):
            nvd_mirror = "https://dependency-check.github.io/DependencyCheck_Builder/nvd_cache/nvdcve-{0}.json.gz"
    if nvd_mirror:
        mirror = urlsplit(nvd_mirror)
        if (mirror.scheme != "https" or not mirror.hostname or mirror.username is not None
                or mirror.query or mirror.fragment or mirror.path.count("{0}") != 1
                or any(character.isspace() for character in nvd_mirror)):
            raise ValueError("The NVD feed requires an HTTPS URL template with exactly one {0} and no credentials")
    files = discover(project)
    roots = {family: build_roots(files, family) for family in ("maven", "gradle")}
    app_name = application_name(project, roots)
    application_directory = report_application_directory(app_name)
    dockerfile = select_dockerfile(files, project)
    if options.build_image and not dockerfile:
        raise ValueError("--build-image requires a root Dockerfile or exactly one discovered Dockerfile. "
                         "Select the application directory or pass --image IMAGE.")
    image_requested = bool(options.image or options.build_image)
    java_app = bool(files["java"] or files["jars"] or files["maven"] or files["gradle"])
    java_needed = bool(files["jars"] or files["maven"] or files["gradle"])
    package_app = java_app or any(files[technology] for technology in MANIFESTS.values())
    scan_exclusions = []
    launcher = os.environ.get("ACCIDION_STANDALONE_LAUNCHER")
    toolkit = [KIT / name for name in (*TOOLKIT_FILES, "security-scan.sh", "python-bootstrap.sh",
                                       "scripts/security-scan.template.sh")]
    if launcher:
        toolkit.append(Path(launcher).resolve())
    for path in toolkit:
        if path.is_relative_to(project):
            scan_exclusions.append(path.relative_to(project))

    applicability = {
        "gitleaks": None,
        "semgrep": None if java_app or files["sql"] else "No inputs for bundled Java and SQL rules",
        "dependency-check": None if java_needed else "No Maven/Gradle build files or Java archives",
        "syft": None if package_app else "No supported package manifests or Java inputs",
        "grype": None if package_app or image_requested else "No supported package manifests or container target",
        "checkov": None if files["iac"] or files["dockerfiles"] else (
            "OpenTofu files found, but native .tofu/.tofu.json coverage is unavailable"
            if files["opentofu"] else "No supported infrastructure candidates"),
    }
    selected = set(getattr(options, "scanner", REPORTS))
    required = os.getenv("ACCIDION_REQUIRED_SCANNERS")
    policy = set(scanner_selection(required)) if required else set()
    if policy and (options.setup_only or options.dry_run):
        raise ValueError("Configured policy requires a full scan execution")
    if not policy.issubset(selected):
        raise ValueError("Scanner selection omits scanners required by ACCIDION_REQUIRED_SCANNERS")
    prerequisites = set()

    if image_requested and "grype" not in selected:
        raise ValueError("Docker image scanning requires Grype")

    complete_scan = selected == set(REPORTS)

    scan_package_grype = (
        "grype" in selected
        and package_app
        and (not image_requested or complete_scan)
    )

    if scan_package_grype and "syft" not in selected:
        prerequisites.add("syft")

    active_scanners = selected | prerequisites

    for name in REPORTS:
        if name not in active_scanners:
            applicability[name] = "Scanner not selected"

    provision_scanners = {
        name for name in active_scanners
        if applicability[name] is None
        or (complete_scan and options.setup_only)
    }

    dependency_work = bool(
        provision_scanners & {"dependency-check", "syft"}
    )

    home = Path(os.environ.get("ACCIDION_HOME", Path.home() / ".accidion")).resolve()
    report_parent = (options.report_dir or home / "reports").resolve()
    application_reports = (report_parent / application_directory).resolve()
    cache = (home / "tools").resolve()
    if report_parent.is_relative_to(project):
        raise ValueError(f"Private report directory must be outside the application: {report_parent}")
    if application_reports.is_relative_to(project) or application_reports.parent != report_parent:
        raise ValueError(f"Application report directory must stay under the private report parent: {application_reports}")
    if cache.is_relative_to(project):
        raise ValueError(f"Tool cache must be outside the application: {cache}")
    validate_report_directory(application_reports, "Private report path")

    discovery = {key: len(items) for key, items in files.items()}
    if options.dry_run:
        print(json.dumps({"platform": system, "architecture": arch, "project": str(project),
                          "applicationName": app_name, "reportApplicationDirectory": application_directory,
                          "discovery": discovery, "buildRoots": {
                              k: [str(p.relative_to(project)) for p in v] for k, v in roots.items()},
                          "installMissing": not options.no_install,
                          "scanContainer": image_requested,
                          "selectedScanners": sorted(selected),
                          "prerequisiteScanners": sorted(prerequisites),
                          "scanners": applicability}, indent=2))
        return 0

    if not options.setup_only:
        try:
            project_identity = hold_report_directory(project, stack)
            destination, report_identity = prepare_project_reports(project, home, stack)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise ValueError(f"Project report export could not be prepared: {error}") from error
    report_dir = private_run_path(application_reports)
    total_started = time.perf_counter()
    started = datetime.now(timezone.utc)
    scan_clock = time.monotonic()
    redactor = Redactor()
    live_log = report_dir / "run.log"
    live_log.touch()
    statuses = {}
    issues = []
    terminal_metadata = []
    diagnostics = []

    def emit(message, *, quiet=False):
        # Preserve spacing between sections and flatten controls in scanner evidence.
        prefix = "\n" if message.startswith("\n") else ""
        safe = "".join(char if char.isprintable() else " " for char in redactor.text(message.lstrip("\n")))
        if not quiet or options.verbose:
            print(prefix + safe, flush=True)
        with live_log.open("a", encoding="utf-8") as output:
            output.write(prefix + safe + "\n")

    def diagnostic(message):
        emit(message, quiet=True)

    emit("=== Accidion Security Scan ===" if not options.setup_only else "=== Accidion Setup ===")
    terminal_field(diagnostic, "Application", app_name)
    terminal_field(diagnostic, "Project directory", project)
    operating_system = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}.get(system, system)
    terminal_field(diagnostic, "Operating system", f"{operating_system} ({arch})")
    build_systems = [name for family, name in (("maven", "Maven"), ("gradle", "Gradle")) if roots[family]]
    terminal_field(diagnostic, "Build system", ", ".join(build_systems) or "None detected")
    terminal_field(diagnostic, "Started (UTC)", started.strftime("%Y-%m-%d %H:%M:%S"))
    applicable = [NAMES.get(name, "Syft") for name, reason in applicability.items() if reason is None]
    terminal_field(diagnostic, "Applicable scanners", ", ".join(applicable) or "None")
    diagnostic("")

    def progress(label, status, duration=0, count=None, unit="finding", reason=None):
        long_reason = reason and not options.verbose and len(reason) > 220
        if long_reason:
            diagnostic(scanner_progress_message(label, status, duration, count, unit, reason))
        emit(scanner_progress_message(label, status, duration, count, unit,
                                      brief(reason, 220) if long_reason else reason), quiet=status == "running")

    def write_diagnostics(log):
        log.seek(0)
        with live_log.open("a", encoding="utf-8") as output:
            output.write("\n=== Scanner diagnostics ===\n")
            output.write(redactor.text(log.read()))

    issue_ids = Counter()
    dependency_paths = {}
    maven_reports = {}
    dependency_index_duration = None
    vulnerability_caches = {}

    def vulnerability_cache(scanner, location):
        path = location.expanduser().resolve()
        if path.is_relative_to(project):
            raise ValueError("Vulnerability cache must be outside the scanned project")
        if scanner not in vulnerability_caches:
            vulnerability_caches[scanner] = {
                "path": str(path), "presentBeforeScan": path.is_dir() and any(path.iterdir()),
            }
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return path

    scratch_parent = report_dir
    short_root = windows_short_root(cache, report_dir, project, os.environ) if system == "windows" else None
    if short_root:
        # The isolated Windows work directory uses the same owner-only ACL as private reports.
        safe_report_path(short_root, stat.S_ISDIR)
        short_root.mkdir(exist_ok=True)
        if len(str(cache)) > 115:
            cache = short_root / "tools"
            safe_report_path(cache, stat.S_ISDIR)
            if cache.resolve() != cache or cache.is_relative_to(project):
                raise ValueError("The short Windows tool cache must be outside the application and cannot be redirected.")
        scratch_parent = private_run_path(short_root)
        stack.callback(shutil.rmtree, scratch_parent, ignore_errors=True)
    with (
        tempfile.TemporaryDirectory(prefix="scanner-state-", dir=scratch_parent) as scanner_state,
        tempfile.TemporaryFile(mode="w+", dir=report_dir, encoding="utf-8", errors="replace") as log,
    ):
        installer = Installer(system, arch, cache, not options.no_install, log)
        installer.scratch_env = {key: scanner_state for key in ("TMPDIR", "TEMP", "TMP")}
        # Semgrep's Windows RPC transport uses the native temp path. Keep it short
        # while placing Python's scratch directory and Semgrep state with the report.
        installer.semgrep_env = {
            "TMPDIR": scanner_state,
            "SEMGREP_LOG_FILE": str(Path(scanner_state) / "semgrep.log"),
            "SEMGREP_SETTINGS_FILE": str(Path(scanner_state) / "settings.yml"),
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        }
        installer.records["python"] = {
            "status": "installed" if os.getenv("ACCIDION_PYTHON_BOOTSTRAPPED") else "reused",
            "version": ".".join(map(str, sys.version_info[:3])),
        }
        def validate_prerequisite(name, label):
            command = installer.ensure(name, on_install=lambda: emit(f"{label}: INSTALLING"))
            record = installer.records[name]
            if command is not None:
                print(f"{label}: validated version {record['version']}", file=log)
            elif record["status"] == "installation_failed":
                emit(f"{label}: FAILED (automatic installation or validation failed)")
            else:
                emit(f"{label}: WARNING (missing or incompatible, installation disabled)")
            return command

        print(f"Python: validated version {installer.records['python']['version']}", file=log)
        refresh_windows_path()
        validate_prerequisite("git", "Git")
        java = None
        if dependency_work and (java_needed or options.setup_only):
            java = validate_prerequisite("java", "Java")
        builds = []
        for family, directories in (
            roots.items() if dependency_work else ()
        ):
            name = "mvn" if family == "maven" else "gradle"
            for root in directories:
                if family == "gradle" and java:
                    try:
                        installer.ensure_gradle_jdk(root)
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                        print(f"Gradle Java toolchain: {error}", file=log)
                        write_diagnostics(log)
                        raise RuntimeError("Gradle Java toolchain: FAILED. See " + str(live_log)) from error
                wrapper = wrapper_for(root, family, system)
                # Wrapper version probes can provision a distro. Setup-only and no-install
                # never invoke wrappers as part of preflight.
                if wrapper and (options.setup_only or options.no_install):
                    if options.setup_only:
                        installer.records[f"{name}:{root.relative_to(project)}"] = {"status": "deferred", "reason": "Project wrapper is verified during an installation-enabled scan"}
                        continue
                    wrapper = None
                tool = installer.ensure(name, wrapper=wrapper, cwd=root) if java else None
                if java:
                    installer.records[f"{name}:{root.relative_to(project)}"] = installer.records.pop(name)
                builds.append((family, root, tool))
        docker = installer.ensure("docker") if image_requested else None
        tools = {}
        for name, reason in applicability.items():
            if name not in provision_scanners:
                installer.records[name] = {"status": "skipped", "reason": reason}
                tools[name] = None
            else:
                label = NAMES.get(name, "Syft")
                tools[name] = installer.ensure(name, on_install=lambda label=label: emit(f"[{label}] Installing"))
        dotnet, dotnet_env = None, {}
        if tools["dependency-check"]:
            dotnet, dotnet_env = installer.ensure_dotnet(
                tools["dependency-check"], Path(scanner_state), lambda: emit("[.NET 8] Installing"))
        for name, record in installer.records.items():
            if record["status"] in {"unavailable", "installation_failed"}:
                print(f"{name}: {record['reason']}", file=log)
        log.flush()

        def execute_scan(name, action, skip=None):
            scan_started = time.monotonic()
            label = NAMES.get(name, "Syft")
            installation = installer.records[name]
            entry = {"status": "skipped", "reason": skip, "report": None,
                     "version": installation.get("version"), "installationStatus": installation["status"],
                     "findingCount": None, "nativeFindingCount": None, "findings": []}
            statuses[name] = entry
            entry["selected"] = name in selected
            entry["prerequisite"] = name in prerequisites

            if name not in active_scanners:
                entry["reason"] = "Scanner not selected"
                progress(label, "skipped", reason=entry["reason"])
                return
            if name == "checkov" and files["opentofu"]:
                entry["unsupportedInputs"] = [
                    str(path.relative_to(project)) for path in files["opentofu"]
                ]
            unit = "component" if name == "syft" else "finding"
            skip = skip or applicability[name]
            entry["reason"] = skip

            if skip:
                progress(label, "skipped", unit=unit, reason=skip)
                return
            if not tools[name]:
                entry.update(status="unavailable", reason=installation.get("reason"))
                progress(label, "unavailable", unit=unit, reason=redactor.text(entry["reason"]) if entry["reason"]
                         else "Tool unavailable; review installation in the report")
                return
            raw_output = work / REPORTS[name]
            problems = []
            scanner_started = time.perf_counter()
            entry["startedAt"] = datetime.now(timezone.utc).isoformat()
            progress(label, "running", unit=unit)
            try:
                action(tools[name], raw_output)
            except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
                problems.append(str(error))
            image_selected = bool(options.image or options.build_image)
            artifacts = [(raw_output, "container" if image_selected else "sbom")]
            if name == "grype" and image_selected and scan_package_grype:
                artifacts.insert(0, (work / "grype-sbom-report.json", "sbom"))
                entry["additionalReports"] = []
            entry["reportProcessing"] = []
            for native, target in artifacts:
                processing = {"artifact": native.name}
                entry["reportProcessing"].append(processing)
                processing_started = time.perf_counter()
                try:
                    diagnostic(f"{label} | Loading {native.name}")
                    stage_started = time.perf_counter()
                    with native.open(encoding="utf-8-sig") as source:
                        report = json.load(source)
                    processing["loadSeconds"] = round(time.perf_counter() - stage_started, 3)
                    diagnostic(f"{label} | Sanitizing {native.name}")
                    stage_started = time.perf_counter()
                    if name == "gitleaks":
                        redactor.add(capture_secrets(report))
                    if name == "dependency-check":
                        restore_application_archive_paths(report, work / "application-archives", project)
                    output = report_dir / native.name
                    write_json(output, redactor.data(report, native=True))
                    processing["sanitizeAndWriteSeconds"] = round(time.perf_counter() - stage_started, 3)
                    if native == raw_output:
                        entry["report"] = str(output)
                    else:
                        entry["additionalReports"].append(str(output))
                    native_count = native_finding_count(name, report)
                    entry["nativeFindingCount"] = (entry["nativeFindingCount"] or 0) + native_count
                    if name == "syft":
                        if report.get("bomFormat") != "CycloneDX":
                            raise ValueError("Expected a CycloneDX SBOM")
                        entry["inventoryCount"] = len(report.get("components", []))

                    else:
                        dependency_enrichment = name in {"dependency-check", "grype"}
                        kwargs = {"terminal": True} if dependency_enrichment else {}
                        diagnostic(f"{label} | Normalizing {native_count} findings")
                        if dependency_enrichment:
                            diagnostic(f"{label} | Enriching dependency evidence during normalization")
                        stage_started = time.perf_counter()
                        enrichment_seconds = 0
                        next_update = stage_started + 5
                        processed = 0
                        for processed, item in enumerate(NORMALIZE[name](report, project, **kwargs), 1):
                            evidence = item.pop("_terminal", {})
                            if source_evidence := evidence.get("sourceLocation"):
                                item["scanner_source_location"] = source_evidence
                            if dependency_enrichment:
                                enrichment_started = time.perf_counter()
                                enrich_dependency_finding(item, evidence, dependency_paths, deps, target)
                                enrichment_seconds += time.perf_counter() - enrichment_started
                            item = redactor.data(item)
                            item["issue_id"] = issue_identifier(item)
                            if name == "grype":
                                item["scan_target"] = target
                                item["issue_id"] += f"-{target}"
                            issue_ids[item["issue_id"]] += 1
                            occurrence = issue_ids[item["issue_id"]]
                            if occurrence > 1:
                                item["issue_id"] += f"-{occurrence}"
                            item["issue_number"] = len(issues) + 1
                            issues.append(item)
                            entry["findings"].append(item)
                            terminal_metadata.append(evidence)
                            now = time.perf_counter()
                            if processed % 1000 == 0 or now >= next_update:
                                diagnostic(f"{label} | Processed {processed}/{native_count} findings in {now - stage_started:.2f}s")
                                next_update = now + 5
                        elapsed = time.perf_counter() - stage_started
                        processing["normalizeSeconds"] = round(elapsed - enrichment_seconds, 3)
                        if dependency_enrichment:
                            processing["mavenEnrichmentSeconds"] = round(enrichment_seconds, 3)
                        diagnostic(f"{label} | Processed {processed}/{native_count} findings in {elapsed:.2f}s")
                    if reason := report_error(name, report):
                        problems.append(reason)
                except FileNotFoundError:
                    problems.append(f"Scanner did not write {native.name}")
                except (OSError, ValueError, TypeError, AttributeError, KeyError, RuntimeError) as error:
                    problems.append(f"Could not interpret {native.name}: {error}")
                finally:
                    processing["totalSeconds"] = round(time.perf_counter() - processing_started, 3)
                    diagnostic(f"{label} | Report processing took {processing['totalSeconds']:.3f}s")
            if entry["report"] or entry.get("additionalReports"):
                observed = len(entry["findings"])
                entry["findingCount"] = observed if not problems or observed else None
                if entry["nativeFindingCount"] is not None and entry["nativeFindingCount"] != observed:
                    problems.append(f"Native findings ({entry['nativeFindingCount']}) differ from normalized "
                                    f"findings ({observed}); inspect the individual report")
            if problems and entry["nativeFindingCount"] == 0:
                entry["nativeFindingCount"] = None
                entry["findingCount"] = None
            if name == "dependency-check":
                entry["coverageComplete"] = not problems
            entry.update(status="failed" if problems else "success",
                         reason=redactor.text("; ".join(problems)) if problems else None)
            entry["completedAt"] = datetime.now(timezone.utc).isoformat()
            entry["durationSeconds"] = round(time.perf_counter() - scanner_started, 2)
            count = entry.get("inventoryCount") if name == "syft" else entry["findingCount"]
            progress(label, entry["status"], entry["durationSeconds"], count, unit,
                     redactor.text(problems[0]) if problems else None)
            if problems:
                print(f"{label}: {entry['reason']}", file=log)
            log.flush()

        def invoke(cmd, *args, accepted=(0,), env=None, command_timeout=None, phase=None):
            print(f"\n--- {Path(cmd[0]).name} ---", file=log, flush=True)
            scanner_env = {**os.environ, **(env if env is not None else installer.scratch_env)}
            label = next((NAMES.get(name, "Syft") for name, tool in tools.items() if tool is cmd), Path(cmd[0]).stem)
            run([*cmd, *args], cwd=project, log=log, accepted=accepted, env=scanner_env,
                timeout=timeout if command_timeout is None else command_timeout,
                progress=f"{label} | {phase}" if phase else label)

        with tempfile.TemporaryDirectory(prefix="work-", dir=scratch_parent) as directory:
            work = Path(directory)
            deps = work / "dependencies"
            deps.mkdir()
            resolution_error = None
            dependency_resolution_seconds = None
            resolved_dependencies = False
            maven_inventory = set()

            def prepare_dependencies():
                nonlocal resolution_error, resolved_dependencies, dependency_paths, dependency_index_duration, dependency_resolution_seconds, maven_inventory
                if resolved_dependencies:
                    return
                resolved_dependencies = True
                resolution_started = time.perf_counter()
                try:
                    diagnostic("Preparing Maven/Gradle dependencies...")
                    maven_inventory = resolve_dependencies(
                        project, builds, deps, log, diagnostics.append, timeout=timeout,
                        env={**os.environ, **installer.scratch_env} if short_root else None,
                    )
                    diagnostic("Dependency resolution completed.")
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    resolution_error = str(error)
                finally:
                    dependency_resolution_seconds = round(time.perf_counter() - resolution_started, 3)

                tree_paths = sorted(deps.rglob("maven-dependency-tree.json"))
                if tree_paths:
                    started = time.perf_counter()
                    diagnostic(f"Maven | Loading {len(tree_paths)} dependency tree report(s)")
                    for tree in tree_paths:
                        parsed = maven_reports[tree] = MavenTreeReport(tree)
                        try:
                            if parsed.error:
                                diagnostics.append(f"Maven dependency tree export failed ({parsed.error})")
                                continue
                            tree_report = report_dir / f"maven-dependency-tree-{tree.parent.name}.json"
                            data = redactor.data(parsed.trees)
                            write_json(tree_report, data[0] if len(data) == 1 else data)
                            diagnostics.append("Maven dependency tree report generated")
                        except (OSError, ValueError, IndexError) as exc:
                            diagnostics.append(f"Maven dependency tree export failed ({type(exc).__name__})")
                    diagnostic(f"Maven | Prepared dependency tree reports in {time.perf_counter() - started:.3f}s")
                started = time.perf_counter()
                dependency_paths = dependency_contexts(
                    project, builds, deps, diagnostics.append, files["maven"],
                    maven_reports=maven_reports,
                )
                dependency_index_duration = round(time.perf_counter() - started, 3)
                diagnostic(f"Maven/Gradle | Indexed {len(dependency_paths)} dependency versions in {dependency_index_duration:.3f}s")

            def dependency_check(cmd, out):
                if not java:
                    raise RuntimeError("A compatible JDK is unavailable")
                prepare_dependencies()
                if resolution_error:
                    raise RuntimeError(f"Dependency resolution failed: {resolution_error}")
                diagnostic("OWASP Dependency-Check: preparing vulnerability database...")
                database = vulnerability_cache("dependency-check", home / "dependency-check-data")
                args = ["--project", project.name, "--format", "JSON", "--out", out.parent,
                        "--data", database, "--scan", deps,
                        "--exclude", "**/maven-dependency-tree.json",
                        "--exclude", "**/gradle-dependency-paths-*.json"]
                if files["jars"]:
                    application_archives = work / "application-archives"
                    stage_application_archives(project, files["jars"], application_archives)
                    args.extend(("--scan", application_archives))
                if nvd_mirror:
                    diagnostics.append("OWASP Dependency-Check uses a configured NVD JSON 2.0 feed")
                    args.extend(("--nvdDatafeed", nvd_mirror))
                command_timeout = int(os.getenv("ACCIDION_DEPENDENCY_CHECK_TIMEOUT", "1800"))
                if command_timeout < 1:
                    raise ValueError("ACCIDION_DEPENDENCY_CHECK_TIMEOUT must be positive")
                properties = work / "dependency-check.properties"
                properties.write_text(dependency_check_settings(os.environ, redactor, dotnet), encoding="ascii")
                args.extend(("--propertyfile", properties))
                diagnostic("OWASP Dependency-Check: starting database update and dependency analysis...")
                command_started = time.perf_counter()
                if recover_dependency_check_lock(database):
                    print("Dependency-Check | Removed an orphaned update lock before scanning", file=log)
                try:
                    dependency_check_attempts(
                        lambda budget: invoke(cmd, *args, env={**installer.scratch_env, **dotnet_env},
                                              command_timeout=budget, phase="Database update and analysis"),
                        log, out, command_timeout, diagnostic,
                    )
                except (CommandTimeout, KeyboardInterrupt):
                    if recover_dependency_check_lock(database, wait_for_release=True):
                        print("Dependency-Check | Removed an orphaned update lock after scanning", file=log)
                    raise
                finally:
                    statuses["dependency-check"]["commandSeconds"] = round(time.perf_counter() - command_started, 3)

            excludes = ["--exclude", "**/.git/**", "--exclude", "./reports/**"]
            for filename in GENERATED_JSON:
                excludes.extend(("--exclude", f"**/{filename}"))
            for path in scan_exclusions:
                excludes.extend(("--exclude", "./" + path.as_posix()))

            def syft(cmd, out):
                # Inventory the resolved dependencies independently of the original project
                # so package-manager dependencies and existing application artifacts are represented.
                prepare_dependencies()
                invoke(cmd, "scan", f"dir:{project}", *excludes,
                       "-o", f"cyclonedx-json={out}")
                if resolution_error:
                    raise RuntimeError(f"SBOM only covers files in the project; dependency resolution failed: {resolution_error}")
                if not builds:
                    return
                resolved = work / "resolved-sbom.json"
                invoke(cmd, "scan", f"dir:{deps}", "-o", f"cyclonedx-json={resolved}")
                report = json.loads(out.read_text(encoding="utf-8"))
                extra = json.loads(resolved.read_text(encoding="utf-8"))
                components = {row.get("bom-ref") or row.get("purl"): row for row in report.get("components", [])}
                for row in extra.get("components", []):
                    components.setdefault(row.get("bom-ref") or row.get("purl"), row)
                include_maven_inventory(components, maven_inventory)
                report["components"] = list(components.values())
                references = {}
                for item in (*report.get("dependencies", []), *extra.get("dependencies", [])):
                    references.setdefault(item["ref"], set()).update(item.get("dependsOn", []))
                # Anchor the dependency graph from the second directory at the project BOM root.
                main_ref = report.get("metadata", {}).get("component", {}).get("bom-ref")
                extra_ref = extra.get("metadata", {}).get("component", {}).get("bom-ref")
                if main_ref and extra_ref and main_ref != extra_ref:
                    references.setdefault(main_ref, set()).update(references.pop(extra_ref, set()))
                    for targets in references.values():
                        if extra_ref in targets:
                            targets.remove(extra_ref)
                            targets.add(main_ref)
                report["dependencies"] = [{"ref": ref, "dependsOn": sorted(targets)}
                                          for ref, targets in references.items()]
                write_json(out, report)

            def run_grype(cmd, target, out, *extra):
                database = vulnerability_cache("grype", grype_cache_path(home, os.environ))
                auto_update = os.environ.get("GRYPE_DB_AUTO_UPDATE", "true").lower() not in {"false", "0"}
                free, required = check_grype_space(database, auto_update)
                diagnostic(f"Grype | Database storage {free / GIB:.1f} GiB free "
                           f"(minimum {required / GIB:.1f} GiB) at {database}")
                # SQLite hydration can require gigabytes of temporary space. Use the
                # cache filesystem so a small report or system temp filesystem is irrelevant.
                with tempfile.TemporaryDirectory(prefix="grype-scratch-", dir=database) as scratch:
                    env = dict.fromkeys(("TMPDIR", "TEMP", "TMP", "SQLITE_TMPDIR"), scratch)
                    invoke(cmd, target, "-o", "json", "--file", out, *extra,
                           env={**env, "GRYPE_DB_CACHE_DIR": str(database)}, phase="Database check and scan")

            def grype_sbom(cmd, out):
                syft_status = statuses["syft"]
                if syft_status["status"] == "success" and syft_status.get("inventoryCount") is not None:
                    run_grype(cmd, f"sbom:{work / REPORTS['syft']}", out)
                    return
                statuses["grype"]["packageScanMode"] = "direct-directory"
                run_grype(cmd, f"dir:{project}", out, *excludes)
                if builds:
                    raise RuntimeError("Grype directory scan completed with partial Java coverage. "
                                       "A complete Syft SBOM is required for resolved build dependencies.")

            def grype_image(cmd, out):
                if not docker:
                    raise RuntimeError("Docker CLI is unavailable")
                invoke(docker, "info", "--format", "{{.ServerVersion}}")
                archive = work / "image.tar"
                image = options.image or f"accidion-scan:{report_dir.name.lower()}"
                built = False
                try:
                    if options.build_image:
                        invoke(docker, "build", "-f", dockerfile, "-t", image, dockerfile.parent)
                        built = True
                    invoke(docker, "image", "save", "-o", archive, image)
                    run_grype(cmd, f"docker-archive:{archive}", out)
                finally:
                    if built:
                        invoke(docker, "image", "rm", image)

            def grype(cmd, out):
                if not image_requested and not options.build_image:
                    grype_sbom(cmd, out)
                    return
                errors = []
                if scan_package_grype:
                    try:
                        grype_sbom(cmd, work / "grype-sbom-report.json")
                    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                        errors.append(f"Package scan: {error}")
                try:
                    grype_image(cmd, out)
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    errors.append(f"Image scan: {error}")
                if errors:
                    raise RuntimeError("; ".join(errors))

            def checkov(cmd, out):
                checkov_dir = work / "checkov"
                checkov_dir.mkdir()
                raw = checkov_dir / "results_json.json"
                try:
                    invoke(cmd, "--config-file", KIT / ".checkov.yml", "--skip-download", "--file",
                           *files["iac"], *files["dockerfiles"], "--output", "json",
                           "--output-file-path", checkov_dir, "--soft-fail")
                finally:
                    if raw.is_file():
                        shutil.move(raw, out)

            setup = "Setup-only mode" if options.setup_only else None
            def gitleaks(cmd, out):
                config = KIT / ".gitleaks.toml"
                if scan_exclusions or not options.setup_only:
                    # Match both native Windows separators and portable relative paths.
                    patterns = [r"(?:^|[\\/])" + r"[\\/]".join(map(re.escape, path.parts)) + "$"
                                for path in scan_exclusions]
                    patterns.append(r"(?:^|[\\/])reports[\\/]")
                    content = config.read_text(encoding="utf-8")
                    content = content.replace("paths = [", "paths = [" + ", ".join(
                        json.dumps(pattern, ensure_ascii=False) for pattern in patterns) + ", ", 1)
                    config = work / ".gitleaks.toml"
                    config.write_text(content, encoding="utf-8")
                invoke(cmd, "dir", project, "--config", config, "--report-format", "json",
                       "--report-path", out, "--redact=0", "--exit-code", "0")

            execute_scan("gitleaks", gitleaks, setup)
            execute_scan("semgrep", lambda cmd, out: invoke(
                cmd, "scan", "--config", KIT / "semgrep.yml", "--metrics=off", "--disable-version-check",
                "--exclude=/reports/",
                *(f"--exclude={filename}" for filename in GENERATED_JSON),
                *(f"--exclude=/{path.as_posix()}" for path in scan_exclusions),
                "--json", "--output", out, project, env=installer.semgrep_env), setup or applicability["semgrep"])
            execute_scan("dependency-check", dependency_check, setup or applicability["dependency-check"])
            execute_scan("syft", syft, setup or applicability["syft"])
            execute_scan("grype", grype, setup or applicability["grype"])
            execute_scan("checkov", checkov, setup or applicability["checkov"])
        for message in diagnostics:
            print(message, file=log)
        write_diagnostics(log)

    summary = {"schemaVersion": 2, "applicationName": app_name, "scanStartedAt": started.isoformat(),
               "generatedAt": datetime.now(timezone.utc).isoformat(),
               "durationSeconds": round(time.monotonic() - scan_clock, 2),
               "platform": system, "architecture": arch,
               "kitCommit": os.environ.get("ACCIDION_KIT_COMMIT"),
               "kitArchiveSha256": os.environ.get("ACCIDION_KIT_ARCHIVE_SHA256"),
               "project": str(project), "mode": "setup-only" if options.setup_only else "scan",
               "selectedScanners": sorted(selected),
               "prerequisiteScanners": sorted(prerequisites),
               "unselectedScanners": sorted(set(REPORTS) - active_scanners),
               "discovery": discovery,
               "installations": installer.records,
               "scanners": statuses,
               "vulnerabilityCaches": vulnerability_caches,
               "mavenIndexDurationSeconds": dependency_index_duration,
               "dependencyIndexDurationSeconds": dependency_index_duration,
               "toolVersions": {name: entry.get("version") for name, entry in installer.records.items()},
               "totalFindings": len(issues), "findingsBySeverity": dict(Counter(x["severity"] for x in issues)),
               "requiredScanners": sorted(policy),
               "dependencyResolutionSeconds": dependency_resolution_seconds,
               "findingsByScanner": {name: entry["findingCount"] for name, entry in statuses.items()},
               "sbomComponentCount": statuses["syft"].get("inventoryCount"), "issues": issues,
               "log": str(report_dir / "run.log")}
    summary.update(deduplicated_findings(issues, terminal_metadata))
    review_path = (Path(launcher).resolve().parent if launcher else project) / "security-finding-reviews.json"
    summary.update(finding_dispositions(summary["uniqueFindings"], issues, terminal_metadata,
                                        project, review_path, datetime.now(timezone.utc)))
    summary["totalDurationSeconds"] = round(time.perf_counter() - total_started, 2)
    write_json(report_dir / "security-summary.json", redactor.data(summary))
    failures = {"unavailable", "installation_failed"}
    required = provision_scanners if options.setup_only else {
        name for name, entry in statuses.items() if entry["status"] != "skipped"
    }
    failed = (any(record["status"] in failures for name, record in installer.records.items()
                   if name in required or (name not in REPORTS and (name != "dotnet" or options.setup_only)))
              or any(entry["status"] == "failed" for entry in statuses.values()))
    if not options.setup_only:
        unmet = sorted(name for name in policy if statuses[name]["status"] != "success")
        if unmet:
            emit("Required scanners did not complete successfully: " + ", ".join(unmet))
            failed = True
    inventory = None
    if sbom_path := statuses["syft"]["report"]:
        try:
            inventory = json.loads(Path(sbom_path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    dashboard_failed = False
    if not options.setup_only:
        try:
            emit("[Reports] Generating security dashboard")
            write_dashboard(report_dir / DASHBOARD, summary, terminal_metadata, inventory, project,
                            files, failed, redactor)
        except (OSError, ValueError, TypeError, KeyError, RuntimeError) as error:
            print(f"Security dashboard generation failed: {redactor.text(str(error))}", file=sys.stderr)
            dashboard_failed = True
    export_failed = False
    if not options.setup_only:
        try:
            export_project_reports(destination, report_identity, report_dir, statuses,
                                   project_identity=project_identity)
        except (OSError, ValueError) as error:
            print(f"Project report export failed: {error}. Private reports: {report_dir}", file=sys.stderr)
            export_failed = True
    if options.verbose:
        emit("\nDiagnostics")
        for name, record in installer.records.items():
            if name not in {"python", "git", "java"}:
                emit(f"  {name}: {record['status']} {record.get('version') or ''}".rstrip())
        for message in diagnostics:
            emit(f"  {message}")
    if options.details or options.verbose:
        counts, review = terminal_summary(
            issues, terminal_metadata, project, emit, details=options.details,
            statuses=statuses, inventory=inventory,
        )
        emit("\n=== Security Summary ===")
        executions = Counter(entry["status"] for entry in statuses.values())
        emit("Scanner status: " + " | ".join(f"{executions[state]} {state}" for state in ("success", "failed", "skipped", "unavailable")))
        validation = "findings require review" if issues else "no findings reported by completed scans"
        if options.setup_only:
            validation = "not run (setup only)"
        elif failed:
            validation = "incomplete coverage; " + validation
        emit(f"Security validation: {validation}")
        emit("Severity (unique findings across scanners): " + " | ".join(f"{level} {counts[level]}" for level in SEVERITIES))
        if counts["UNKNOWN"]:
            emit("UNKNOWN means the scanner supplied no recognized severity. Review these findings for impact.")
        raw = sum(entry["nativeFindingCount"] or 0 for entry in statuses.values())
        emit(f"Raw findings reported: {raw}")
        emit(f"Unique findings across scanners: {sum(counts.values())}")
        emit(f"Unique dependency vulnerability findings: {review['dependency']}")
        emit(f"Unique source findings: {review['source']}")
        emit(f"Dependency findings with unverified package or advisory identity: {review['unverified']}")
        emit(f"Findings reported by multiple scanners: {review['overlap']}")
        emit(f"Unique findings with severity conflicts: {review['severity_conflicts']}")
        emit(f"Review groups across scanners: {review['groups']}")
    else:
        emit("")
    emit(f"Scanner execution: {'failed' if failed else 'completed'} ({summary['totalDurationSeconds']:.2f}s)")
    if not options.setup_only and not export_failed:
        emit(f"Application JSON reports: {destination}")
        if not dashboard_failed:
            emit(f"Application security dashboard: {destination / DASHBOARD}")
            emit(open_dashboard_in_chrome(destination / DASHBOARD, system))
    elif not export_failed:
        emit(f"Private reports: {report_dir}")
    emit(f"Diagnostic log: {report_dir / 'run.log'}")
    if export_failed or dashboard_failed:
        return 2
    return int(failed)


def windows_chrome():
    import winreg

    location = r"Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, location) as key:
                executable = Path(os.path.expandvars(winreg.QueryValue(key, None)))
            if executable.name.casefold() == "chrome.exe" and executable.is_file():
                return executable
        except (OSError, ValueError, TypeError):
            continue
    for name in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        if root := os.environ.get(name):
            executable = Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"
            if executable.is_file():
                return executable
    return None


def windows_desktop_available():
    import ctypes
    from ctypes import wintypes

    class WindowStationFlags(ctypes.Structure):
        _fields_ = [("inherit", wintypes.BOOL), ("reserved", wintypes.BOOL), ("flags", wintypes.DWORD)]

    user32 = ctypes.windll.user32
    station = user32.GetProcessWindowStation
    station.restype = wintypes.HANDLE
    get_info = user32.GetUserObjectInformationW
    get_info.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                         ctypes.POINTER(wintypes.DWORD))
    info = WindowStationFlags()
    needed = wintypes.DWORD()
    return bool(get_info(station(), 1, ctypes.byref(info), ctypes.sizeof(info), ctypes.byref(needed))
                and info.flags & 1)


def wsl_chrome():
    executable = shutil.which("chrome.exe")
    if executable:
        return Path(executable)
    cmd = shutil.which("cmd.exe")
    if not cmd:
        windows_cmd = run(["wslpath", "-u", r"C:\Windows\System32\cmd.exe"], capture=True, timeout=3).strip()
        if not Path(windows_cmd).is_file():
            return None
        cmd = windows_cmd
    # CMD only receives fixed environment-variable names. Project filenames are
    # translated and passed directly to Chrome as a single file URL argument.
    for variable in ("ProgramFiles", "LOCALAPPDATA"):
        result = subprocess.run([cmd, "/d", "/u", "/c", "set", variable], capture_output=True, timeout=3)
        if result.returncode:
            continue
        for line in result.stdout.decode("utf-16-le").splitlines():
            name, _, directory = line.partition("=")
            if name.casefold() not in {"programfiles", "programfiles(x86)", "localappdata"}:
                continue
            windows_path = str(PureWindowsPath(directory) / "Google" / "Chrome" / "Application" / "chrome.exe")
            local = Path(run(["wslpath", "-u", windows_path], capture=True, timeout=3).strip())
            if local.is_file():
                return local
    return None


def open_dashboard_in_chrome(path, system):
    if any(os.environ.get(name, "").lower() not in {"", "0", "false", "no"}
           for name in ("CI", "GITHUB_ACTIONS", "TF_BUILD")):
        return "Chrome: skipped (CI)"
    try:
        path = path.resolve(strict=True)
        application = path.parent.parent
        wsl = system == "linux" and (os.getenv("WSL_INTEROP") or os.getenv("WSL_DISTRO_NAME")
                                      or "microsoft" in platform.release().lower())
        if system == "macos":
            console_uid = Path("/dev/console").stat().st_uid
            if not console_uid or console_uid != os.getuid():
                return "Chrome: skipped (no desktop session)"
            subprocess.run(["/usr/bin/open", "-a", "Google Chrome", path.as_uri()],
                           stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=5)
            return "Chrome: dashboard open requested"
        if system == "windows":
            if not windows_desktop_available():
                return "Chrome: skipped (no desktop session)"
            executable = windows_chrome()
            url = path.as_uri()
        elif wsl:
            executable = wsl_chrome()
            if not executable:
                return "Chrome: Windows Google Chrome not found"
            windows_path = PureWindowsPath(run(["wslpath", "-w", path], capture=True, timeout=3).strip())
            if not windows_path.is_absolute():
                raise ValueError("WSL did not return an absolute Windows path")
            translated = windows_path.as_posix()
            prefix = "file:" if translated.startswith("//") else "file:///"
            url = prefix + quote(translated, safe="/:$")
        else:
            if not (os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY")):
                return "Chrome: skipped (no desktop session)"
            executable = next((Path(found) for name in ("google-chrome", "google-chrome-stable")
                               if (found := shutil.which(name))), None)
            url = path.as_uri()
        if not executable:
            return "Chrome: Google Chrome not found"
        executable = executable.resolve(strict=True)
        if executable.is_relative_to(application):
            return "Chrome: ignored an executable inside the application"
        detached = ({"creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP}
                    if system == "windows" else {"start_new_session": True})
        browser = subprocess.Popen([executable, url], cwd=executable.parent, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **detached)
        try:
            if browser.wait(timeout=0.15):
                return "Chrome: launch failed"
        except subprocess.TimeoutExpired:
            pass  # Chrome runs independently of the scan.
        return "Chrome: dashboard open requested"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "Chrome: could not open Google Chrome"


def dashboard_data(summary, metadata, inventory, project, files, failed):
    issues = summary["issues"]
    evidence = {row["issue_id"]: value for row, value in zip(issues, metadata, strict=True)}
    by_id = {row["issue_id"]: row for row in issues}
    module_roots = {file.parent for kind in ("maven", "gradle") for file in files[kind]}
    recipes, descriptions, chains, limitations, finding_text = [], [], [], [], []
    recipe_indices, description_indices, chain_indices, limitation_indices, text_indices = {}, {}, {}, {}, {}
    reported_project = str(summary["project"]).replace("\\", "/").rstrip("/")

    @functools.lru_cache(maxsize=None)
    def application_source(path):
        if not path:
            return None
        relative = project_source(path, project)
        normalized = path.replace("\\", "/")
        if relative is None and normalized.startswith(reported_project + "/"):
            relative = project_source(normalized[len(reported_project) + 1:], project)
        return relative

    @functools.lru_cache(maxsize=None)
    def module_for(path):
        relative = application_source(path)
        if relative:
            parent = next((folder for folder in (project / relative).parents if folder in module_roots), None)
            if parent:
                return parent.relative_to(project).as_posix()
        return "Unavailable"

    def intern(value, items, indices):
        key = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        if key not in indices:
            indices[key] = len(items)
            items.append(value)
        return indices[key]

    def source_for(row):
        path = application_source(row["relative_file_path"] or row["source_file"])
        return (path, row["start_line"], row["end_line"]) if path else (None, None, None)

    records = []
    for group in summary["uniqueFindings"]:
        rows = [by_id[issue_id] for issue_id in group["issueIds"]]
        primary = rows[0]
        package = None
        component = version = relationship = None
        parents = []
        dependency = primary["scanner_name"] in {NAMES["dependency-check"], NAMES["grype"]}
        locations = list(dict.fromkeys(location for row in rows
                                       if (location := source_for(row))[0]))
        if dependency:
            package = terminal_package(primary, evidence[primary["issue_id"]].get("package"))
            if not package and (coordinate := primary.get("maven_coordinate")):
                component, _, installed = coordinate.rpartition(":")
                package = ("maven", component, installed, ())
            package = package or ("reported", primary["affected_dependency"] or "Unknown package",
                                  primary["installed_version"], primary.get("scan_target"), primary["scanner_name"])
            component, related_locations, relationship, parents, version, steps, verification = (
                dependency_remediation(package, rows, project))
            locations = list(dict.fromkeys([*locations, *related_locations]))
            packaging = sorted({row["dependency_type"] for row in rows if row.get("packaged_dependency") and row["dependency_type"]})
            if packaging:
                relationship = " / ".join(packaging)
            title = brief(primary["issue_name"], 115)
            problem = primary["issue_description"]
            risk = primary["security_impact"]
        else:
            title, problem, risk, steps, verification = source_remediation(primary)

        # Scanner paths may point to extracted archives. Only verified application files
        # may contribute working directories and build commands.
        command_locations = [(relative, start, end) for path, start, end in locations
                             if (relative := application_source(path))]
        if dependency:
            command_locations.extend(
                (path, row.get("direct_dependency_start_line"), row.get("direct_dependency_end_line"))
                for row in rows if (path := application_source(row.get("direct_dependency_source_file")))
            )
        if dependency:
            command_locations.extend((path["buildFile"], None, None)
                                     for row in rows for path in row.get("dependency_paths", ())
                                     if path["buildFile"])
        commands = list(verification_commands(project, command_locations, package, primary["rule_id"]))
        if dependency:
            for row in rows:
                for route in row.get("dependency_paths", ()):
                    if not route["buildFile"]:
                        continue
                    working_file = [(route["buildFile"], None, None)]
                    configuration = route["configuration"] or "runtimeClasspath"
                    if route["family"] == "gradle" and configuration != "runtimeClasspath":
                        commands.extend(verification_commands(
                            project, working_file, package, primary["rule_id"], gradle_configuration=configuration,
                        ))
                    if row.get("packaged_dependency"):
                        carrier, installed = route["chain"][-1]
                        commands.extend(verification_commands(
                            project, working_file, ("maven", carrier, installed), primary["rule_id"],
                            gradle_configuration=configuration,
                        ))
            commands = list(dict.fromkeys(commands))
        recipe = intern({
            "steps": [step.replace("advisory IDs and links in --details", "advisory IDs and links below")
                      for step in steps if step],
            "verify": verification, "commands": commands,
        }, recipes, recipe_indices)

        modules = {module_for(path) for path, _, _ in locations}
        scopes = set()
        observations = []
        declarations = set()
        package_locations = set()
        for row in rows:
            proof = evidence[row["issue_id"]]
            path, start, end = source_for(row)
            module = module_for(path)
            package_paths = [item for item in proof.get("locations", []) if isinstance(item, str) and item]
            if dependency and path and technology(path) not in {"Maven", "Gradle"}:
                package_paths.append(path)
                path, start, end = None, None, None
            package_paths = list(dict.fromkeys(package_paths))
            if dependency:
                package_locations.update(package_paths)
            parent = ":".join(filter(None, (row["direct_dependency"], row["direct_dependency_version"]))) \
                if row.get("direct_dependency") else ":".join(filter(None, (row["parent_dependency"], row["parent_version"])))
            if not parent and row["dependency_type"] == "Direct":
                parent = "Direct dependency"
            if dependency and module != "Unavailable":
                scopes.add((module, parent or "Parent unavailable"))
            if dependency and (parent_path := application_source(row.get("direct_dependency_source_file"))):
                declarations.add(("Transitive", parent, parent_path, row.get("direct_dependency_start_line"),
                                  row.get("direct_dependency_end_line"), module_for(parent_path)))
            description = intern({key: row[key] for key in (
                "issue_description", "root_cause", "security_impact", "recommended_remediation"
            )}, descriptions, description_indices)
            observations.append({
                "id": row["issue_id"], "number": row["issue_number"], "name": row["issue_name"],
                "scanner": row["scanner_name"], "severity": row["severity"], "rule": row["rule_id"],
                "cves": row["cve_id"], "cwes": row["cwe_id"], "file": path,
                "artifact": row.get("scanner_artifact_name") or proof.get("artifactName"),
                "start": start, "end": end, "module": module, "packageLocations": package_paths,
                "dependency": dependency,
                "technology": technology(path) or ("Container image" if row.get("scan_target") == "container" else None),
                "installed": row["installed_version"], "fixed": row["fixed_version"], "fixState": proof.get("fix_state"),
                "advisoryFixes": row.get("advisory_fixed_versions", []),
                "relationship": row["dependency_type"], "parent": parent,
                "dependencyPaths": row.get("dependency_paths", []),
                "containingArtifacts": row.get("containing_artifacts", []),
                "chains": intern(row["dependency_chains"] or [], chains, chain_indices),
                "references": row["reference_links"] or [], "locations": proof.get("locations", []),
                "scannerSource": row.get("scanner_source_location") or proof.get("sourceLocation"),
                "resource": proof.get("resource"), "purl": proof.get("package"), "target": row.get("scan_target"),
                "description": description, "limitations": intern(row["evidence_limitations"], limitations, limitation_indices),
            })

        for row in rows:
            for route in row.get("dependency_paths", ()):
                module = route["module"] or "Unavailable"
                parent = ":".join(filter(None, route["chain"][1]))
                relation = "Direct" if len(route["chain"]) == 2 else "Transitive"
                scopes.add((module, parent))
                source = route["declaration"]
                if source:
                    match = re.fullmatch(r"(.+?):([1-9]\d*)(?:-([1-9]\d*))?", source)
                    if match and (relative := application_source(match[1])):
                        declarations.add((relation, parent, relative, int(match[2]),
                                          int(match[3]) if match[3] else None, module))
        if dependency:
            locations = [item for item in locations if technology(item[0]) in {"Maven", "Gradle"}]
            declared_ranges = {(path, start, end or start) for _, _, path, start, end, _ in declarations}
            locations = [(path, start, end) for path, start, end in locations
                         if (path, start, end or start) not in declared_ranges]
        modules.update(module for module, _ in scopes)
        modules.update(entry[-1] for entry in declarations)
        modules = sorted(modules - {"Unavailable"}) or ["Unavailable"]
        if dependency and not scopes:
            scopes.add(("Unavailable", "Parent unavailable"))
        records.append({
            "title": title, "text": intern([problem, risk], finding_text, text_indices), "severity": group["severity"],
            "scanners": sorted({row["scanner_name"] for row in rows}),
            "ids": group["advisoryIds"] or sorted({row["rule_id"] for row in rows if row["rule_id"]}),
            "package": component, "version": version, "relationship": relationship, "parents": parents,
            "modules": modules, "scopes": sorted(scopes), "locations": locations,
            "declarations": sorted(declarations, key=lambda item: (item[2], item[3] or 0, item[0], item[1] or "")),
            "packageLocations": sorted(package_locations),
            "transitive": "Transitive" in (relationship or "")
                          or any("Transitive" in (row["dependency_type"] or "") for row in rows),
            "technologies": sorted({kind for path, _, _ in locations if (kind := technology(path))}
                                   | {row["technology"] for row in observations if row["technology"]})
                            or (["Java package (Maven)"] if package and package[0] == "maven" else []),
            "disposition": group.get("disposition", "actionable"), "review": group.get("review"),
            "recipe": recipe, "observations": observations,
        })

    counts = {
        "original": summary["totalFindings"], "observed": len(records),
        "actionable": summary["actionableFindingCount"], "pending": summary["pendingReviewCount"],
        "falsePositives": summary["confirmedFalsePositiveCount"], "suspected": summary["suspectedFalsePositiveCount"],
        "actionableSeverity": summary["actionableFindingsBySeverity"],
        "observedSeverity": summary["uniqueFindingsBySeverity"],
        "inventory": summary["sbomComponentCount"],
    }
    return {
        "application": summary["applicationName"], "execution": "Failed or incomplete" if failed else "Completed",
        "generated": summary["generatedAt"], "counts": counts, "findings": records,
        "recipes": recipes, "descriptions": descriptions, "chains": chains, "limitations": limitations,
        "findingText": finding_text, "reviewVerification": summary.get("findingApprovalVerificationStatus"),
        "scanners": [{"name": NAMES.get(name, "Syft"), "status": entry["status"],
                      "reason": entry["reason"], "count": entry["findingCount"]}
                     for name, entry in summary["scanners"].items()],
        "inventory": [
            [*(row.get(key) for key in ("name", "version", "type", "purl")),
             list(dict.fromkeys(prop["value"] for prop in row.get("properties") or []
                                if re.fullmatch(r"syft:location:\d+:(?:path|accessPath)", prop.get("name") or "")
                                and isinstance(prop.get("value"), str) and prop["value"]))]
            for row in (inventory or {}).get("components", [])
        ],
    }


def write_dashboard(path, summary, metadata, inventory, project, files, failed, redactor):
    data = dashboard_data(summary, metadata, inventory, project, files, failed)
    # Escape HTML raw-text delimiters in inert JSON. The UI treats every value as text.
    payload = json.dumps(redactor.data(data), ensure_ascii=True, separators=(",", ":"))
    payload = payload.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    script_hash = base64.b64encode(hashlib.sha256(DASHBOARD_SCRIPT.encode("utf-8")).digest()).decode("ascii")
    page = DASHBOARD_HTML.replace("SCRIPT_HASH", script_hash).replace("DASHBOARD_SCRIPT", DASHBOARD_SCRIPT)
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as output:
        header, footer = page.split("DASHBOARD_DATA", 1)
        output.write(header)
        output.write(payload)
        output.write(footer)
    temporary.replace(path)




DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-SCRIPT_HASH'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<title>Security remediation | Accidion</title>
<style>
:root{color-scheme:light;--ink:#162331;--muted:#516275;--line:#d8e1e7;--surface:#fff;--page:#f1f5f7;--brand:#08665d;--nav:#12282b;--radius:12px}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:var(--brand);text-underline-offset:3px}a:hover{text-decoration-thickness:2px}button,input,select{font:inherit}
button{cursor:pointer;border:1px solid var(--line);border-radius:7px;background:white;color:var(--ink);padding:.36rem .7rem}button:hover:enabled{border-color:var(--brand);background:#eaf8f4}button:disabled{opacity:.45;cursor:default}
:focus-visible{outline:3px solid #0c8778;outline-offset:3px}header{background:var(--nav);color:white}header a{color:#bdeee4}h1,h2,h3,h4,p{margin:0 0 .65rem}h1{font-size:clamp(1.85rem,4vw,3rem);letter-spacing:-.04em;line-height:1.1}h2{font-size:1.45rem;letter-spacing:-.02em}h3{font-size:1.1rem}h4{font-size:1rem}
.shell{max-width:1240px;margin:auto;padding:1.1rem clamp(1rem,3vw,2.5rem)}.top,.row,.pager{display:flex;gap:.9rem;align-items:center;justify-content:space-between;flex-wrap:wrap}.brand{font-weight:750;letter-spacing:.02em}nav{display:flex;gap:1.15rem;flex-wrap:wrap}.hero{padding-top:1.4rem;padding-bottom:1.7rem}.hero p{color:#bbd8d6;margin-bottom:0}.status{border:1px solid #638e87;border-radius:999px;padding:.2rem .75rem;font-size:.86rem;color:#e2f6f2;white-space:nowrap}
main section{scroll-margin-top:1rem;margin:1.5rem 0 2rem}.muted,.hint{color:var(--muted)}.hint{font-size:.9rem;margin:.25rem 0 .7rem}.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);padding:1rem 1.15rem}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:.75rem;margin-bottom:.8rem}.metric strong{display:block;font-size:1.65rem;letter-spacing:-.03em;font-variant-numeric:tabular-nums}.metric span{font-size:.88rem;color:var(--muted)}
.severities{display:flex;gap:.55rem;flex-wrap:wrap;margin:.55rem 0}.badge{display:inline-block;font-size:.77rem;font-weight:750;color:#304556;background:#e8edf2;padding:.17rem .52rem;border-radius:6px;white-space:nowrap}.critical{background:#f5dceb;color:#781448}.high{background:#ffe4df;color:#8a2a1f}.medium{background:#ffefcf;color:#714706}.low{background:#dbf2e9;color:#16574a}.badge + .badge{margin-left:.25rem}
.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.7rem;margin:.8rem 0 1rem}.filters label{display:grid;gap:.24rem;font-weight:650;font-size:.86rem}.filters label:first-child{grid-column:span 2}input,select{width:100%;min-width:0;background:#fff;color:var(--ink);border:1px solid #b9c8d1;border-radius:7px;padding:.45rem .55rem}label.inventory-search{display:block;max-width:30rem}
.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:9px}table{width:100%;border-collapse:collapse;text-align:left;background:white}th,td{vertical-align:top;padding:.55rem .7rem;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{background:#eaf0f3;font-size:.84rem;white-space:nowrap}tbody tr:last-child td{border-bottom:0}td:nth-child(2),td:nth-child(3){min-width:8rem}td small{display:block;color:var(--muted)}.pager{margin:.7rem 0 .25rem}.pager div{display:flex;align-items:center;gap:.55rem}.pager p{margin:0;color:var(--muted);font-size:.9rem}
summary{cursor:pointer;font-weight:700;overflow-wrap:anywhere}summary:hover{color:var(--brand)}details.finding{background:#fff;border:1px solid var(--line);border-radius:9px;margin:.55rem 0;padding:.68rem .85rem}details.finding[open]{border-color:#91bcb5}.finding-title{display:inline-block;vertical-align:middle;max-width:calc(100% - 2rem)}.finding-title b{display:block;line-height:1.3}.finding-title small{display:block;color:var(--muted);font-weight:450;margin-top:.15rem}.detail{border-top:1px solid var(--line);margin-top:.7rem;padding-top:.75rem}.detail p,.detail li,dd{overflow-wrap:anywhere}.detail details{border-left:2px solid var(--line);padding:.32rem .65rem;margin:.5rem 0}
dl{display:grid;grid-template-columns:minmax(9rem,15rem) minmax(0,1fr);gap:.25rem .75rem;margin:.6rem 0 .9rem}dt{font-weight:650;color:var(--muted)}dd{margin:0;white-space:pre-wrap}ol,ul{padding-left:1.4rem}.commands{background:#edf4f5;border-radius:8px;padding:.55rem .7rem;margin:.45rem 0;overflow-wrap:anywhere}code{font-family:ui-monospace,Consolas,monospace}.command-copy{margin-left:auto}.by-scanner{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:.65rem}.by-scanner p{margin-bottom:0}
[hidden]{display:none!important}@media(max-width:650px){.filters label:first-child{grid-column:auto}dl{grid-template-columns:1fr}dd{margin-bottom:.4rem}nav{font-size:.88rem}}
</style>
</head>
<body>
<header>
  <div class="shell top"><span class="brand">Accidion Security</span><nav aria-label="Report sections"><a href="#overview">Overview</a><a href="#priority">Fix first</a><a href="#findings">Findings</a><a href="#scanners">Scanner guidance</a><a id="inventory-nav" href="#inventory">Inventory</a></nav></div>
  <div class="shell hero"><div class="row"><h1 id="application">Security remediation</h1><span id="execution" class="status"></span></div><p id="generated"></p></div>
</header>
<main class="shell">
  <noscript><p class="card">JavaScript is required to display this offline report. The original findings are available in <a href="security-summary.json">security-summary.json</a>.</p></noscript>
  <section id="overview" aria-labelledby="overview-title">
    <h2 id="overview-title">Security overview</h2>
    <div id="metrics" class="metrics"></div>
    <div class="card"><h3>Actionable severity</h3><div id="severity" class="severities"></div><p id="observed-severity" class="hint" hidden></p><p id="overview-note" class="hint"></p><a href="security-summary.json">Open original JSON summary</a></div>
  </section>
  <section class="card row" aria-label="Scanner views">
    <label>Scanner view <select id="scanner-view"></select></label>
    <div class="row"><button id="previous-scanner" type="button">Previous Scanner</button>
      <button id="next-scanner" type="button">Next Scanner</button></div>
    <p id="scanner-view-status" class="muted" role="status"></p>
  </section>
  <section id="priority" aria-labelledby="priority-title">
    <h2 id="priority-title">What should I fix first?</h2>
    <div class="card">
      <p class="hint">Start with actionable CRITICAL and HIGH findings. Review requests remain actionable. A finding can affect several modules, so work-item counts can overlap.</p>
      <div class="table-wrap"><table><thead><tr><th scope="col">Remediation work</th><th scope="col">Module</th><th scope="col">Direct parent</th><th scope="col">Severity</th><th scope="col">Details</th></tr></thead><tbody id="priority-rows"></tbody></table></div>
      <div id="priority-pages" class="pager"></div>
    </div>
  </section>
  <section id="findings" aria-labelledby="findings-title">
    <div class="row"><h2 id="findings-title">Developer remediation details</h2><button id="reset" type="button">Clear filters</button></div>
    <div class="card">
      <div class="filters">
        <label>Search findings<input id="search" type="search" placeholder="Issue, advisory, file or rule"></label>
        <label>Severity<select id="severity-filter"></select></label>
        <label id="scanner-filter-field">Scanner<select id="scanner-filter"></select></label>
        <label>Application module<select id="module-filter"></select></label>
        <label>Package<select id="package-filter"></select></label>
        <label>Disposition<select id="disposition-filter"></select></label>
      </div>
      <div id="priority-selection" class="hint" hidden></div>
      <div id="finding-pages" class="pager"></div>
      <div id="finding-rows"></div>
    </div>
  </section>
  <section id="scanners" aria-labelledby="scanners-title"><h2 id="scanners-title">Scanner guidance</h2><div id="scanner-cards" class="by-scanner"></div></section>
  <section id="inventory" aria-labelledby="inventory-title">
    <h2 id="inventory-title">Software inventory</h2>
    <div class="card"><p class="hint">Syft inventories software components. Inventory entries are separate from vulnerability findings.</p>
      <label class="inventory-search">Search components<input id="inventory-search" type="search" placeholder="Name, version, type or package URL"></label>
      <div id="inventory-pages" class="pager"></div>
      <div class="table-wrap"><table><thead><tr><th scope="col">Component</th><th scope="col">Version</th><th scope="col">Type</th><th scope="col">Package URL</th><th scope="col">Package location</th></tr></thead><tbody id="inventory-rows"></tbody></table></div>
    </div>
  </section>
</main>
<script type="application/json" id="report-data">DASHBOARD_DATA</script>
<script>DASHBOARD_SCRIPT</script>
</body>
</html>
"""

DASHBOARD_SCRIPT = r""""use strict";
const data = JSON.parse(document.getElementById("report-data").textContent);
document.getElementById("report-data").remove();
const count = data.counts;
const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const labels = {actionable: "Actionable", pending_review: "Pending review", confirmed_false_positive: "Confirmed false positive"};
const byId = id => document.getElementById(id);
const available = value => value != null && value !== "" && (!Array.isArray(value) || value.length > 0);
const shown = value => available(value) ? (Array.isArray(value) ? value.join(", ") : String(value)) : "Unavailable";
const amount = value => value == null ? "Unavailable" : new Intl.NumberFormat().format(value);
const unique = values => [...new Set(values.filter(available))];
const ordered = values => unique(values).sort((a, b) => a.localeCompare(b, undefined, {numeric: true}));
function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
function button(text, handler, container) {
  const element = node("button", text);
  element.type = "button";
  element.addEventListener("click", handler);
  container.append(element);
  return element;
}
function badge(severity, text = severity) {
  return node("span", text, "badge " + (severities.includes(severity) ? severity.toLowerCase() : ""));
}
function fields(container, entries) {
  const list = node("dl");
  for (const [label, value] of entries) list.append(node("dt", label), node("dd", shown(value)));
  container.append(list);
}
function sectionText(container, heading, text) {
  container.append(node("h4", heading), node("p", shown(text)));
}
function details(container, title, build) {
  const element = node("details");
  element.append(node("summary", title));
  element.addEventListener("toggle", () => {
    if (!element.open || element.dataset.loaded) return;
    element.dataset.loaded = "true";
    build(element);
  });
  container.append(element);
  return element;
}
function links(container, values) {
  const list = node("ul");
  for (const value of unique(values)) {
    const item = node("li");
    let url;
    try { url = new URL(value); } catch {}
    if (url && ["https:", "http:"].includes(url.protocol) && !url.username && !url.password) {
      const link = node("a", value);
      link.href = url.href;
      link.rel = "noopener noreferrer";
      item.append(link);
    } else {
      item.textContent = value;
    }
    list.append(item);
  }
  container.append(list.children.length ? list : node("p", "Unavailable", "muted"));
}
function page(container, state, length, label, render, size = 25) {
  const pages = Math.max(1, Math.ceil(length / size));
  state.index = Math.min(state.index, pages - 1);
  const from = state.index * size;
  const to = Math.min(from + size, length);
  container.replaceChildren();
  const text = node("p", length ? amount(from + 1) + "\u2013" + amount(to) + " of " + amount(length) + " " + label : "No " + label + " found.");
  text.setAttribute("role", "status");
  container.append(text);
  if (pages > 1) {
    const actions = node("div");
    function move(step) {
      state.index += step;
      render();
      const buttons = container.querySelectorAll("button");
      const preferred = buttons[step < 0 ? 0 : 1];
      const other = buttons[step < 0 ? 1 : 0];
      if (preferred) (preferred.disabled ? other : preferred).focus();
    }
    button("Previous", () => move(-1), actions).disabled = state.index === 0;
    button("Next", () => move(1), actions).disabled = state.index + 1 >= pages;
    container.append(actions);
  }
  return [from, to];
}
const title = shown(data.application);
byId("application").textContent = title;
document.title = title + " | Security remediation";
byId("execution").textContent = data.execution;
byId("generated").textContent = "Security remediation report \u00b7 " + shown(data.generated);
for (const [label, value] of [
  ["Actionable findings", count.actionable], ["Unique observed findings", count.observed],
  ["Original observations", count.original], ["Duplicate observations", count.original - count.observed],
  ["Pending review", count.pending], ["SBOM components", count.inventory],
]) {
  const card = node("div", undefined, "card metric");
  card.append(node("strong", amount(value)), node("span", label));
  byId("metrics").append(card);
}
for (const severity of severities) {
  byId("severity").append(badge(severity, severity + " " + amount(count.actionableSeverity[severity] ?? 0)));
}
const observedSeverity = byId("observed-severity");
if (count.observed !== count.actionable) {
  observedSeverity.hidden = false;
  observedSeverity.textContent = "Observed severity: " + severities
    .map(severity => severity + " " + amount(count.observedSeverity[severity] ?? 0)).join(" | ");
}
const reduction = count.original ? ((count.original - count.observed) * 100 / count.original).toFixed(2) : "0.00";
byId("overview-note").textContent = "Deduplication reduced observations by " + reduction + "%. " +
  amount(count.falsePositives) + " confirmed false positives are excluded from the actionable count. " +
  amount(count.suspected) + " suspected false positives remain actionable.";
const scannerGuides = {
  Gitleaks: "Treat a possible credential as sensitive. Confirm ownership and validity, rotate or revoke as needed, remove it from source, and store its replacement in an approved secret store.",
  Semgrep: "Start at the reported file and line. Trace the matched code and verify whether the inputs can produce the reported behavior.",
  "OWASP Dependency-Check": "Use the reported Maven declaration, dependency chain and advisory scope to decide whether to update the direct dependency or the parent that supplies it.",
  Syft: "Use the inventory to confirm what was resolved and packaged. Syft inventory entries are listed separately below.",
  Grype: "Compare the reported installed version and package identity with the advisory. Treat scanner-reported fixes as candidates until their applicability is verified.",
  Checkov: "Inspect the reported resource and control in the configuration file. Validate the proposed setting with the platform tooling before rescanning.",
};
for (const scanner of data.scanners) {
  const card = node("article", undefined, "card");
  card.append(node("h3", scanner.name), node("p", scanner.status + " \u00b7 " +
    (scanner.name === "Syft" ? amount(count.inventory) + " components" : amount(scanner.count) + " observations"), "hint"));
  if (scanner.reason) card.append(node("p", scanner.reason, "hint"));
  card.append(node("p", scannerGuides[scanner.name] || ""));
  byId("scanner-cards").append(card);
}

const findings = data.findings;
const scannerViews = data.scanners.map(scanner => scanner.name);
const scannerNavigation = ["", ...scannerViews];
let scannerView = "";
function inScannerView(finding) {
  return !scannerView || finding.scanners.includes(scannerView);
}
function visibleObservations(finding) {
  return scannerView ? finding.observations.filter(item => item.scanner === scannerView) : finding.observations;
}

const searchText = findings.map(f => [f.title, f.package, f.version, ...f.ids, ...f.scanners, ...f.modules,
  ...f.declarations.map(([, , path]) => path), ...f.locations.map(([path]) => path),
  ...f.observations.flatMap(o => [o.id, o.name, o.file, o.artifact, o.rule, o.resource, o.parent, ...(o.cves || [])])]
  .join(" ").toLowerCase());
function options(id, values, all, translate = value => value) {
  const filter = byId(id);
  for (const value of ["", ...values]) {
    const option = node("option", value ? translate(value) : all);
    option.value = value;
    filter.append(option);
  }
}
options("severity-filter", severities, "All severities");
options("scanner-view", scannerViews, "All scanners");
options("scanner-filter", ordered(findings.flatMap(f => f.scanners)), "All scanners");
options("module-filter", ordered(findings.flatMap(f => f.modules)), "All modules");
options("package-filter", ordered(findings.map(f => f.package)), "All packages");
options("disposition-filter", Object.keys(labels), "All dispositions", value => labels[value]);
const filters = ["search", "severity-filter", "scanner-filter", "module-filter", "package-filter", "disposition-filter"].map(byId);
let selectedWork = null;
const findingPage = {index: 0};
let activeRecipe = null;

const noSourceLocation = "Source location not reported by scanner";
const transitiveLocation = "Transitive dependency - see parent declaration";
function sourceLocation(path, start, end) {
  if (!path) return noSourceLocation;
  if (!Number.isInteger(start) || start < 1) return path + " | " + noSourceLocation;
  const range = Number.isInteger(end) && end > start ? start + "\u2013" + end : String(start);
  return path + " | Line " + range;
}
function showLocations(container, finding) {
  if (finding.transitive) container.append(node("p", transitiveLocation));
  const list = node("ul");
  for (const [path, start, end] of finding.locations) list.append(node("li", sourceLocation(path, start, end)));
  for (const [relation, parent, path, start, end, module] of finding.declarations) {
    const label = relation === "Transitive" ? "Parent declaration" : "Dependency declaration";
    list.append(node("li", label + " | " + shown(parent) + " | " + sourceLocation(path, start, end)
      + " | Module " + shown(module)));
  }
  if (list.children.length) container.append(list);
  if (finding.packageLocations.length) fields(container, [["Package locations", finding.packageLocations.join("\n")]]);
  if (!list.children.length && (finding.transitive || !finding.packageLocations.length)) {
    container.append(node("p", noSourceLocation, "muted"));
  }
  const hasLine = finding.locations.some(([, line]) => Number.isInteger(line) && line > 0)
    || finding.declarations.some(([, , , line]) => Number.isInteger(line) && line > 0);
  if (!hasLine && (list.children.length || finding.transitive || !finding.packageLocations.length)) {
    container.append(node("p", "Use the original scanner evidence and the fix verification guidance to confirm the affected file or package.", "hint"));
  }
}
async function copyCommand(command, control) {
  try {
    if (!navigator.clipboard) throw new Error("Clipboard unavailable");
    await navigator.clipboard.writeText(command);
  } catch {
    const text = node("textarea");
    text.value = command;
    text.readOnly = true;
    control.parentNode.append(text);
    text.select();
    let copied = false;
    try { copied = document.execCommand("copy"); } catch {}
    if (copied) text.remove();
    control.textContent = copied ? "Copied" : "Select and copy";
    if (copied) control.focus();
    return;
  }
  control.textContent = "Copied";
}
function recipe(container, value) {
  if (value.steps.length) {
    const list = node("ol");
    for (const step of value.steps) list.append(node("li", step));
    container.append(list);
  } else {
    container.append(node("p", "Fix steps unavailable.", "muted"));
  }
  sectionText(container, "How to verify the fix", value.verify);
  if (!value.commands.length) {
    container.append(node("p", "Working directory and verification command unavailable.", "muted"));
  }
  for (const [directory, command] of value.commands) {
    const box = node("div", undefined, "commands");
    box.append(node("p", "Working directory: " + directory));
    const row = node("div", undefined, "row");
    row.append(node("code", command));
    const copy = button("Copy command", () => copyCommand(command, copy), row);
    copy.className = "command-copy";
    box.append(row);
    if (/<[^>]+>/.test(command)) box.append(node("p", "Replace any placeholder before running this command.", "hint"));
    container.append(box);
  }
}
function observation(container, o) {
  const text = data.descriptions[o.description];
  fields(container, [
    ["Original finding", "#" + o.number + " \u00b7 " + o.id], ["Issue name", o.name], ["Scanner", o.scanner], ["Reported severity", o.severity],
    ["Rule or advisory ID", o.rule], ["Related CVEs", o.cves], ["CWEs", o.cwes], ["Application module", o.module],
    ["Technology", o.technology],
    ...(!o.dependency || o.file || !o.packageLocations.length
      ? [["Source location", sourceLocation(o.file, o.start, o.end)]] : []),
    ...(o.dependency && o.packageLocations.length ? [["Package location", o.packageLocations.join("\n")]] : []),
    ...(!o.dependency && o.scannerSource?.[0] ? [["Scanner location", sourceLocation(...o.scannerSource)]] : []),
    ["Affected artifact", o.artifact], ["Infrastructure resource", o.resource], ["Scan target", o.target], ["Package URL", o.purl],
    ["Installed version", o.installed], ["Scanner-reported fixed versions", o.fixed], ["Reported fix state", o.fixState],
    ["Dependency type", o.relationship], ["Direct dependency", o.parent], ["Dependency chains", data.chains[o.chains].join("\n")],
    ["Build graph modules", ordered(o.dependencyPaths.map(path => path.module || path.chain[0].filter(Boolean).join(":")))],
    ["Module build files", ordered(o.dependencyPaths.map(path => path.buildFile).filter(Boolean))],
    ["Build configurations", ordered(o.dependencyPaths.map(path => path.configuration).filter(Boolean))],
  ]);
  sectionText(container, "Scanner finding", text.issue_description);
  sectionText(container, "Root cause", text.root_cause);
  sectionText(container, "Reported security impact", text.security_impact);
  sectionText(container, "Scanner remediation", text.recommended_remediation);
  if (Object.keys(data.limitations[o.limitations]).length) {
    details(container, "Evidence limitations", content => fields(content, Object.entries(data.limitations[o.limitations]).map(([key, value]) => [key.replaceAll("_", " "), value])));
  }
  container.append(node("h4", "Advisory references"));
  links(container, o.references);
}
function finding(container, f) {
  const element = node("details", undefined, "finding");
  const summary = node("summary");
  const titleBox = node("span", undefined, "finding-title");
  const observations = visibleObservations(f);
  const selected = scannerView ? observations[0] : null;
  const actionLocation = f.declarations.map(([, , path, start]) => path + (start ? ":" + start : ""))[0] ||
    f.locations.map(([path, start]) => path + (start ? ":" + start : ""))[0];
  titleBox.append(node("b", f.title), node("small", [scannerView || f.scanners.join(", "), f.ids.join(", "), actionLocation || f.package].filter(available).join(" \u00b7 ")));
  summary.append(badge(f.severity), badge("", labels[f.disposition]), document.createTextNode(" "), titleBox);
  element.append(summary);
  element.addEventListener("toggle", () => {
    if (!element.open || element.dataset.loaded) return;
    element.dataset.loaded = "true";
    const body = node("div", undefined, "detail");
    const scannerEvidence = selected && f.package ? data.descriptions[selected.description] : null;
    const [problem, risk] = scannerEvidence ? [scannerEvidence.issue_description, scannerEvidence.security_impact]
      : data.findingText[f.text];
    if (f.severity === "UNKNOWN") {
      sectionText(body, "Review unrated finding", "Open the scanner evidence and review the rule or advisory, affected version or resource, and exposure in your deployment.");
    }
    details(body, "Vulnerability description and impact", content => {
      sectionText(content, "Description", problem);
      if (risk !== problem) sectionText(content, "Impact", risk);
    });
    fields(body, [
      ["Application modules", f.modules], ["Technology", f.technologies],
      ["Package", f.package], ["Installed version", f.version], ["Dependency type", f.relationship],
      ["Direct dependencies", ordered(observations.flatMap(o => o.dependencyPaths.map(path => path.chain[1].filter(Boolean).join(":"))))],
      ["Containing archives", ordered(observations.flatMap(o => o.containingArtifacts))],
      ["Advisory-backed fixed versions", ordered(observations.flatMap(o => o.advisoryFixes))],
      ["Scanner-reported fixed versions", ordered(observations.flatMap(o => o.fixed || []))],
      ["False-positive review status", f.review ? f.review.approvalStatus : "No review recorded"],
    ]);
    if (f.review) {
      const approval = f.review.approval;
      if (f.review.reason) sectionText(body, "Review reason", f.review.reason);
      if (approval) fields(body, [["Verified reviewer", approval.securityReviewer], ["Approved until", approval.expiresAt]]);
      if (f.review.advisoryReferences?.length) {
        body.append(node("h4", "Review references"));
        links(body, f.review.advisoryReferences);
      }
    }
    if (observations.some(o => o.containingArtifacts.length)) {
      sectionText(body, "Bundled package remediation", "Confirm that the replacement containing archive bundles a patched version, then inspect the rebuilt artifact and rerun the scan.");
    }
    body.append(node("h4", "Affected source and related build files"));
    showLocations(body, f);
    const guidance = node("div", undefined, "detail");
    guidance.hidden = true;
    const toggle = button("Show fix steps and verification", () => {
      if (!guidance.hidden) {
        guidance.hidden = true;
        toggle.textContent = "Show fix steps and verification";
        toggle.setAttribute("aria-expanded", "false");
        activeRecipe = null;
        return;
      }
      if (activeRecipe) activeRecipe.control.click();
      if (!guidance.children.length) recipe(guidance, data.recipes[f.recipe]);
      guidance.hidden = false;
      toggle.textContent = "Hide fix steps and verification";
      toggle.setAttribute("aria-expanded", "true");
      activeRecipe = {control: toggle};
    }, body);
    toggle.setAttribute("aria-expanded", "false");
    body.append(guidance);
    if (scannerView && observations.length < f.observations.length) {
      body.append(node("p", "Additional scanner evidence is available in the All scanners view.", "hint"));
    }
    const evidence = node("h4", "Original scanner evidence (" + amount(observations.length) + ")");
    body.append(evidence);
    for (const o of observations) {
      details(body, "#" + o.number + " \u00b7 " + o.scanner + " \u00b7 " + shown(o.rule), child => observation(child, o));
    }
    element.append(body);
  });
  container.append(element);
}
function renderFindings() {
  const rows = byId("finding-rows");
  rows.replaceChildren();
  activeRecipe = null;
  const [query, severity, scanner, module, packageName, disposition] = filters.map(input => input.value);
  const terms = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const indices = selectedWork ? selectedWork.indices : findings.map((_, index) => index);
  const matching = indices.filter(index => {
    const f = findings[index];
    return inScannerView(f) && (!severity || f.severity === severity) && (!scanner || f.scanners.includes(scanner)) &&
      (!module || f.modules.includes(module)) && (!packageName || f.package === packageName) &&
      (!disposition || f.disposition === disposition) && terms.every(term => searchText[index].includes(term));
  });
  const [from, to] = page(byId("finding-pages"), findingPage, matching.length, "findings", renderFindings);
  for (const index of matching.slice(from, to)) finding(rows, findings[index]);
}
function resetFindings(work) {
  for (const input of filters) input.value = "";
  selectedWork = work;
  const note = byId("priority-selection");
  note.hidden = !work;
  note.textContent = work ? "Showing priority work for " + work.title + " \u00b7 " + work.module + " \u00b7 " + work.parent : "";
  findingPage.index = 0;
  renderFindings();
}
byId("reset").addEventListener("click", () => resetFindings(null));
let timer;
filters.forEach(input => input.addEventListener(input.tagName === "INPUT" ? "input" : "change", () => {
  clearTimeout(timer);
  timer = setTimeout(() => { findingPage.index = 0; renderFindings(); }, input.tagName === "INPUT" ? 120 : 0);
}));
renderFindings();

const workItems = new Map();
findings.forEach((f, index) => {
  if (f.disposition === "confirmed_false_positive" || !["CRITICAL", "HIGH"].includes(f.severity)) return;
  const scopes = f.scopes.length ? f.scopes : f.modules.map(module => [module, "Not applicable"]);
  const subject = f.package ? f.package : f.title;
  for (const [module, parent] of scopes) {
    const key = JSON.stringify([subject, f.version, module, parent, f.package ? null : f.ids]);
    if (!workItems.has(key)) workItems.set(key, {title: subject, version: f.version, module, parent, critical: 0, high: 0, indices: []});
    const work = workItems.get(key);
    work[f.severity.toLowerCase()] += 1;
    work.indices.push(index);
  }
});
const priority = [...workItems.values()];
const priorityPage = {index: 0};
function renderPriority() {
  const rows = byId("priority-rows");
  rows.replaceChildren();
  const visibleWork = priority.map(work => {
    const indices = work.indices.filter(index => inScannerView(findings[index]));
    const critical = indices.filter(index => findings[index].severity === "CRITICAL").length;
    return {...work, indices, critical, high: indices.length - critical};
  }).filter(work => work.indices.length).sort((a, b) => b.critical - a.critical || b.high - a.high || a.title.localeCompare(b.title));
  const [from, to] = page(byId("priority-pages"), priorityPage, visibleWork.length, "work items", renderPriority, 12);
  for (const work of visibleWork.slice(from, to)) {
    const row = node("tr");
    const titleCell = node("td");
    titleCell.append(node("strong", work.title));
    if (work.version) titleCell.append(node("small", "Installed " + work.version));
    const severityCell = node("td");
    if (work.critical) severityCell.append(badge("CRITICAL", work.critical + " CRITICAL"));
    if (work.high) severityCell.append(badge("HIGH", work.high + " HIGH"));
    const open = node("td");
    button("View " + amount(work.indices.length) + " findings", () => {
      resetFindings(work);
      byId("findings").scrollIntoView();
      byId("search").focus({preventScroll: true});
    }, open);
    row.append(titleCell, node("td", work.module), node("td", work.parent), severityCell, open);
    rows.append(row);
  }
}
renderPriority();

const inventoryPage = {index: 0};
function renderInventory() {
  const search = byId("inventory-search").value.toLowerCase().trim();
  const matches = data.inventory.filter(row => row.join(" ").toLowerCase().includes(search));
  const [from, to] = page(byId("inventory-pages"), inventoryPage, matches.length, "components", renderInventory, 25);
  const rows = byId("inventory-rows");
  rows.replaceChildren();
  for (const component of matches.slice(from, to)) {
    const row = node("tr");
    for (const field of component.slice(0, 4)) row.append(node("td", shown(field)));
    row.append(node("td", component[4].length ? component[4].join("\n") : "Package location not reported by Syft"));
    rows.append(row);
  }
}
byId("inventory-search").addEventListener("input", () => { inventoryPage.index = 0; renderInventory(); });
renderInventory();

function selectScanner(name) {
  scannerView = name;
  const position = scannerNavigation.indexOf(name);
  byId("scanner-view").value = name;
  byId("previous-scanner").disabled = position <= 0;
  byId("next-scanner").disabled = position + 1 >= scannerNavigation.length;
  byId("priority").hidden = name === "Syft";
  byId("findings").hidden = name === "Syft";
  byId("inventory").hidden = Boolean(name && name !== "Syft");
  byId("scanner-filter-field").hidden = Boolean(name);
  byId("findings-title").textContent = name ? name + " findings" : "Developer remediation details";
  const scanner = data.scanners.find(item => item.name === name);
  byId("scanner-view-status").textContent = scanner ? scanner.name + ": " + scanner.status
    + (name === "Syft" ? " | " + amount(count.inventory) + " inventory components"
       : " | " + amount(findings.filter(inScannerView).length) + " unique findings") : "";
  priorityPage.index = 0;
  resetFindings(null);
  renderPriority();
}
byId("scanner-view").addEventListener("change", event => selectScanner(event.target.value));
byId("previous-scanner").addEventListener("click", () => selectScanner(scannerNavigation[scannerNavigation.indexOf(scannerView) - 1]));
byId("next-scanner").addEventListener("click", () => selectScanner(scannerNavigation[scannerNavigation.indexOf(scannerView) + 1]));
byId("inventory-nav").addEventListener("click", () => selectScanner("Syft"));
selectScanner("");"""


def main(*, in_memory_preview=False):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        return execute(args_for(), *detect(), in_memory_preview=in_memory_preview)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Starter kit failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
ACCIDION_abf13c74799f6539cec81d65c2c204a8a012603b0236fc9afb9ca7409e1cde73
  command cat > "$1/starter_install.py" <<'ACCIDION_9c6b48c5560a6874282bb553e8b6f9b764c8acf07435cf9fb1718c46a4b64a60'
"""Platform adapters and verified, user-local tool provisioning."""
import hashlib
import io
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import threading
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

RELEASES = {
    "gitleaks": ("gitleaks/gitleaks", "8.30.1"),
    "syft": ("anchore/syft", "1.57.1"),
    "grype": ("anchore/grype", "0.121.3"),
    "dependency-check": ("dependency-check/DependencyCheck", "12.2.2"),
}
# SHA-256 digests published with the pinned GitHub release assets.
RELEASE_SHA256 = {
    "gitleaks_8.30.1_darwin_arm64.tar.gz": "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5",
    "gitleaks_8.30.1_darwin_x64.tar.gz": "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709",
    "gitleaks_8.30.1_linux_arm64.tar.gz": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
    "gitleaks_8.30.1_linux_x64.tar.gz": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "gitleaks_8.30.1_windows_arm64.zip": "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
    "gitleaks_8.30.1_windows_x64.zip": "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
    "syft_1.57.1_darwin_amd64.tar.gz": "2355758c1142982a67b309604c5d75effdbe638a57c771979ea8fd1a16656abc",
    "syft_1.57.1_darwin_arm64.tar.gz": "e0a74a5d2688d1254b4e17b71f068a83215e3625f846265bf6614c7ba06f3a96",
    "syft_1.57.1_linux_amd64.tar.gz": "bf52519eb57f675d47c07d43213cb6dff6449f3d6d1147ff6701ed91f44eef0c",
    "syft_1.57.1_linux_arm64.tar.gz": "aa3d3e07344f590bcce8d31043b752daa76c8a56c2aa34ceeee63c6168152582",
    "syft_1.57.1_windows_amd64.zip": "3a01fe865076bb548352195b77e88fa4649277861ea458efe165c3a810b6dcc7",
    "syft_1.57.1_windows_arm64.zip": "8cdd580b5f7160d12b66c7c5191100a6cf792e130d8a28deeae5ea45e0030e00",
    "grype_0.121.3_darwin_amd64.tar.gz": "65bfb1b3b30d32e9dab156a60003c7146e619f649992be227bf09c9ccbf44f7e",
    "grype_0.121.3_darwin_arm64.tar.gz": "54336f2cd8cdee8b3d8ea83462561ff7fa9293498054c7c53a193db44bfea4c8",
    "grype_0.121.3_linux_amd64.tar.gz": "e9da18cc1429e786722e32161288103600efffd8e483c90761f90485bd1bec85",
    "grype_0.121.3_linux_arm64.tar.gz": "b7815598d48da78bfd16f5b98ef28e1bb09c03d34fc8c3e350f99b6ccb3c7cba",
    "grype_0.121.3_windows_amd64.zip": "3007a5afea25c60030a49d6c24d4e5abb6c94c0dbeed7ea303eb26df8e900c18",
    "dependency-check-12.2.2-release.zip": "bf07fefd81af3094c5f6850423b014df44db62ce2dbad0f79079a90df675e44a",
}
PYPI = {"semgrep": "1.186.0", "checkov": "3.2.495"}
# The 1.182 series was the last to ship Intel macOS wheels.
SEMGREP_INTEL_MACOS = "1.182.1"
SEMGREP_INTEL_WHEEL = (
    "https://files.pythonhosted.org/packages/37/7e/"
    "20dafdcb0a7d11d6a5017601a3737ea3b4bea5628711db7fddde3f5ff3de/"
    "semgrep-1.182.1-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-macosx_10_14_x86_64.whl"
    "#sha256=1db6d5becbb60d697a312fce6ec7e00cfde4eff1d221cce7ce85c49df55240eb"
)
LINUX_JDK = "21.0.11+10"
BOOTSTRAP_PIP = "25.3"
MINIMUM = {
    "git": (2, 30), "java": (11,), "mvn": (3, 6, 3), "gradle": (7,),
    "docker": (20, 10), "gitleaks": (8, 19), "syft": (1, 55),
    "grype": (0, 121), "semgrep": (1, 150), "checkov": (3, 2),
    "dependency-check": (12, 1),
}


def detect(system=None, machine=None):
    os_name = {"Windows": "windows", "Darwin": "macos", "Linux": "linux"}.get(
        system or platform.system()
    )
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(
        (machine or platform.machine()).lower()
    )
    if not os_name or not arch:
        raise ValueError("Unsupported operating system or processor architecture")
    return os_name, arch


def release_asset(name, version, system, arch):
    if name == "dependency-check":
        return f"dependency-check-{version}-release.zip"
    os_name = "darwin" if system == "macos" else system
    extension = "zip" if system == "windows" else "tar.gz"
    if name == "gitleaks":
        arch = {"amd64": "x64", "arm64": "arm64"}[arch]
        return f"{name}_{version}_{os_name}_{arch}.{extension}"
    return f"{name}_{version}_{os_name}_{arch}.{extension}"


class CommandTimeout(RuntimeError):
    pass


PROGRESS_INTERVAL = 30


def command_progress(label, status, elapsed, timeout):
    name, separator, phase = label.partition(" | ")
    message = f"[{name}] {status} | Elapsed: {elapsed}s | Timeout: {timeout}s"
    return message + separator + phase


def run(args, *, cwd=None, capture=False, log=None, timeout=3600, accepted=(0,), env=None, progress=None):
    args = [str(arg) for arg in args]
    if os.name == "nt":
        args[0] = shutil.which(args[0]) or args[0]
        if Path(args[0]).suffix.lower() in {".bat", ".cmd"}:
            if any(re.search(r'[%!\"&|<>^\r\n]', arg) for arg in args):
                raise RuntimeError("A Windows batch argument contains an unsafe shell character")
            quoted = " ".join(f'"{arg}"' for arg in args)
            args = f'"{os.environ["COMSPEC"]}" /d /v:off /s /c "{quoted}"'
    finished = threading.Event()

    started = time.monotonic()

    def report(status):
        print(command_progress(progress, status, int(time.monotonic() - started), timeout),
              file=sys.stderr, flush=True)

    def heartbeat():
        while not finished.wait(PROGRESS_INTERVAL):
            report("Running")

    worker = None
    if progress:
        report("Running")
        worker = threading.Thread(target=heartbeat, daemon=True)
        worker.start()
    status = "Failed"
    try:
        with subprocess.Popen(
            args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, text=True,
            stdout=subprocess.PIPE if capture else log, stderr=subprocess.STDOUT,
            encoding="utf-8", errors="replace", start_new_session=os.name != "nt",
        ) as process:
            job = windows_process_job(process) if os.name == "nt" else None
            try:
                output, _ = process.communicate(timeout=timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                stop_process_tree(process, job)
                process.communicate()
                if isinstance(error, KeyboardInterrupt):
                    status = "Interrupted"
                    raise
                status = "Timed out"
                raise CommandTimeout(f"Command exceeded the {timeout}-second timeout") from error
            finally:
                if job:
                    kernel, handle = job
                    kernel.CloseHandle(handle)
            if process.returncode not in accepted:
                if capture and log is not None:
                    print(output, file=log, flush=True)
                raise RuntimeError(f"Command exited with status {process.returncode}")
        status = "Completed"
        return output or ""
    finally:
        finished.set()
        if worker is not None:
            worker.join()
            report(status)


def windows_process_job(process):
    # Group Windows batch launchers with their child scanner processes.
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.CreateJobObjectW(None, None)
    if handle:
        if kernel.AssignProcessToJobObject(handle, process._handle):
            return kernel, handle
        kernel.CloseHandle(handle)
    return None


def stop_process_tree(process, job):
    if job:
        kernel, handle = job
        if kernel.TerminateJobObject(handle, 1):
            return
    if os.name == "nt":
        system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        try:
            subprocess.run(
                [system / "taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        if process.poll() is None:
            process.kill()
    else:
        try:
            # Give scanner shutdown hooks a chance to release database locks.
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=3)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def recover_dependency_check_lock(database, *, wait_for_release=False):
    if os.name != "nt":
        return False

    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                               ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    kernel.SetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                  ctypes.c_void_p, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    read_and_delete = 0x80000000 | 0x00010000
    open_existing, open_reparse_point = 3, 0x00200000
    path = str(database / "odc.update.lock")
    # Dependency-Check holds a file handle for the lifetime of its update lock.
    # Open with no sharing and delete by handle to avoid a check/unlink race.
    invalid_handle = ctypes.c_void_p(-1).value
    sharing_violation = 32
    deadline = time.monotonic() + (2 if wait_for_release else 0)
    while True:
        handle = kernel.CreateFileW(path, read_and_delete, 0, None, open_existing, open_reparse_point, None)
        if handle != invalid_handle:
            break
        if ctypes.get_last_error() != sharing_violation or time.monotonic() >= deadline:
            return False
        # Windows may still be releasing the Java process's handles after termination.
        time.sleep(0.05)
    try:
        marker = ctypes.create_string_buffer(33)
        count = wintypes.DWORD()
        if not kernel.ReadFile(handle, marker, len(marker), ctypes.byref(count), None):
            return False
        # Dependency-Check writes the marker only after taking the native lock.
        # An empty file may belong to a process that is still acquiring it.
        if not re.fullmatch(rb"[0-9a-fA-F]{32}", marker.raw[:count.value]):
            return False
        disposition = ctypes.c_ubyte(1)
        file_disposition_info = 4
        return bool(kernel.SetFileInformationByHandle(
            handle, file_disposition_info, ctypes.byref(disposition), ctypes.sizeof(disposition)
        ))
    finally:
        kernel.CloseHandle(handle)


def fetch(url, output=None, algorithm="sha256"):
    if not url.startswith("https://"):
        raise ValueError("Tool downloads require HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "accidion-starter-kit"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                if not response.geturl().startswith("https://"):
                    raise ValueError("Tool download redirected to a non-HTTPS URL")
                if output is None:
                    content = response.read(4 * 1024 * 1024 + 1)
                    if len(content) > 4 * 1024 * 1024:
                        raise ValueError("Release metadata exceeds the download limit")
                    return content
                digest = hashlib.new(algorithm)
                with output.open("wb") as target:
                    for chunk in iter(lambda: response.read(1024 * 1024), b""):
                        digest.update(chunk)
                        target.write(chunk)
                return digest.hexdigest()
        except urllib.error.HTTPError as error:
            if error.code not in {408, 500, 502, 503, 504} or attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            cause = getattr(error, "reason", error)
            if not isinstance(cause, (TimeoutError, ConnectionError)) or attempt == 2:
                raise
        time.sleep(2 ** attempt)


def unpack(archive, destination):
    # Copy regular files only. Release archives cannot install links or escape the cache.
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as source:
            for item in source.infolist():
                if not item.is_dir():
                    with source.open(item) as stream:
                        copy_member(destination, item.filename, stream)
    else:
        with tarfile.open(archive, "r:*") as source:
            for item in source:
                if item.isfile():
                    with source.extractfile(item) as stream:
                        copy_member(destination, item.name, stream)


def copy_member(destination, name, source):
    target = (destination / name).resolve()
    if not target.is_relative_to(destination.resolve()):
        raise ValueError("Archive member escapes the install directory")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as output:
        shutil.copyfileobj(source, output)
    if target.suffix in {"", ".sh"} and os.name != "nt":
        target.chmod(0o700)


def linux_family():
    try:
        release = platform.freedesktop_os_release()
    except OSError:
        return None
    identity = release.get("ID", "").lower()
    relatives = set(release.get("ID_LIKE", "").lower().split())
    if identity in {"ubuntu", "debian"} or relatives & {"ubuntu", "debian"}:
        return "debian"
    if identity == "fedora":
        return "fedora"
    if {identity, *relatives} & {"rhel", "centos", "rocky", "almalinux", "ol", "fedora"}:
        return "rhel"
    return None


def package_command(system, name, lookup=shutil.which, *, family=None):
    if system == "windows" and lookup("winget"):
        ids = {"git": "Git.Git", "java": "EclipseAdoptium.Temurin.21.JDK", "docker": "Docker.DockerDesktop"}
        return ["winget", "install", "--exact", "--id", ids[name], "--source", "winget", "--disable-interactivity"]
    if system == "macos" and lookup("brew"):
        packages = {"git": ["git"], "java": ["--cask", "temurin@21"], "docker": ["--cask", "docker"]}
        return ["brew", "install", *packages[name]]
    if system == "linux":
        if os.geteuid() != 0:
            raise PermissionError(f"{name} needs installation through an approved Linux package manager; sudo is not invoked")
        family = family or linux_family()
        python = f"python{sys.version_info.major}.{sys.version_info.minor}"
        if family in {None, "debian"} and lookup("apt-get"):
            packages = {"git": "git", "java": "default-jdk", "docker": "docker.io", "pip": f"{python}-venv"}
            return ["apt-get", "install", "-y", packages[name]]
        rpm_manager = next((command for command in ("dnf", "yum") if lookup(command)), None)
        if family in {None, "fedora", "rhel"} and rpm_manager:
            packages = {"git": "git", "java": "java-21-openjdk-devel",
                        "docker": "docker-ce" if family == "rhel" else "moby-engine",
                        "pip": f"{python}-pip" if family == "rhel" else "python3-pip"}
            return [rpm_manager, "install", "-y", packages[name]]
    raise RuntimeError(f"No approved package manager is available for {name}")


def refresh_windows_path():
    if os.name != "nt":
        return
    import winreg

    paths = [os.environ.get("PATH", "")]
    for hive, key in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                      (winreg.HKEY_CURRENT_USER, "Environment")):
        try:
            with winreg.OpenKey(hive, key) as registry:
                paths.append(os.path.expandvars(winreg.QueryValueEx(registry, "Path")[0]))
        except OSError:
            continue
    roots = dict.fromkeys(os.environ[key] for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)")
                          if os.environ.get(key))
    for root in map(Path, roots):
        jdks = sorted((root / "Eclipse Adoptium").glob("jdk-21*/bin"), reverse=True)
        paths.extend(str(path) for path in [*jdks, root / "Git/cmd", root / "Docker/Docker/resources/bin"]
                     if path.is_dir())
    unique = {}
    for path in os.pathsep.join(paths).split(os.pathsep):
        if path:
            unique.setdefault(os.path.normcase(os.path.normpath(path)), path)
    os.environ["PATH"] = os.pathsep.join(unique.values())


class Installer:
    def __init__(self, system, arch, cache, allow, log):
        self.system, self.arch, self.cache, self.allow, self.log = system, arch, cache, allow, log
        self.records = {}
        self.scratch_env = {}
        self.semgrep_env = {}

    def ensure_dotnet(self, dependency_check, scratch, on_install):
        status = "unavailable"
        managed = self.cache / f"dotnet-8-{self.system}-{self.arch}"
        name = "dotnet.exe" if self.system == "windows" else "dotnet"
        try:
            if managed.is_symlink():
                raise RuntimeError("Refusing a symlinked .NET cache")
            library = Path(dependency_check[0]).resolve().parent.parent / "lib"
            helper = None
            for jar in sorted(library.glob("dependency-check-core-*.jar")):
                with zipfile.ZipFile(jar) as source:
                    if "GrokAssembly.zip" not in source.namelist():
                        continue
                    with zipfile.ZipFile(io.BytesIO(source.read("GrokAssembly.zip"))) as archive:
                        for member in archive.infolist():
                            if not member.is_dir():
                                with archive.open(member) as stream:
                                    copy_member(scratch, member.filename, stream)
                    helper = scratch / "GrokAssembly.dll"
                    break

            def probe(executable, native_env):
                env = {**os.environ, **self.scratch_env, **native_env}
                output = run([executable, "--list-runtimes"], capture=True, log=self.log, timeout=30, env=env)
                versions = re.findall(r"(?m)^Microsoft\.NETCore\.App (8\.0\.\d+) \[", output)
                if not versions:
                    raise RuntimeError("The .NET 8 runtime is missing")
                if helper is not None:
                    result = subprocess.run(
                        [str(executable), str(helper), str(helper)], env=env, stdin=subprocess.DEVNULL,
                        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                    )
                    if result.returncode or "<assembly>" not in result.stdout or "<error>" in result.stdout:
                        raise RuntimeError(result.stderr.strip() or "The OWASP assembly helper failed")
                return max(versions, key=lambda value: tuple(map(int, value.split("."))))

            roots = [Path.home() / ".dotnet", managed]
            if self.system == "windows":
                roots.extend(Path(os.environ[key]) / "dotnet" for key in ("ProgramW6432", "ProgramFiles")
                             if os.environ.get(key))
            elif self.system == "macos":
                roots.append(Path("/usr/local/share/dotnet"))
            else:
                roots.extend((Path("/usr/share/dotnet"), Path("/usr/lib/dotnet")))
            candidates = [root / name for root in roots]
            if found := shutil.which("dotnet"):
                candidates.insert(0, Path(found))
            if configured := os.environ.get("DOTNET_ROOT"):
                candidates.insert(0, Path(configured).expanduser() / name)

            native_env = self.dotnet_icu_environment()
            last_error = None
            needs_icu = []
            for executable in dict.fromkeys(candidates):
                if not executable.is_file():
                    continue
                try:
                    version = probe(executable, native_env)
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    last_error = error
                    if "valid ICU package" in str(error):
                        needs_icu.append(executable)
                    continue
                self.records["dotnet"] = {"status": "reused", "version": version}
                return executable.absolute(), native_env

            if not self.allow:
                raise RuntimeError(f"A working .NET 8 runtime is unavailable with --no-install. {last_error or ''}".strip())
            status = "installation_failed"
            on_install()
            if needs_icu:
                executable = needs_icu[0]
                self.install_dotnet_icu()
            else:
                executable = managed / name
                if not executable.is_file():
                    self.install_dotnet_runtime(managed)
                try:
                    probe(executable, native_env)
                except RuntimeError as error:
                    if "valid ICU package" not in str(error):
                        raise
                    self.install_dotnet_icu()
            native_env = self.dotnet_icu_environment()
            version = probe(executable, native_env)
            self.records["dotnet"] = {"status": "installed", "version": version}
            return executable.absolute(), native_env
        except (OSError, ValueError, KeyError, StopIteration, RuntimeError,
                subprocess.SubprocessError, zipfile.BadZipFile) as error:
            self.records["dotnet"] = {"status": status, "reason": str(error)}
            return None, {}

    def install_dotnet_runtime(self, destination):
        system = {"windows": "win", "macos": "osx", "linux": "linux"}[self.system]
        arch = {"amd64": "x64", "arm64": "arm64"}[self.arch]
        rid = f"{system}-{arch}"
        metadata = json.loads(fetch("https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/8.0/releases.json"))
        version = metadata["latest-runtime"]
        if not re.fullmatch(r"8\.0\.\d+", version):
            raise RuntimeError("Microsoft release metadata did not provide a stable .NET 8 runtime")
        runtime = next(release["runtime"] for release in metadata["releases"]
                       if release["runtime"]["version"] == version)
        extension = ".zip" if self.system == "windows" else ".tar.gz"
        package = next(file for file in runtime["files"]
                       if file["rid"] == rid and file["name"].endswith(extension))
        checksum = package["hash"]
        if not re.fullmatch(r"[a-fA-F0-9]{128}", checksum):
            raise RuntimeError("Invalid Microsoft .NET runtime SHA-512 checksum")
        self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(dir=self.cache) as temporary:
            archive = Path(temporary) / "download"
            if fetch(package["url"], archive, "sha512").lower() != checksum.lower():
                raise RuntimeError("Microsoft .NET runtime checksum mismatch")
            extracted = Path(temporary) / "runtime"
            extracted.mkdir()
            unpack(archive, extracted)
            launcher = "dotnet.exe" if self.system == "windows" else "dotnet"
            if not (extracted / launcher).is_file():
                raise RuntimeError("Microsoft .NET archive did not contain the runtime launcher")
            self.publish_dotnet_cache(extracted, destination)

    def dotnet_icu_environment(self):
        if self.system != "linux":
            return {}
        root = self.cache / f"dotnet-icu-{self.arch}"
        if root.is_symlink():
            raise RuntimeError("Refusing a symlinked ICU cache")
        library = next(root.glob("usr/lib/*/libicuuc.so.*"), None)
        if library is None:
            return {}
        paths = [str(library.parent), os.environ.get("LD_LIBRARY_PATH", "")]
        return {"LD_LIBRARY_PATH": os.pathsep.join(filter(None, paths))}

    def install_dotnet_icu(self):
        if self.system != "linux" or linux_family() != "debian":
            raise RuntimeError("The .NET 8 runtime requires the OS ICU libraries")
        packages = run(["apt-cache", "pkgnames", "libicu"], capture=True, log=self.log, timeout=30)
        versions = [int(match[1]) for line in packages.splitlines()
                    if (match := re.fullmatch(r"libicu(\d+)", line))]
        if not versions:
            raise RuntimeError("Ubuntu package metadata has no ICU runtime package; refresh the APT package lists")
        self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(dir=self.cache) as temporary:
            directory = Path(temporary)
            run(["apt-get", "download", f"libicu{max(versions)}:{self.arch}"],
                cwd=directory, log=self.log, timeout=180)
            package = next(directory.glob("libicu*.deb"), None)
            if package is None:
                raise RuntimeError("APT did not download an ICU runtime package")
            extracted = directory / "icu"
            run(["dpkg-deb", "-x", package, extracted], log=self.log, timeout=60)
            if not any(extracted.glob("usr/lib/*/libicuuc.so.*")):
                raise RuntimeError("The Ubuntu ICU package did not contain the expected runtime library")
            self.publish_dotnet_cache(extracted, self.cache / f"dotnet-icu-{self.arch}")

    @staticmethod
    def publish_dotnet_cache(source, destination):
        if destination.is_symlink():
            raise RuntimeError("Refusing to modify a symlinked prerequisite cache")
        try:
            source.rename(destination)
        except OSError:
            if not destination.is_dir() or destination.is_symlink():
                raise

    def version(self, name, cmd, cwd=None):
        flag = {"gitleaks": "version", "syft": "version", "grype": "version"}.get(name, "--version")
        if name == "java":
            flag = "-version"
            java = Path(shutil.which(str(cmd[0])) or cmd[0]).resolve()
            if self.system == "macos" and java == Path("/usr/bin/java"):
                java_home = Path(run(["/usr/libexec/java_home"], capture=True, timeout=30).strip())
                java = java_home / "bin/java"
                cmd[0] = str(java)
            javac = java.with_name("javac.exe" if os.name == "nt" else "javac")
            if not javac.exists():
                raise RuntimeError("A JDK with javac is required")
            compiler_version = run([javac, "-version"], capture=True, timeout=30)
        if self.log is not None:
            print(f"\n--- {name} version check ({cmd[0]}) ---", file=self.log, flush=True)
            if name == "java":
                print(compiler_version.strip(), file=self.log, flush=True)
        tool_env = self.semgrep_env if name == "semgrep" else self.scratch_env
        env = {**os.environ, **tool_env} if tool_env else None
        output = run([*cmd, flag], cwd=cwd, capture=True, log=self.log, timeout=180, env=env)
        pattern = (r"(?mi)^Version:\s*(\d+\.\d+(?:\.\d+)?)"
                   if name in {"syft", "grype"} and "Version:" in output
                   else r"\b(\d+\.\d+(?:\.\d+)?)\b")
        if name == "mvn":
            if self.log is not None:
                print(output.strip(), file=self.log, flush=True)
            # Quiet Maven prints the version number alone.
            pattern = r"(?m)^(?:Apache Maven )?(\d+\.\d+\.\d+)\b"
        match = re.search(pattern, output)
        if not match or tuple(map(int, match[1].split("."))) < MINIMUM[name]:
            raise RuntimeError("Version is missing or below the supported minimum")
        if name == "java":
            java_home = java.parent.parent
            os.environ["JAVA_HOME"] = str(java_home)
            os.environ["PATH"] = f"{java.parent}{os.pathsep}{os.environ['PATH']}"
        return match[1]

    def ensure(self, name, wrapper=None, cwd=None, *, on_install=None):
        from datetime import datetime, timezone
        ensure_started = time.perf_counter()
        ensure_started_at = datetime.now(timezone.utc).isoformat()
        status = "unavailable"
        probe_error = None
        try:
            existing = shutil.which(name)
            if name == "mvn" and self.system == "windows" and (
                not existing or not Path(existing).suffix
            ):
                existing = shutil.which("mvn.cmd")
            java_home = os.environ.get("JAVA_HOME") if name == "java" else None
            java = Path(java_home) / ("bin/java.exe" if os.name == "nt" else "bin/java") if java_home else None
            candidates = [wrapper, [java] if java and java.is_file() else None,
                          [existing] if existing else None, self.managed(name)]
            if name == "java" and self.system == "linux":
                candidates.extend([str(p)] for p in sorted(Path("/usr/lib/jvm").glob("*/bin/java")) if p.is_file())
            if name == "semgrep" and self.system == "windows":
                candidates = [candidate for cmd in filter(None, candidates)
                              for candidate in (cmd, [*cmd, "--legacy"])]
            if name == "checkov" and self.system == "windows":
                if existing:
                    scripts = Path(existing).parent
                    for python in (scripts / "python.exe", scripts.parent / "python.exe"):
                        if python.is_file():
                            candidates.append([python, "-I", "-m", "checkov.main"])
                candidates.append([sys.executable, "-I", "-m", "checkov.main"])
            for cmd in filter(None, candidates):
                try:
                    version = self.version(name, cmd, cwd)
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    probe_error = error
                    if self.log is not None:
                        print(f"{name} version check failed: {error}", file=self.log, flush=True)
                    continue
                self.records[name] = {"status": "reused", "version": version}
                return cmd
            if (self.system, self.arch) == ("windows", "arm64") and name in {"semgrep", "grype"}:
                raise RuntimeError(f"No native Windows ARM64 package is pinned for {name}. "
                                   "Provision an approved compatible executable or use a supported Linux environment. "
                                   "Required scanner coverage is incomplete.")
            if not self.allow:
                detail = f" Last version check: {probe_error}" if probe_error else ""
                raise RuntimeError(f"Missing or incompatible; installation disabled.{detail}")
            status = "installation_failed"
            if on_install is not None:
                on_install()
            cmd = self.install(name)
            try:
                version = self.version(name, cmd, cwd)
            except RuntimeError:
                if name != "semgrep" or self.system != "windows":
                    raise
                cmd = [*cmd, "--legacy"]
                version = self.version(name, cmd, cwd)
            self.records[name] = {"status": "installed", "version": version}
            return cmd
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            self.records[name] = {"status": status, "reason": str(error)}
            return None
        finally:
            if name in self.records:
                self.records[name]["startedAt"] = ensure_started_at
                self.records[name]["completedAt"] = datetime.now(timezone.utc).isoformat()
                self.records[name]["durationSeconds"] = round(time.perf_counter() - ensure_started, 2)

    def ensure_gradle_jdk(self, root):
        if self.system != "linux":
            return

        versions = set()

        for filename in ("build.gradle", "build.gradle.kts"):
            file = root / filename
            if file.is_file():
                content = file.read_text(
                    encoding="utf-8", errors="replace"
                )
                versions.update(re.findall(
                    r"JavaLanguageVersion\.of\s*\(\s*(\d+)\s*\)",
                    content
                ))

        paths = []

        for version in sorted(versions):
            roots = list(Path("/usr/lib/jvm").glob("*"))
            roots += list(self.cache.glob("java-toolchain-*/*"))

            selected = None

            for home in roots:
                javac = home / "bin/javac"
                if not javac.is_file():
                    continue
                try:
                    output = run(
                        [javac, "-version"],
                        capture=True, log=self.log, timeout=30
                    )
                    if self.log is not None:
                        print(f"{javac}: {output.strip()}", file=self.log)
                    match = re.search(r"javac\s+(\d+)", output)
                    if match and match[1] == version:
                        selected = home.resolve()
                        break
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    continue

            if selected is None:
                if not self.allow:
                    raise RuntimeError(
                        f"Java {version} missing; installation disabled"
                    )

                print(f"Java {version}: INSTALLING", flush=True)

                arch = {"amd64": "x64", "arm64": "aarch64"}[self.arch]
                api = (
                    f"https://api.adoptium.net/v3/assets/latest/"
                    f"{version}/hotspot?architecture={arch}"
                    "&image_type=jdk&os=linux&vendor=eclipse"
                )

                assets = json.loads(fetch(api))
                if not assets:
                    raise RuntimeError(f"No JDK available for Java {version}")

                package = assets[0]["binary"]["package"]
                checksum = package["checksum"]

                if not re.fullmatch(r"[a-fA-F0-9]{64}", checksum):
                    raise RuntimeError("Invalid JDK checksum")

                self.cache.mkdir(parents=True, exist_ok=True)

                destination = self.cache / (
                    f"java-toolchain-{version}-{self.arch}-{checksum[:12]}"
                )

                if not destination.exists():
                    with tempfile.TemporaryDirectory(dir=self.cache) as temp:
                        archive = Path(temp) / "jdk.tar.gz"
                        if fetch(package["link"], archive).lower() != checksum.lower():
                            raise RuntimeError("JDK checksum mismatch")

                        extracted = Path(temp) / "extracted"
                        extracted.mkdir()
                        unpack(archive, extracted)
                        extracted.rename(destination)

                selected = next(
                    (home for home in destination.iterdir()
                     if (home / "bin/javac").is_file()), None
                )

                if selected is None:
                    raise RuntimeError("Downloaded JDK is incomplete")

                output = run([selected / "bin/javac", "-version"],
                             capture=True, log=self.log, timeout=30)
                if self.log is not None:
                    print(f"{selected / 'bin/javac'}: {output.strip()}", file=self.log)

            paths.append(str(selected))
            if self.log is not None:
                print(f"Java {version}: validated Gradle JDK at {selected}", file=self.log)

        if paths:
            existing = os.environ.get("ACCIDION_GRADLE_JDK_PATHS", "")
            paths.extend(filter(None, existing.split(",")))
            os.environ["ACCIDION_GRADLE_JDK_PATHS"] = ",".join(
                dict.fromkeys(paths)
            )

    def pypi_package(self, name):
        if name == "semgrep" and (self.system, self.arch) == ("macos", "amd64"):
            return SEMGREP_INTEL_MACOS, SEMGREP_INTEL_WHEEL
        version = PYPI[name]
        return version, f"{name}=={version}"

    def managed(self, name):
        suffix = ".exe" if self.system == "windows" else ""
        if name in PYPI:
            version, _ = self.pypi_package(name)
            base = self.cache / f"{name}-{version}-{sys.version_info.major}.{sys.version_info.minor}"
            path = base / ("Scripts" if suffix else "bin") / (name + suffix)
            if name == "checkov" and suffix and not path.is_file():
                interpreter = base / "Scripts/python.exe"
                if interpreter.is_file():
                    return [str(interpreter), "-I", "-c", "from checkov.main import Checkov; raise SystemExit(Checkov().run())"]
            if name == "checkov" and not suffix:
                interpreter = base / "bin/python"
                if interpreter.is_file() and path.is_file():
                    return [str(interpreter), "-I", str(path)]
        elif name == "java" and self.system == "linux":
            base = self.cache / f"{name}-{LINUX_JDK}-{self.system}-{self.arch}"
            if not (base / ".complete").is_file():
                return None
            path = next(base.glob("*/bin/java"), base / "missing")
        elif name in RELEASES or name in {"mvn", "gradle"}:
            base = self.cache / f"{name}-{self.release_version(name)}-{self.system}-{self.arch}"
            if not (base / ".complete").exists():
                return None
            if name in {"mvn", "gradle", "dependency-check"}:
                ext = (".bat" if name != "mvn" else ".cmd") if suffix else (".sh" if name == "dependency-check" else "")
                path = next(base.glob(f"*/bin/{name}{ext}"), base / "missing")
            else:
                path = base / (name + suffix)
        else:
            return None
        return [str(path)] if path.is_file() else None

    @staticmethod
    def release_version(name):
        return {"mvn": "3.9.11", "gradle": "8.14.3"}.get(name) or RELEASES[name][1]

    def install(self, name):
        if name in PYPI:
            self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.install_pypi(name)
        elif name in RELEASES or name in {"mvn", "gradle"} or (name == "java" and self.system == "linux"):
            self.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.install_archive(name)
        else:
            run(package_command(self.system, name), log=self.log, timeout=1800, progress=f"{name} installation")
            refresh_windows_path()
            if self.system == "macos" and name == "java":
                home = run(["/usr/libexec/java_home", "-v", "21"], capture=True, timeout=30).strip()
                return [str(Path(home) / "bin/java")]
            path = shutil.which(name)
            if path:
                return [path]
            raise RuntimeError("Installation completed but executable is unavailable; restart the terminal")
        cmd = self.managed(name)
        if not cmd:
            raise RuntimeError("Installed package did not contain the expected executable")
        return cmd

    def install_pypi(self, name):
        version, package = self.pypi_package(name)
        base = self.cache / f"{name}-{version}-{sys.version_info.major}.{sys.version_info.minor}"
        if base.is_symlink():
            raise RuntimeError("Refusing to modify a symlinked scanner cache")
        python = base / ("Scripts/python.exe" if self.system == "windows" else "bin/python")
        try:
            pip = run([python, "-m", "pip", "--version"], capture=True, timeout=60)
        except (OSError, RuntimeError):
            try:
                run([sys.executable, "-m", "venv", "--clear", base], log=self.log, progress=f"{name} virtual environment setup")
            except RuntimeError:
                if self.system != "linux":
                    raise
                if linux_family() == "debian":
                    # Debian can ship the system interpreter without ensurepip.
                    run([sys.executable, "-m", "venv", "--clear", "--without-pip", base], log=self.log, progress=f"{name} virtual environment setup")
                    self.bootstrap_pip(python)
                else:
                    run(package_command(self.system, "pip"), log=self.log, progress="pip installation")
                    run([sys.executable, "-m", "venv", "--clear", base], log=self.log, progress=f"{name} virtual environment setup")
            pip = run([python, "-m", "pip", "--version"], capture=True, log=self.log, timeout=60)
            status = "installed"
        else:
            status = "reused"
        self.records[f"pip:{name}"] = {"status": status, "version": pip.split()[1]}
        try:
            run([python, "-m", "pip", "--disable-pip-version-check", "install", "--only-binary=:all:",
                 "--retries", "2", package], log=self.log, progress=f"{name} installation")
        except RuntimeError as error:
            raise RuntimeError(f"Could not install {name} {version} wheels for {self.system}/{self.arch} "
                               f"with Python {sys.version_info.major}.{sys.version_info.minor}. "
                               "Check wheel availability and the approved package index in run.log.") from error

    def bootstrap_pip(self, python):
        filename = f"pip-{BOOTSTRAP_PIP}-py3-none-any.whl"
        release = json.loads(fetch(f"https://pypi.org/pypi/pip/{BOOTSTRAP_PIP}/json"))
        wheel = next((item for item in release.get("urls", []) if item["filename"] == filename), None)
        if not wheel or not wheel["url"].startswith("https://files.pythonhosted.org/"):
            raise RuntimeError(f"PyPI did not publish the expected pip wheel ({filename})")
        with tempfile.TemporaryDirectory(dir=self.cache) as temporary:
            archive = Path(temporary) / filename
            if fetch(wheel["url"], archive) != wheel["digests"]["sha256"]:
                raise RuntimeError("Download checksum mismatch for pip")
            launch = "import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module('pip', run_name='__main__')"
            run([python, "-I", "-c", launch, archive, "--disable-pip-version-check", "install",
                 "--no-index", "--no-deps", archive], log=self.log, timeout=120, progress="pip installation")

    def install_archive(self, name):
        version = LINUX_JDK if name == "java" else self.release_version(name)
        if name == "java":
            arch = {"amd64": "x64", "arm64": "aarch64"}[self.arch]
            asset = f"OpenJDK21U-jdk_{arch}_linux_hotspot_{version.replace('+', '_')}.tar.gz"
            url = f"https://github.com/adoptium/temurin21-binaries/releases/download/jdk-{version.replace('+', '%2B')}/{asset}"
            algorithm = "sha256"
            checksum = fetch(url + ".sha256.txt").decode("ascii").split()
            if not checksum or not re.fullmatch(r"[0-9a-fA-F]{64}", checksum[0]):
                raise RuntimeError("Invalid JDK checksum")
            expected = checksum[0]
        elif name in RELEASES:
            repo, _ = RELEASES[name]
            asset_name = release_asset(name, version, self.system, self.arch)
            expected = RELEASE_SHA256.get(asset_name)
            if not expected:
                raise RuntimeError(f"No verified upstream {name} {version} package for {self.system}/{self.arch} "
                                   f"({asset_name}); install a compatible approved binary if available")
            url = f"https://github.com/{repo}/releases/download/v{version}/{asset_name}"
            algorithm = "sha256"
        else:
            if name == "mvn":
                url = f"https://archive.apache.org/dist/maven/maven-3/{version}/binaries/apache-maven-{version}-bin.zip"
                algorithm = "sha512"
            else:
                url = f"https://services.gradle.org/distributions/gradle-{version}-bin.zip"
                algorithm = "sha256"
            expected = fetch(f"{url}.{algorithm}").decode("ascii").split()[0]
        destination = self.cache / f"{name}-{version}-{self.system}-{self.arch}"
        with tempfile.TemporaryDirectory(dir=self.cache) as temporary:
            archive = Path(temporary) / "download"
            if fetch(url, archive, algorithm).lower() != expected.lower():
                raise RuntimeError(f"Download checksum mismatch for {name}")
            extracted = Path(temporary) / "extracted"
            extracted.mkdir()
            unpack(archive, extracted)
            (extracted / ".complete").touch()
            # Recover interrupted archive installations only after verification.
            if destination.is_symlink():
                raise RuntimeError("Refusing to modify a symlinked scanner cache")
            if destination.is_dir() and not (destination / ".complete").is_file():
                shutil.rmtree(destination)
            try:
                extracted.rename(destination)
            except OSError:
                if not (destination / ".complete").exists():
                    raise
ACCIDION_9c6b48c5560a6874282bb553e8b6f9b764c8acf07435cf9fb1718c46a4b64a60
  command cat > "$1/starter_findings.py" <<'ACCIDION_8e6218555a58cb2141b231436c0cb3d1beea0896bcb899eeaff976887c38e0ba'
"""Map scanner evidence to a common issue schema and scrub published output."""
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import quote, unquote, urlsplit

NAMES = {
    "gitleaks": "Gitleaks", "semgrep": "Semgrep", "dependency-check": "OWASP Dependency-Check",
    "grype": "Grype", "checkov": "Checkov",
}
HIDDEN_FIELDS = {
    "Secret", "Match", "Message", "Author", "Email", "lines", "metavars", "code_block",
    "fixed_definition", "evaluations", "entity_tags", "connected_node", "span", "long_msg", "short_msg",
}
PEM = re.compile(r"-----BEGIN [^\r\n-]*PRIVATE KEY-----[\s\S]*?-----END [^\r\n-]*PRIVATE KEY-----")
TOKENS = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|[Aa][Kk][Ii][Aa][A-Z0-9]{16})\b")
CREDENTIAL = re.compile(
    r"""(?i)(\b(?:password|token|api[-_ ]?key|authorization)(?:["']?\s*[:=]\s*|\s+Bearer\s+))"""
    r"""(?:"[^"\r\n]*"|'[^'\r\n]*'|(?:Bearer\s+)?[^\s,;'"><]+)"""
)
SENSITIVE_KEY = re.compile(r"(?i)^(?:password|token|api[-_ ]?key|authorization|secret|"
                           r"(?:access|refresh)[-_ ]?token|(?:private|secret)[-_ ]?key)$")
URL_USER = re.compile(r"(https?://)[^/\s@]+@", re.IGNORECASE)
CWE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
GHSA = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.IGNORECASE)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def capture_secrets(report):
    return {item["Secret"] for item in (report or [])
            if isinstance(item.get("Secret"), str) and item["Secret"] not in {"", "REDACTED", "[REDACTED]"}}


def conceal(value):
    if isinstance(value, list):
        return [conceal(item) for item in value]
    if isinstance(value, dict):
        return {key: conceal(item) for key, item in value.items()}
    return "[REDACTED]" if isinstance(value, str) and value else value


class Redactor:
    def __init__(self):
        self.secrets = set()
        self.pattern = None

    def add(self, secrets):
        self.secrets.update(value for secret in secrets for value in (secret, quote(secret, safe="")))
        if self.secrets:
            literals = sorted(self.secrets, key=lambda item: (-len(item), item))
            self.pattern = re.compile("|".join(map(re.escape, literals)))

    def text(self, value):
        if self.pattern:
            value = self.pattern.sub("[REDACTED]", value)
        value = PEM.sub("[REDACTED]", value)
        value = TOKENS.sub("[REDACTED]", value)
        value = URL_USER.sub(r"\1[REDACTED]@", value)
        return CREDENTIAL.sub(r"\1[REDACTED]", value)

    def data(self, value, native=False, dynamic_keys=False):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.data(item, native, dynamic_keys) for item in value]
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                safe_key = self.text(key) if dynamic_keys else key
                if safe_key in result:
                    safe_key = next(f"{safe_key}-{i}" for i in range(2, len(value) + 2)
                                    if f"{safe_key}-{i}" not in result)
                result[safe_key] = (
                    "[REDACTED]" if native and SENSITIVE_KEY.fullmatch(key) and item is not None
                    else conceal(self.data(item, dynamic_keys=True)) if native and key in HIDDEN_FIELDS
                    else self.data(item, native, dynamic_keys)
                )
            return result
        return value


def first_text(*values):
    return next((item.strip() for item in values if isinstance(item, str) and item.strip()), None)


def list_of(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def identifiers(pattern, values):
    return list(dict.fromkeys(match.group().upper() for value in list_of(values)
                              if isinstance(value, str) for match in pattern.finditer(value)))


def references(*values):
    links = []
    for value in values:
        for item in list_of(value):
            link = item.get("url") if isinstance(item, dict) else item
            if not isinstance(link, str):
                continue
            try:
                parsed = urlsplit(link)
                if parsed.scheme in {"https", "http"} and parsed.hostname and not parsed.username:
                    # Drop query and fragment parameters, which sometimes contain credentials.
                    links.append(parsed._replace(query="", fragment="").geturl())
            except ValueError:
                continue
    return list(dict.fromkeys(links))


def rule_title(identifier):
    if not identifier:
        return None
    title = re.sub(r"[_-]+", " ", str(identifier).rsplit(".", 1)[-1]).strip().title()
    return re.sub(r"\b(Api|Aws|Cve|Gcp|Http|Jwt|Sql|Ssh|Tls|Url|Xss)\b",
                  lambda match: match[0].upper(), title)


def location(path, project, *, repository_rooted=False):
    if not isinstance(path, str) or not path:
        return None
    normalized = path.replace(chr(92), "/")
    if repository_rooted and normalized.startswith("/") and not normalized.startswith("//"):
        normalized = normalized[1:]
    if PureWindowsPath(normalized).drive and not Path(normalized).is_absolute():
        return None
    return project_source(normalized, project)


def reported_severity(*values):
    for value in values:
        if isinstance(value, str):
            severity = value.strip().upper()
            if severity in SEVERITIES and severity != "UNKNOWN":
                return severity
    return "UNKNOWN"


def cvss_rating(score):
    if type(score) not in (float, int) or not 0 < score <= 10:
        return "UNKNOWN"
    for threshold, severity in ((9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM")):
        if score >= threshold:
            return severity
    return "LOW"


def advisory_severity(advisory):
    for key in ("cvssv4", "cvssv3", "cvssv2"):
        metric = advisory.get(key)
        if isinstance(metric, dict):
            score_rating = cvss_rating(metric.get("baseScore")) if key != "cvssv2" else None
            severity = reported_severity(metric.get("baseSeverity"), metric.get("severity"), score_rating)
            if severity != "UNKNOWN":
                return severity
    return "UNKNOWN"


def grype_rating(vulnerability):
    ratings = {
        cvss_rating((metric.get("metrics") or {}).get("baseScore"))
        for metric in vulnerability.get("cvss") or []
        if str(metric.get("version")) in {"3.0", "3.1", "4.0"}
    } - {"UNKNOWN"}
    return next(iter(ratings)) if len(ratings) == 1 else "UNKNOWN"


def grype_advisory_fixes(row, coordinate, installed):
    """Corroborate fix suggestions against the exact package match in Grype's advisory data."""
    vulnerability = row["vulnerability"]
    fix = vulnerability.get("fix") or {}
    identifier = vulnerability.get("id")
    source = vulnerability.get("dataSource")
    if not coordinate or not installed or not identifier or fix.get("state") != "fixed" or not references(source):
        return []
    return sorted({
        suggestion for match in row.get("matchDetails") or []
        if match.get("type") == "exact-direct-match"
        and (match.get("found") or {}).get("vulnerabilityID") == identifier
        and (match.get("searchedBy") or {}).get("namespace") == vulnerability.get("namespace")
        and ((match.get("searchedBy") or {}).get("package") or {}).get("name") == coordinate
        and ((match.get("searchedBy") or {}).get("package") or {}).get("version") == installed
        and (suggestion := first_text((match.get("fix") or {}).get("suggestedVersion")))
        and suggestion in (fix.get("versions") or [])
    })


def line(value):
    return value if type(value) is int and value > 0 else None


def dependency_evidence(item):
    matches = set()
    for package in item.get("packages") or []:
        purl = package.get("id", "")
        match = re.match(r"pkg:maven/([^/]+)/([^@?]+)(?:@([^?]+))?", purl)
        if match:
            group, artifact, version = (unquote(part) if part else None for part in match.groups())
            matches.add((f"{group}:{artifact}", version))
    return next(iter(matches)) if len(matches) == 1 else (first_text(item.get("fileName")), None)


def new_issue(scanner, **evidence):
    issue = dict.fromkeys((
        "issue_number", "issue_id", "issue_name", "scanner_name", "vulnerability_category", "severity",
        "source_file", "affected_filename", "relative_file_path",
        "start_line", "end_line", "issue_description", "root_cause", "security_impact",
        "recommended_remediation", "rule_id", "cwe_id", "cve_id", "affected_dependency",
        "installed_version", "fixed_version", "maven_coordinate", "dependency_type",
        "parent_dependency", "parent_version", "dependency_chains", "reference_links",
    ))
    issue.update(scanner_name=NAMES[scanner], **evidence)
    if source := issue["source_file"]:
        path = PurePosixPath(source.replace("\\", "/"))
        issue["affected_filename"] = issue["affected_filename"] or path.name or None
        if not path.is_absolute() and not PureWindowsPath(source).drive and ".." not in path.parts:
            issue["relative_file_path"] = path.as_posix()
    issue["severity"] = reported_severity(issue["severity"])
    if evidence.get("source_file") is None:
        issue["start_line"] = issue["end_line"] = None
    missing = {
        "issue_description": "No detailed description was supplied.",
        "rule_id": "The scanner did not supply an identifier for this match.",
        "source_file": "Scanner evidence did not identify a project source file.",
        "affected_filename": "The scanner did not identify an affected filename.",
        "relative_file_path": "The scanner did not identify a path relative to the project.",
        "start_line": "Scanner evidence did not supply a start line in the project file.",
        "end_line": "Scanner evidence did not supply an end line in the project file.",
        "root_cause": "The report did not establish a root cause.",
        "security_impact": "The report did not establish the impact for the affected application.",
        "cwe_id": "No CWE was supplied with this finding.",
        "cve_id": "No CVE was supplied with this finding.",
        "affected_dependency": "No affected package was identified for this finding.",
        "installed_version": "No installed version was reported.",
        "fixed_version": "No fixed version was reported. Consult the referenced advisory or vendor.",
    }
    issue["evidence_limitations"] = {field: reason for field, reason in missing.items() if issue[field] is None}
    if issue["severity"] == "UNKNOWN":
        issue["evidence_limitations"]["severity"] = "The scanner supplied no recognized severity or usable advisory rating. Review the rule or advisory, affected resource or version, and deployment context."
    if not issue["reference_links"]:
        issue["evidence_limitations"]["reference_links"] = "No usable reference URL was supplied."
    return issue


def issue_identifier(issue):
    material = "\x1f".join(str(issue[key]) for key in (
        "scanner_name", "rule_id", "issue_name", "source_file", "start_line", "end_line",
        "affected_dependency", "installed_version", "issue_description",
    ))
    return hashlib.sha256(material.encode()).hexdigest()[:24]


GITLEAKS_GUIDANCE = {
    "generic-api-key": (
        "Hardcoded API key",
        "A potential API key was detected in source code.",
        "A valid exposed API key may allow unauthorized API access."
    ),
    "hardcoded-password": (
        "Hardcoded password",
        "A potential password was detected in source code.",
        "A valid exposed password may allow unauthorized account access."
    ),
    "hardcoded-token": (
        "Hardcoded authentication token",
        "A potential authentication token was detected in source code.",
        "A valid exposed token may allow unauthorized access to protected resources."
    ),
    "private-key": (
        "Exposed private key",
        "Private key material was detected in the project.",
        "A valid exposed private key may enable impersonation or unauthorized authentication."
    ),
}


def native_source_evidence(path, start, end):
    return {"sourceLocation": (path if isinstance(path, str) and path else None, line(start), line(end))}


def gitleaks_issues(report, project):
    for row in report or []:
        rule = row.get("RuleID")
        description = first_text(row.get("Description"))
        guidance = GITLEAKS_GUIDANCE.get(rule)
        yield new_issue("gitleaks", issue_name=guidance[0] if guidance else description or rule_title(rule) or "Potential credential exposure",
                        vulnerability_category="Secret exposure", severity=row.get("Severity"),
                        source_file=location(row.get("File"), project), start_line=line(row.get("StartLine")),
                        end_line=line(row.get("EndLine")), issue_description=description,
                        root_cause=guidance[1] if guidance else "Gitleaks matched a credential detection rule at this location.",
                        security_impact=guidance[2] if guidance else "If valid, the exposed credential may allow unauthorized access.",
                        recommended_remediation="Verify whether the value is active. Revoke or rotate it if valid, remove it from source, and retrieve it from an approved secret store.",
                        rule_id=rule, reference_links=references(row.get("References")),
                        _terminal=native_source_evidence(row.get("File"), row.get("StartLine"), row.get("EndLine")))


SEMGREP_GUIDANCE = {
    "CWE-89": (
        "SQL Injection",
        "Untrusted input may be included in a SQL query.",
        "Attackers may access or modify database records.",
        "Use PreparedStatement and parameterized SQL queries."
    ),
    "CWE-78": (
        "OS Command Injection",
        "Untrusted input may reach an operating system command.",
        "Attackers may execute unauthorized system commands.",
        "Avoid shell execution and validate command arguments using an allowlist."
    ),
    "CWE-22": (
        "Path Traversal",
        "Untrusted input may influence a filesystem path.",
        "Attackers may access files outside the intended directory.",
        "Normalize and validate paths against an approved base directory."
    ),
    "CWE-502": (
        "Insecure Deserialization",
        "Untrusted serialized data may be processed without sufficient restrictions.",
        "Attackers may manipulate application behavior or execute arbitrary code.",
        "Avoid deserializing untrusted objects and enforce strict type restrictions."
    ),
    "CWE-79": (
        "Cross-Site Scripting (XSS)",
        "Untrusted input may reach HTML output without appropriate encoding.",
        "Attackers may execute malicious scripts in a user's browser.",
        "Apply context-aware output encoding and safe templating."
    ),
    "CWE-327": (
        "Weak or Risky Cryptography",
        "A potentially insecure cryptographic algorithm is used.",
        "Sensitive information may receive insufficient protection.",
        "Replace prohibited algorithms with approved modern cryptographic alternatives."
    ),
    "CWE-918": (
        "Server-Side Request Forgery (SSRF)",
        "Untrusted input may control a server-side request destination.",
        "Attackers may access internal services or restricted resources.",
        "Allowlist request destinations and restrict access to internal network addresses."
    ),
    "CWE- hardcoded": ()
}
SEMGREP_GUIDANCE.pop("CWE- hardcoded")


def semgrep_issues(report, project):
    for row in report["results"]:
        extra = row.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule = row.get("check_id")
        classes = list_of(meta.get("vulnerability_class"))
        matched_cwes = identifiers(CWE, meta.get("cwe")) or []
        guidance = next(
            (details for cwe, details in SEMGREP_GUIDANCE.items()
             if cwe in matched_cwes),
            None
        )
        cves = identifiers(CVE, [*list_of(meta.get("cve")), extra.get("message", "")])
        yield new_issue("semgrep", issue_name=(guidance[0] if guidance else None) or first_text(meta.get("issue_name"), meta.get("shortDescription"),
                                                       *classes, rule_title(rule), extra.get("message"))
                        or "Semgrep security rule match",
                        vulnerability_category=first_text(*classes, meta.get("subcategory"), meta.get("category"))
                        or "Source code security",
                        severity={"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(
                            extra.get("severity"), extra.get("severity")), source_file=location(row.get("path"), project),
                        start_line=line((row.get("start") or {}).get("line")),
                        end_line=line((row.get("end") or {}).get("line")),
                        issue_description=first_text(extra.get("message")),
                        root_cause=first_text(meta.get("root_cause")) or (guidance[1] if guidance else None),
                        security_impact=first_text(meta.get("security_impact")) or (guidance[2] if guidance else None),
                        recommended_remediation=first_text(meta.get("recommended_remediation"), meta.get("remediation"))
                        or (guidance[3] if guidance else None)
                        or "Review the matched code and rule references. Apply the rule-specific secure pattern and rerun the scan.",
                        rule_id=rule, cwe_id=identifiers(CWE, meta.get("cwe")) or None, cve_id=cves or None,
                        affected_dependency=first_text(meta.get("affected_dependency")),
                        installed_version=first_text(meta.get("installed_version")),
                        fixed_version=first_text(meta.get("fixed_version")),
                        reference_links=references(meta.get("references"), meta.get("source")),
                        _terminal=native_source_evidence(row.get("path"), (row.get("start") or {}).get("line"),
                                                         (row.get("end") or {}).get("line")))


def local_maven_poms(project, pom):
    """Follow only local parent files whose coordinates match the parent declaration."""
    import xml.etree.ElementTree as ET

    seen = set()
    while pom not in seen:
        seen.add(pom)
        yield pom
        try:
            parent = ET.parse(pom).getroot().find("{*}parent")
            if parent is None:
                return
            relative = parent.findtext("{*}relativePath", "../pom.xml").strip()
            if not relative:
                return
            candidate = pom.parent / relative
            if candidate.is_dir():
                candidate /= "pom.xml"
            if not (source := project_source(candidate, project)):
                return
            candidate = project / source
            model = ET.parse(candidate).getroot()
            inherited = ("groupId", "version")
            coordinates = tuple(model.findtext(f"{{*}}{field}") or
                                (model.findtext(f"{{*}}parent/{{*}}{field}") if field in inherited else None)
                                for field in ("groupId", "artifactId", "version"))
            claimed = tuple(parent.findtext(f"{{*}}{field}") for field in ("groupId", "artifactId", "version"))
            if not all(coordinates) or coordinates != claimed or any("$" in value for value in coordinates):
                return
            pom = candidate
        except (OSError, ValueError, ET.ParseError):
            return


def find_maven_declaration(project, component, version, *, declaration_pom=None,
                           direct_only=False, find_poms=None):
    from pathlib import Path
    from xml.parsers import expat

    if not component or ":" not in component or not version:
        return None, None, None

    group, artifact = component.split(":", 1)
    root = Path(project)
    matches = []

    if declaration_pom:
        poms = local_maven_poms(root, declaration_pom)
    else:
        poms = find_poms(root) if find_poms else root.rglob("pom.xml")
    for pom in poms:
        if any(part in {".git", "target", ".venv", ".accidion"}
               for part in pom.relative_to(root).parts):
            continue

        parser = expat.ParserCreate(namespace_separator="}")
        stack = []
        records = []
        current = None
        field = None

        def start(name, attrs):
            nonlocal current, field
            tag = name.split("}")[-1]
            stack.append(tag)

            if tag == "dependency" and stack in (
                ["project", "dependencies", "dependency"],
                ["project", "dependencyManagement", "dependencies", "dependency"],
            ):
                current = {"start": parser.CurrentLineNumber, "managed": "dependencyManagement" in stack}
            elif current is not None and len(stack) > 1:
                if stack[-2] == "dependency" and tag in (
                    "groupId", "artifactId", "version"
                ):
                    field = tag
                    current[field] = ""

        def data(value):
            if current is not None and field:
                current[field] += value

        def end(name):
            nonlocal current, field
            tag = name.split("}")[-1]

            if field == tag:
                field = None

            if tag == "dependency" and current is not None:
                current["end"] = parser.CurrentLineNumber
                records.append(current)
                current = None

            stack.pop()

        parser.StartElementHandler = start
        parser.CharacterDataHandler = data
        parser.EndElementHandler = end

        try:
            parser.Parse(pom.read_bytes(), True)
        except (OSError, expat.ExpatError):
            continue

        import re
        import xml.etree.ElementTree as ET

        properties = {}

        try:
            xml_root = ET.parse(pom).getroot()
            for node in xml_root:
                if node.tag.split("}")[-1] == "properties":
                    for prop in node:
                        properties[prop.tag.split("}")[-1]] = (
                            prop.text or ""
                        ).strip()
        except (OSError, ET.ParseError):
            continue

        def resolve_version(value):
            seen = set()

            while value not in seen:
                seen.add(value)
                match = re.fullmatch(r"\$\{([^}]+)\}", value)

                if not match:
                    return value

                key = match.group(1)

                if key not in properties:
                    return None

                value = properties[key]

            return None

        for record in records:
            if (
                record.get("groupId", "").strip() == group
                and record.get("artifactId", "").strip() == artifact
                and (
                    declaration_pom
                    or resolve_version(record.get("version", "").strip()) == version
                )
                and (not (declaration_pom or direct_only) or not record["managed"])
            ):
                matches.append((
                    pom.relative_to(root).as_posix(),
                    record["start"],
                    record["end"]
                ))
        if declaration_pom and matches:
            break

    if len(matches) == 1:
        return matches[0]

    return None, None, None


def evidence_digest(value):
    canonical = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def dependency_review_evidence(digests, vulnerability):
    if not digests:
        return None
    material = {key: vulnerability.get(key) for key in (
        "id", "name", "namespace", "severity", "cvss", "cvssv2", "cvssv3", "cvssv4",
        "vulnerableSoftware", "fix", "dataSource",
    )}
    return evidence_digest([digests, material])


def dependency_issues(report, _project, *, terminal=False):
    for item in report["dependencies"]:
        component, version = dependency_evidence(item)
        for vuln in item.get("vulnerabilities") or []:
            identifier = first_text(vuln.get("name"))
            title = first_text(vuln.get("title"))
            label = " — ".join(filter(None, (identifier, component)))
            description = first_text(vuln.get("description"))

            issue_name = title or " — ".join(
                filter(None, ("Vulnerable Java dependency", identifier, component))
            )

            root_cause = (
                f"Dependency-Check associated {component or 'a Java dependency'}"
                f" version {version or 'not reported'}"
                f" with vulnerability {identifier or 'not identified'}."
            )

            security_impact = description or (
                "The dependency may expose the application to a known vulnerability. "
                "Review the advisory to determine application-specific impact."
            )

            remediation = (
                f"Verify the vulnerability match for {component or 'the affected dependency'}. "
                f"Review the advisory for {identifier or 'the reported vulnerability'} "
                "and upgrade to a supported patched version. "
                "For transitive dependencies, update the parent dependency "
                "or apply an approved dependencyManagement override. "
                "Rebuild, test and rerun the security scan."
            )
            issue = new_issue("dependency-check", issue_name=issue_name,
                            root_cause=root_cause,
                            security_impact=security_impact,
                            vulnerability_category="Java dependency vulnerability",
                            severity=reported_severity(vuln.get("severity"), advisory_severity(vuln)),
                            issue_description=first_text(vuln.get("description")),
                            recommended_remediation=remediation,
                            rule_id=identifier, cwe_id=identifiers(CWE, vuln.get("cwes")) or None,
                            cve_id=identifiers(CVE, identifier) or None, affected_dependency=component,
                            installed_version=version, reference_links=references(vuln.get("references")))
            if terminal:
                packages = {package["id"] for package in (item.get("packages") or [])
                            if package.get("id", "").startswith("pkg:maven/")}
                issue["_terminal"] = {
                    "package": next(iter(packages)) if len(packages) == 1 else None,
                    "aliases": advisory_ids(identifier),
                    "reviewEvidence": dependency_review_evidence(item.get("sha1"), vuln),
                    "locations": list_of(item.get("filePath")),
                    "shaded": " (shaded: " in (item.get("fileName") or ""),
                    "artifactName": first_text(item.get("fileName")),
                    "title": title,
                }
            yield issue


def grype_issues(report, _project, *, terminal=False):
    for row in report["matches"]:
        vuln = row["vulnerability"]
        artifact = row.get("artifact") or {}
        identifier, component = first_text(vuln.get("id")), first_text(artifact.get("name"))
        label = " — ".join(filter(None, (identifier, component)))
        fix = vuln.get("fix") or {}
        versions = fix.get("versions") or []
        authoritative = {
            reported_severity(entry.get("severity"))
            for entry in row.get("relatedVulnerabilities") or []
            if isinstance(identifier, str) and entry.get("id", "").upper() == identifier.upper()
        } - {"UNKNOWN"}
        related_rating = next(iter(authoritative)) if len(authoritative) == 1 else None
        severity = reported_severity(vuln.get("severity"), grype_rating(vuln), related_rating)
        description = first_text(vuln.get("description"))
        installed = first_text(artifact.get("version"))

        issue_name = first_text(vuln.get("title")) or " — ".join(
            filter(None, ("Vulnerable package", identifier, component))
        )

        root_cause = (
            f"Grype matched {component or 'an installed package'} "
            f"version {installed or 'not reported'} "
            f"with vulnerability {identifier or 'not identified'}."
        )

        security_impact = description or (
            "The affected package may expose the application or container "
            "to a known vulnerability. Review the advisory for details."
        )
        remediation = (
            f"Verify the vulnerability match for {component or 'the affected package'}. "
            f"Upgrade to a compatible reported fixed version: {', '.join(versions)}. "
            "Update the dependency or container base image as applicable, "
            "rebuild, test and rescan."
            if versions else
            f"Review the advisory for {identifier or 'the reported vulnerability'} "
            f"affecting {component or 'the installed package'}. "
            "If no patch is available, evaluate a supported replacement "
            "or approved mitigation."
        )
        metadata = artifact.get("metadata") or {}
        group = first_text(metadata.get("pomGroupID"))
        artifact_id = first_text(metadata.get("pomArtifactID"), component)

        locations = list(dict.fromkeys(
            path for item in artifact.get("locations") or []
            for path in (item.get("path"), item.get("accessPath")) if first_text(path)
        ))
        virtual = first_text(metadata.get("virtualPath"))
        _, separator, embedded_identity = (virtual or "").partition(".jar:")
        shaded = bool(separator and embedded_identity == f"{group}:{artifact_id}")
        if virtual and virtual not in locations:
            locations.append(virtual)

        coordinate = f"{group}:{artifact_id}" if group and artifact_id else None
        advisory_fixes = grype_advisory_fixes(row, coordinate, installed)
        issue = new_issue("grype", issue_name=issue_name,
                        root_cause=root_cause,
                        security_impact=security_impact,
                        vulnerability_category="Package vulnerability", severity=severity,
                        issue_description=first_text(vuln.get("description")), recommended_remediation=remediation,
                        rule_id=identifier, cwe_id=identifiers(CWE, vuln.get("cwes")) or None,
                        cve_id=identifiers(CVE, [identifier, *(entry.get("id") for entry in row.get("relatedVulnerabilities") or [])]) or None,
                        affected_dependency=component, installed_version=first_text(artifact.get("version")),
                        maven_coordinate=(
                            f"{group}:{artifact_id}:{installed}"
                            if artifact.get("type") == "java-archive"
                            and group and artifact_id and installed else None
                        ),
                        fixed_version=versions or None, reference_links=references(vuln.get("urls"), vuln.get("dataSource")))

        if advisory_fixes:
            issue["advisory_fixed_versions"] = advisory_fixes
        if terminal:
            issue["_terminal"] = {
                "package": first_text(artifact.get("purl")),
                "reviewEvidence": dependency_review_evidence(sorted(
                    (digest["algorithm"], digest["value"])
                    for digest in (artifact.get("metadata") or {}).get("archiveDigests") or []
                    if isinstance(digest, dict) and digest.get("algorithm") and digest.get("value")
                ), vuln),
                "locations": locations,
                "shaded": shaded,
                "artifactName": PurePosixPath(locations[0].replace(chr(92), "/")).name if len(locations) == 1 else None,
                "title": first_text(vuln.get("title")),
                "fix_state": first_text((vuln.get("fix") or {}).get("state")),
                "aliases": advisory_ids(identifier, [
                    entry.get("id") for entry in row.get("relatedVulnerabilities") or []
                ]),
            }
        yield issue


CHECKOV_GUIDANCE = {
    "CKV_AWS_24": (
        "Unrestricted public SSH access",
        "Inbound SSH access is allowed from any IPv4 address.",
        "Exposes the resource to unauthorized SSH connection attempts.",
        "Restrict inbound port 22 to approved IP addresses or trusted networks."
    ),
    "CKV_AWS_25": (
        "Unrestricted public RDP access",
        "Inbound RDP access is allowed from any IPv4 address.",
        "Exposes remote desktop services to unauthorized connection attempts.",
        "Restrict inbound port 3389 to approved IP addresses or trusted networks."
    ),
    "CKV_AWS_53": (
        "S3 public ACL protection disabled",
        "The bucket does not block public access control lists.",
        "Public ACLs may expose sensitive stored data.",
        "Enable block_public_acls in the S3 public access block configuration."
    ),
    "CKV_AWS_23": (
        "Missing security group rule description",
        "A security group or rule has no required description.",
        "Makes network access rules harder to review and maintain.",
        "Add meaningful descriptions explaining the purpose of each applicable rule."
    ),
}


def checkov_issues(report, project):
    for scan in list_of(report):
        for row in scan["results"].get("failed_checks") or []:
            lines = list_of(row.get("file_line_range"))
            rule = row.get("check_id")
            guidance = CHECKOV_GUIDANCE.get(rule)
            path = row.get("file_abs_path") or row.get("repo_file_path") or row.get("file_path")
            source = (location(row.get("file_abs_path"), project)
                      or location(row.get("repo_file_path"), project, repository_rooted=True)
                      or location(row.get("file_path"), project))
            yield new_issue("checkov", issue_name=(guidance[0] if guidance else first_text(row.get("check_name")) or rule_title(rule) or "Infrastructure check failed"),
                            root_cause=guidance[1] if guidance else None,
                            security_impact=guidance[2] if guidance else None,
                            vulnerability_category=first_text(row.get("bc_category"), scan.get("check_type"))
                            or "Infrastructure misconfiguration",
                            severity=row.get("severity"), source_file=source,
                            start_line=line(lines[0]) if lines else None,
                            end_line=line(lines[-1]) if len(lines) > 1 else None,
                            issue_description=first_text(row.get("description"), row.get("short_description"), row.get("check_name")),
                            recommended_remediation=(guidance[3] if guidance else None) or first_text(row.get("remediation"))
                            or (f"Update the affected resource to meet this control: {row['check_name']}."
                                if row.get("check_name") else
                                "Update the affected infrastructure resource using the check guidance and rerun Checkov."),
                            rule_id=rule, reference_links=references(row.get("guideline")),
                            _terminal={**native_source_evidence(path or row.get("file_path"),
                                                                lines[0] if lines else None,
                                                                lines[-1] if len(lines) > 1 else None),
                                       "resource": first_text(row.get("resource"))})


NORMALIZE = {
    "gitleaks": gitleaks_issues, "semgrep": semgrep_issues, "dependency-check": dependency_issues,
    "grype": grype_issues, "checkov": checkov_issues,
}

# Terminal presentation uses separate evidence so the published JSON stays unchanged.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def advisory_ids(primary, related=()):
    identifier = first_text(primary)
    if not identifier or not (CVE.fullmatch(identifier) or GHSA.fullmatch(identifier)):
        return []
    primary_id = identifier.upper()
    other_pattern = GHSA if primary_id.startswith("CVE-") else CVE
    aliases = {value.upper() for value in related if isinstance(value, str) and other_pattern.fullmatch(value)}
    if primary_id.startswith("CVE-") and len(aliases) > 1:
        return [primary_id]
    return [primary_id, *sorted(aliases)]


def terminal_package(issue, purl):
    version = issue["installed_version"]
    if not purl or not version or re.search(r"%(?![a-fA-F0-9]{2})", purl):
        return None
    match = re.fullmatch(r"pkg:([a-zA-Z][a-zA-Z0-9.+-]*)/([^@?#]+)@([^?#]+)(?:\?([^#]+))?", purl)
    if not match:
        return None
    ecosystem, path, encoded_version, qualifiers = match.groups()
    ecosystem = ecosystem.lower()
    segments = tuple(unquote(segment) for segment in path.split("/"))
    if (any(not segment or segment in {".", ".."} or "/" in segment or "\ufffd" in segment
            for segment in segments) or unquote(encoded_version) != version):
        return None
    values = {}
    for qualifier in qualifiers.split("&") if qualifiers else ():
        key, separator, value = qualifier.partition("=")
        key = key.lower()
        decoded = unquote(value)
        if not separator or not re.fullmatch(r"[a-z][a-z0-9._-]*", key) or not decoded or key in values:
            return None
        values[key] = decoded
    if ecosystem == "maven":
        if len(segments) != 2 or any(":" in segment for segment in segments):
            return None
        if values.get("type") == "jar":
            del values["type"]
        return "maven", ":".join(segments), version, tuple(f"{k}={v}" for k, v in sorted(values.items()))
    if ecosystem in {"npm", "pypi", "nuget"}:
        segments = tuple(segment.lower() for segment in segments)
    if ecosystem == "pypi":
        segments = tuple(re.sub(r"[-_.]+", "-", segment) for segment in segments)
    identity = f"pkg:{ecosystem}/" + "/".join(quote(segment, safe="") for segment in segments)
    suffix = "&".join(f"{key}={quote(value, safe='')}" for key, value in sorted(values.items()))
    return "package", f"{identity}@{quote(version, safe='')}" + (f"?{suffix}" if suffix else ""), version, ()


def terminal_severity(issue):
    value = issue["severity"]
    if issue["scanner_name"] == "Semgrep":
        value = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(value, value)
    return value if value in SEVERITIES else "UNKNOWN"


def terminal_groups(issues, metadata):
    packages = defaultdict(list)
    sources = defaultdict(list)
    for index, (issue, evidence) in enumerate(zip(issues, metadata)):
        if issue["scanner_name"] in {NAMES["dependency-check"], NAMES["grype"]}:
            package = terminal_package(issue, evidence.get("package"))
            if not package:
                package = ("reported", issue["affected_dependency"] or "Unknown package",
                           issue["installed_version"], issue.get("scan_target"), issue["scanner_name"])
            packages[package].append((issue, evidence.get("aliases", ())))
        else:
            path = issue["relative_file_path"] or issue["source_file"]
            rule = issue["rule_id"] or issue["issue_name"]
            start, end = issue["start_line"], issue["end_line"]
            location_key = (path, start, end or start) if path and rule and start else index
            sources[issue["scanner_name"], rule, location_key].append(issue)

    groups = [(None, [(rows, set())]) for rows in sources.values()]
    for package, rows in packages.items():
        # Accept a GHSA-to-CVE edge only when all structured evidence for that
        # package version agrees. Shared CVEs can link multiple GHSAs.
        cves_by_ghsa = defaultdict(set)
        for _, aliases in rows:
            if aliases and aliases[0].startswith("GHSA-"):
                cves_by_ghsa[aliases[0]].update(aliases[1:])
            elif len(aliases) == 2:
                cves_by_ghsa[aliases[1]].add(aliases[0])
        clusters = {}
        for index, (issue, aliases) in enumerate(rows):
            primary = aliases[0] if aliases else None
            key = primary if primary and package[0] != "reported" else index
            if isinstance(key, str) and len(cves_by_ghsa.get(key, ())) == 1:
                key = next(iter(cves_by_ghsa[key]))
            evidence, ids = clusters.setdefault(key, ([], set()))
            evidence.append(issue)
            if primary:
                ids.add(primary)
            if isinstance(key, str):
                ids.add(key)
        groups.append((package, list(clusters.values())))

    def rank(finding):
        return min(SEVERITIES.index(terminal_severity(issue)) for issue in finding[0])

    for _, findings in groups:
        findings.sort(key=rank)
    groups.sort(key=lambda group: rank(group[1][0]))
    counts = Counter(SEVERITIES[rank(finding)] for _, findings in groups for finding in findings)
    return groups, counts


def source_label(path, start=None, end=None):
    if not start:
        return path
    return f"{path}:{start}-{end}" if end and end != start else f"{path}:{start}"


def project_source(path, project):
    if not path:
        return None
    path = Path(path)
    if not path.is_absolute():
        path = project / path
    try:
        resolved = path.resolve()
        relative = resolved.relative_to(project.resolve())
        generated = {".git", ".gradle", ".m2", ".cache", ".accidion", "target", "build", "reports"}
        return relative.as_posix() if resolved.is_file() and not generated.intersection(relative.parts[:-1]) else None
    except (OSError, ValueError):
        return None


SCANNER_SECTIONS = (
    ("gitleaks", "Secret Scanning"), ("semgrep", "Code Security"),
    ("dependency-check", "Dependency Security"), ("syft", "Software Inventory"),
    ("grype", "Package Vulnerability Scanning"), ("checkov", "Infrastructure Security"),
)

TECHNOLOGIES = {
    ".java": "Java", ".kt": "Kotlin", ".sql": "SQL", ".tf": "Terraform", ".tf.json": "Terraform",
    ".gradle": "Gradle", ".gradle.kts": "Gradle", ".bicep": "Bicep", ".py": "Python",
    ".yaml": "YAML", ".yml": "YAML", ".json": "JSON", ".xml": "XML", ".env": "Environment configuration",
    ".properties": "Properties", ".sh": "Shell",
}


def technology(path):
    name = PurePosixPath(path or "").name.lower()
    if name == "pom.xml":
        return "Maven"
    if name in {"libs.versions.toml", "gradle.lockfile"}:
        return "Gradle"
    if name.startswith("dockerfile") or name.endswith(".dockerfile"):
        return "Docker"
    return next((value for suffix, value in TECHNOLOGIES.items() if name.endswith(suffix)), None)


def terminal_locations(rows):
    return list(dict.fromkeys(
        (row["relative_file_path"] or row["source_file"], row["start_line"], row["end_line"])
        for row in rows if row["relative_file_path"] or row["source_file"]
    ))


def brief(value, limit=200):
    text = " ".join(value.split())
    return text if len(text) <= limit else text[:limit - 3].rsplit(" ", 1)[0] + "..."


S3_PUBLIC_ACCESS_FLAGS = {
    "CKV_AWS_53": "block_public_acls",
    "CKV_AWS_54": "block_public_policy",
    "CKV_AWS_55": "ignore_public_acls",
    "CKV_AWS_56": "restrict_public_buckets",
}

S3_TERRAFORM_GUIDANCE = {
    "CKV2_AWS_6": (
        "The bucket has no explicit public access block in this configuration.",
        "A future ACL or bucket policy could expose objects outside the intended accounts.",
        ("Attach aws_s3_bucket_public_access_block to this bucket.",
         "Set block_public_acls, ignore_public_acls, block_public_policy, and restrict_public_buckets to true."),
    ),
    "CKV_AWS_18": (
        "The bucket has no server access logging configuration.",
        "It may be harder to investigate suspicious requests and trace access.",
        ("Add aws_s3_bucket_logging with a dedicated log destination and prefix.",
         "Allow S3 log delivery to write to the destination. Verify logs arrive after a test request."),
    ),
    "CKV_AWS_19": (
        "The scan found no explicit encryption-at-rest configuration.",
        "New objects may use a key different from the one required by your data policy.",
        ("Attach aws_s3_bucket_server_side_encryption_configuration and set the encryption algorithm required by policy.",
         "Upload a test object and verify its encryption settings. Review existing objects separately."),
    ),
    "CKV_AWS_145": (
        "The configuration does not select KMS encryption by default.",
        "Objects may be written without the required KMS key policy and key-use audit controls.",
        ('Set sse_algorithm = "aws:kms" in aws_s3_bucket_server_side_encryption_configuration.',
         "Select an approved KMS key, grant necessary access, and verify a test upload uses it."),
    ),
    "CKV_AWS_21": (
        "Bucket versioning is not enabled in the configuration.",
        "Accidental deletes or overwrites may leave no earlier version to restore.",
        ('Attach aws_s3_bucket_versioning with status = "Enabled".',
         "Upload two versions of a test object and confirm the earlier version can be restored."),
    ),
    "CKV2_AWS_61": (
        "The bucket has no lifecycle configuration.",
        "Objects and old versions can outlast intended retention, or be managed inconsistently.",
        ("Add aws_s3_bucket_lifecycle_configuration with rules limited to the intended object prefixes or tags.",
         "Review transition and expiration times against retention requirements before enabling the rules."),
    ),
    "CKV_AWS_300": (
        "The lifecycle configuration does not expire incomplete multipart uploads.",
        "Abandoned upload parts can accumulate and consume storage.",
        ("Add abort_incomplete_multipart_upload to the applicable lifecycle rule.",
         "Set days_after_initiation to a value that permits legitimate long uploads."),
    ),
    "CKV_AWS_144": (
        "The configuration has no cross-region replication rule.",
        "A regional disruption may leave the workload without an up-to-date copy in another region.",
        ("Enable versioning on both buckets and configure aws_s3_bucket_replication_configuration for an approved destination region.",
         "Scope the replication IAM role and key access to the required objects. Upload a test object and verify delivery."),
    ),
    "CKV2_AWS_62": (
        "The bucket has no event notification configuration.",
        "Workflows that depend on object events may miss uploads or deletes.",
        ("Add aws_s3_bucket_notification for the required events and an approved Lambda, SQS, SNS, or EventBridge destination.",
         "Grant delivery permissions and verify that a test object event reaches the intended consumer."),
    ),
}


def infrastructure_guidance(issue, tech):
    rule = issue["rule_id"]
    if rule in {"CKV_DOCKER_3", "CKV_DOCKER_8"}:
        return ("The Dockerfile does not declare a non-root runtime user.",
                "A compromised process running as root has more privileges inside the container.",
                ("Create or select an unprivileged user in the final stage and grant access to required paths.",
                 "Set USER to that account before the application starts."),
                "Rebuild and confirm the running process has a nonzero UID, then rescan.")
    if rule == "CKV_DOCKER_2":
        return ("The final Dockerfile stage does not declare an active health check.",
                "A process can remain running while the service has stopped responding.",
                ("Add a HEALTHCHECK in the final stage using a command the image actually contains.",
                 "Probe service readiness and set timeouts and retries that allow for normal startup."),
                "Run the rebuilt image, confirm a healthy status, and test that a failed probe is reported.")
    if rule == "CKV2_AWS_5":
        return ("Checkov did not find a resource attached to this security group.",
                "An unused group can leave stale rules that expose a workload if the group is reused.",
                ("Check the plan and AWS console for existing attachments, including workloads managed outside this Terraform stack.",
                 "Remove the group from configuration if it is unused. If required, reference its ID in the intended resource's security group setting and limit its rules to that workload."),
                "Check the plan for unintended detachments or deletions. If retained, verify the intended attachment and rerun Checkov.")
    if rule == "CKV_AWS_382":
        return ("The security group permits unrestricted outbound traffic.",
                "A compromised workload could contact arbitrary external destinations.",
                ("Identify the outbound destinations and ports the workload requires.",
                 "Replace the unrestricted egress rule with rules limited to those destinations and ports."),
                "Review the planned rule changes, test required outbound connections, and rescan.")
    if tech == "Terraform":
        validate = "Review the affected resource changes in the plan and rescan."
        if flag := S3_PUBLIC_ACCESS_FLAGS.get(rule):
            return (f"The bucket public access configuration does not enable {flag}.",
                    "ACLs or bucket policies can grant access outside the intended accounts.",
                    (f"Set {flag} = true in aws_s3_bucket_public_access_block for this bucket.",
                     "Verify that required application principals retain their intended access."), validate)
        if rule in {"CKV_AWS_20", "CKV_AWS_57"}:
            access = "read" if rule == "CKV_AWS_20" else "write"
            return (f"The bucket ACL grants overly broad {access} access.",
                    f"Unintended principals may gain {access} access to objects.",
                    ("Remove the broad ACL grant from the bucket or aws_s3_bucket_acl configuration.",
                     "Grant access only to the required principals through the bucket policy."), validate)
        if guidance := S3_TERRAFORM_GUIDANCE.get(rule):
            return (*guidance, validate)
    guidance = CHECKOV_GUIDANCE.get(rule)
    if guidance:
        validate = ("Review the plan for the affected resource before rescanning." if tech == "Terraform"
                    else "Validate the configuration and rescan.")
        steps = (guidance[3],)
        if tech == "Terraform" and rule in {"CKV_AWS_24", "CKV_AWS_25"}:
            steps = (guidance[3], "Replace wildcard CIDRs in the affected ingress block with the approved CIDRs.")
        if tech == "Terraform" and rule == "CKV_AWS_23":
            steps = ("Add a description to the flagged security group or rule in the Terraform resource.",
                     "Record the rule's purpose and the traffic it is intended to allow.")
        return guidance[1], guidance[2], steps, validate
    validate = {"Terraform": "Review the plan for the affected resource, then rescan.",
                "Docker": "Rebuild the image, test its runtime behavior, and rescan."}
    return (issue["root_cause"] or issue["issue_description"] or "The rule failed for the reported resource.",
            issue["security_impact"] or "The report does not describe the consequence of this policy failure.",
            (issue["recommended_remediation"] or f"Identify the resource setting that fails {rule or 'the reported check'}.",),
            validate.get(tech, "Validate the affected resource with its platform tooling and rescan."))


def source_remediation(issue):
    scanner = issue["scanner_name"]
    path = issue["relative_file_path"] or issue["source_file"]
    tech = technology(path)
    title = issue["issue_name"]
    if scanner == "Gitleaks":
        guidance = GITLEAKS_GUIDANCE.get(issue["rule_id"])
        fixture = set(re.split(r"[/_.-]", (path or "").lower())) & {"test", "tests", "fixture", "fixtures", "example", "sample", "mock"}
        assessment = ("Possible test credential based on the path. Validity is unverified." if fixture
                      else "Potential credential. Validity is unverified.")
        return (guidance[0] if guidance else "Potential credential exposure",
                assessment, "If valid, the exposed credential could grant unauthorized access.",
                ("Ask the credential owner to confirm whether it is active. Revoke or rotate it if active or uncertain.",
                 "Remove it from source. Load active credentials from an approved secret store, or use a confirmed inert fixture."),
                "Check revocation if applicable, test with the replacement, and rescan.")
    if scanner == "Semgrep":
        cwes = issue["cwe_id"] or []
        guidance = next((SEMGREP_GUIDANCE[cwe] for cwe in cwes if cwe in SEMGREP_GUIDANCE), None)
        if "CWE-89" in cwes or issue["rule_id"] in {"java-sql-injection", "insecure-dynamic-sql"}:
            risk = "If untrusted input changes the executed query, it could read or modify database records."
            if tech == "SQL":
                steps = ("Replace dynamic SQL with a static query where possible.",
                         "For SQL Server, bind values with sp_executesql. If identifiers must vary, restrict them to an allowlist.")
            elif tech == "Java":
                steps = ("Trace the constructed query to its execution point.",
                         "Use JDBC PreparedStatement placeholders and bind input values separately from the SQL.")
            else:
                steps = ("Trace input to the query execution point.",
                         "Separate statement text from data using the database interface's parameter binding.")
            return title, issue["root_cause"] or "Input may become part of the SQL statement.", risk, steps, (
                "Test that inputs containing SQL syntax are treated as data, then rescan.")
        return (title, issue["root_cause"] or issue["issue_description"] or "The scanner matched the reported rule.",
                guidance[2] if guidance else issue["security_impact"] or "The rule match does not establish a specific impact.",
                (guidance[3] if guidance else issue["recommended_remediation"],),
                "Add a regression test for the flagged behavior and rescan.")
    return (title, *infrastructure_guidance(issue, tech))


def dependency_remediation(package, rows, project):
    kind, component, version, variant = package[:4]
    if kind == "package":
        identity = component.rpartition("@")[0] or component
        component = f"{rows[0]['affected_dependency'] or identity} ({identity})"
    elif kind == "maven" and variant:
        component = f"{component} ({', '.join(variant)})"

    container = any(row.get("scan_target") == "container" for row in rows)
    project_dependency = any(row.get("scan_target") != "container" for row in rows)
    context = list(dict.fromkeys(
        ("Direct" if len(path["chain"]) == 2 else "Transitive", *path["chain"][1], path["declaration"])
        for row in rows for path in row.get("dependency_paths", ())
    )) if kind == "maven" and project_dependency else ()
    locations = []
    for _, _, _, source in context:
        if not source:
            continue
        path, separator, lines = source.rpartition(":")
        start, _, end = lines.partition("-")
        locations.append((path, int(start), int(end or start)) if separator and start.isdigit()
                         and (not end or end.isdigit()) else (source, None, None))
    locations.extend(terminal_locations([row for row in rows if row["scanner_name"] == "Semgrep"]))
    if not context:
        locations.extend((path, row["start_line"], row["end_line"])
                         for row in rows if (path := project_source(row["source_file"], project))
                         and technology(path) in {"Maven", "Gradle"})
    tools = {technology(path) for path, _, _ in locations}
    paths = {relation for relation, *_ in context}
    parents = [f"{parent}:{parent_version}" if parent_version else parent
               for relation, parent, parent_version, _ in context if relation == "Transitive"]
    steps = ["Use the advisory IDs and links in --details to check affected versions and choose a compatible release."]
    if "Direct" in paths or project_dependency and not paths:
        if "Maven" in tools:
            steps.append("For a direct Maven dependency, update the version, property, or imported BOM that controls it.")
        if "Gradle" in tools:
            steps.append("For a direct Gradle dependency, update its declaration or version catalog and refresh dependency locks if used.")
    packaged = any(row.get("packaged_dependency") for row in rows)
    if "Transitive" in paths and not packaged:
        steps.append("Upgrade the listed direct dependency so it resolves the affected library to the selected release.")
    if project_dependency and not paths:
        steps.append("Use the build's dependency tree to locate the dependency and identify whether to update it or its parent.")
    if packaged:
        steps.append("Upgrade or replace the containing JAR. A direct override of the bundled library does not replace bytes inside the archive. Inspect the rebuilt JAR and rerun the scan.")
    if container:
        steps.append("Update the package in the Dockerfile or select a rebuilt base image with the corrected package.")
    verify = "Confirm the resolved version against each advisory, then rebuild, test, and rescan."
    if container:
        verify += " Check the rebuilt image with Grype."
    return (component, list(dict.fromkeys(locations)),
            " / ".join(sorted(paths)) or ("Container package" if container and not project_dependency else "Unresolved"),
            list(dict.fromkeys(parents)), version, steps, verify)


def verification_commands(project, locations, package, rule, *, gradle_configuration="runtimeClasspath"):
    checks = {}
    if gradle_configuration not in {"compileClasspath", "runtimeClasspath"}:
        gradle_configuration = "runtimeClasspath"
    for source, _, _ in locations:
        path = Path(source)
        if path.is_absolute() or ".." in path.parts:
            continue
        folder = path.parent
        tech = technology(source)
        if tech == "Terraform":
            checks[folder.as_posix(), "terraform validate"] = None
            plan_dir = folder.as_posix()
            if plan_dir != ".":
                plan_dir += " if standalone, otherwise run from its Terraform calling root"
            checks[plan_dir, "terraform plan"] = None
        elif package and tech == "Maven":
            coordinate = package[1]
            if re.fullmatch(r"[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+", coordinate):
                checks[folder.as_posix(), f"mvn dependency:tree -Dincludes={coordinate}"] = None
        elif package and tech == "Gradle":
            artifact = package[1].rsplit(":", 1)[-1]
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", artifact):
                continue
            launcher = "gradle"
            wrapper = "gradlew.bat" if os.name == "nt" else "gradlew"
            for distance, directory in enumerate((folder, *folder.parents)):
                if (project / directory / wrapper).is_file():
                    launcher = "../" * distance + wrapper if distance else f"./{wrapper}"
                    break
            checks[folder.as_posix(), f"{launcher} dependencyInsight --dependency {artifact} "
                   f"--configuration {gradle_configuration}"] = None
        elif tech == "Docker":
            command = {
                "CKV_DOCKER_2": "docker inspect --format '{{.State.Health.Status}}' <container>",
                "CKV_DOCKER_3": "docker exec <container> id -u",
                "CKV_DOCKER_8": "docker exec <container> id -u",
            }.get(rule)
            if command:
                checks[folder.as_posix(), command] = None
    if package and not checks and package[0] in {"maven", "reported"}:
        coordinate = package[1]
        exact = package[0] == "maven" and re.fullmatch(r"[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+", coordinate)
        wrapper = "mvnw.cmd" if os.name == "nt" else "mvnw"
        if (project / "pom.xml").is_file():
            launcher = f"./{wrapper}" if (project / wrapper).is_file() else "mvn"
            include = f" -Dincludes={coordinate}" if exact else ""
            checks[".", f"{launcher} dependency:tree{include}"] = None
        if any((project / name).is_file() for name in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")):
            wrapper = "gradlew.bat" if os.name == "nt" else "gradlew"
            launcher = f"./{wrapper}" if (project / wrapper).is_file() else "gradle"
            task = f"dependencyInsight --dependency {coordinate}" if exact else "dependencies"
            checks[".", f"{launcher} {task} --configuration runtimeClasspath"] = None
    return checks


def dependency_title(component, rows, metadata):
    titles = {title for row in rows if (title := first_text(
        metadata[id(row)].get("title"), row["issue_name"] if row["scanner_name"] == "Semgrep" else None
    )) and len(title) <= 115}
    if len(titles) == 1:
        return next(iter(titles))
    return f"Vulnerable package: {component}"


def dependency_fix_evidence(findings, metadata):
    versions = set()
    availability = Counter()
    for evidence, _ in findings:
        candidates = {version for row in evidence for version in list_of(row["fixed_version"]) if first_text(version)}
        versions.update(candidates)
        states = {metadata[id(row)].get("fix_state") for row in evidence}
        reported_fix = bool(candidates) or "fixed" in states
        unavailable = "not-fixed" in states or "wont-fix" in states
        if reported_fix and unavailable:
            label = "conflicting reports"
        elif reported_fix:
            label = "fix reported"
        elif "wont-fix" in states:
            label = "marked won't fix"
        elif unavailable:
            label = "reported unfixed"
        else:
            label = "availability unknown"
        availability[label] += 1
    return sorted(versions), ", ".join(f"{count} {label}" for label, count in availability.items())


def dependency_risks(findings):
    risks = []
    for evidence, _ in findings:
        known = {cwe for row in evidence for cwe in row["cwe_id"] or []}
        impacts = [SEMGREP_GUIDANCE[cwe][2] for cwe in sorted(known) if cwe in SEMGREP_GUIDANCE]
        if impacts:
            risks.extend(f"If the affected code is reachable: {impact[0].lower()}{impact[1:]}" for impact in impacts)
            continue
        for row in evidence:
            description = row["issue_description"] or ""
            sentences = re.split(r"(?<=[!?])\s+|(?<=\.)\s+(?=[A-Z])", " ".join(description.split()))
            impact = next((text for text in sentences if len(text) <= 140 and re.search(
                r"\b(?:attackers?|allows?|exposes?|bypass|denial of service|disclos\w*|execut\w*|escalat\w*)\b",
                text, re.IGNORECASE)), None)
            if impact:
                risks.append(impact)
                break
    risks = list(dict.fromkeys(risks))
    if len(risks) > 2:
        return [*risks[:2], "See --details for the remaining advisory evidence."]
    return risks or ["The report provides no concise impact statement. See --details for the advisory evidence."]


def terminal_evidence(findings, emit, metadata):
    for evidence, aliases in findings:
        if aliases:
            emit(f"  Advisory: {', '.join(sorted(aliases))}")
        for issue in sorted(evidence, key=lambda row: row["issue_number"] or 0):
            if review := metadata[id(issue)].get("review"):
                emit(f"    Finding review: {review}")
            target = f" / {issue['scan_target']}" if issue.get("scan_target") else ""
            emit(f"    Report finding #{issue['issue_number']} | {issue['scanner_name']}{target} | "
                 f"{issue['severity']} | {issue['rule_id'] or 'rule unavailable'}")
            path = issue["relative_file_path"] or issue["source_file"] or issue["affected_filename"]
            if path:
                emit(f"      Source file: {path}")
                if issue["start_line"]:
                    emit(f"      Line number(s): {source_label('', issue['start_line'], issue['end_line'])[1:]}")
            if reason := issue["evidence_limitations"].get("dependency_path"):
                emit(f"      Dependency path: {reason}")
            if native := metadata[id(issue)].get("sourceLocation"):
                if native[0] and not path:
                    emit(f"      Scanner location: {source_label(*native)}")
            for path in metadata[id(issue)].get("locations", ()):
                if path:
                    emit(f"      Scanner location: {path}")
            for chain in issue["dependency_chains"] or []:
                emit(f"      Dependency chain: {chain}")
            extra_ids = sorted(set(issue["cve_id"] or []) - aliases - {issue["rule_id"]})
            if extra_ids:
                emit(f"      Related advisories: {', '.join(extra_ids)}")
            if versions := issue.get("advisory_fixed_versions"):
                emit(f"      Advisory-backed fixed versions: {', '.join(versions)}")
            if issue["fixed_version"]:
                emit(f"      Reported fixed versions: {', '.join(list_of(issue['fixed_version']))}")
            if state := metadata[id(issue)].get("fix_state"):
                emit(f"      Reported fix state: {state}")
            for field in ("issue_description", "root_cause", "security_impact", "recommended_remediation"):
                if issue[field]:
                    emit(f"      {issue[field]}")
            for link in issue["reference_links"] or []:
                emit(f"      {link}")


ISSUE_LABEL_WIDTH = 19


def terminal_field(emit, label, value):
    emit(f"  {label:<{ISSUE_LABEL_WIDTH}} {value}")


def terminal_inventory(report, emit):
    if not isinstance(report, dict) or report.get("bomFormat") != "CycloneDX":
        return
    components = [row for row in list_of(report.get("components")) if isinstance(row, dict)]
    terminal_field(emit, "Format", report.get("bomFormat") or "Unavailable")
    terminal_field(emit, "Components", len(components))
    counts = Counter(
        (first_text(row.get("type")) or "Unspecified",
         row["purl"][4:].split("/", 1)[0] if str(row.get("purl")).startswith("pkg:") else "Unspecified")
        for row in components
    )
    if counts:
        kind_width = max(len("Type"), *(len(kind) for kind, _ in counts))
        ecosystem_width = max(len("Ecosystem"), *(len(ecosystem) for _, ecosystem in counts))
        emit(f"  {'Type':<{kind_width}}  {'Ecosystem':<{ecosystem_width}}  Components")
        emit(f"  {'-' * kind_width}  {'-' * ecosystem_width}  ----------")
        for (kind, ecosystem), count in sorted(counts.items()):
            emit(f"  {kind:<{kind_width}}  {ecosystem:<{ecosystem_width}}  {count:>10}")
    examples = [f"{row['name']} {row.get('version') or ''}".strip() for row in components
                if isinstance(row.get("name"), str)]
    if examples:
        terminal_field(emit, "Component examples", ", ".join(examples[:3]))


def terminal_issue(number, scanner, package, findings, project, emit, details, metadata):
    rows = [issue for evidence, _ in findings for issue in evidence]
    primary = rows[0]
    if package:
        component, locations, dependency_type, parents, version, steps, verification = (
            dependency_remediation(package, rows, project)
        )
        title = dependency_title(component, rows, metadata)
        risks = dependency_risks(findings)
        problem = "This scanner matched the installed version against one or more vulnerability records."
    else:
        title, problem, risk, steps, verification = source_remediation(primary)
        risks = [risk]
        locations = terminal_locations(rows)

    severity = min((terminal_severity(issue) for issue in rows), key=SEVERITIES.index)
    original = sorted({f"{row['scanner_name']} {row['severity']}" for row in rows
                       if row["severity"] != severity})
    aliases = {alias for _, ids in findings for alias in ids}
    aliases.update(alias for row in rows for alias in row["cve_id"] or [])
    identifiers = sorted(aliases) or sorted({row["rule_id"] for row in rows if row["rule_id"]})
    emit(f"\nReview group {number}")
    terminal_field(emit, "Issue name", title)
    terminal_field(emit, "Scanner", scanner)
    terminal_field(emit, "Severity", severity)
    if original:
        terminal_field(emit, "Reported severity", ", ".join(original))
    by_file = defaultdict(list)
    for path, start, end in locations:
        by_file[path].append(source_label("", start, end).removeprefix(":") or "Unavailable")
    for path, lines in (by_file or {"Unavailable": ["Unavailable"]}).items():
        terminal_field(emit, "Source file", path)
        terminal_field(emit, "Line number(s)", ", ".join(dict.fromkeys(lines)))
    technologies = sorted({tech for path in by_file if (tech := technology(path))})
    if any(row.get("scan_target") == "container" for row in rows) and "Docker" not in technologies:
        technologies.append("Container image")
    terminal_field(emit, "Technology", ", ".join(technologies) or
                   ("Java package" if package and package[0] == "maven" else "Unavailable"))
    if identifiers:
        label = "Advisory ID" if aliases else "Rule ID"
        remaining = f" (+{len(identifiers) - 1} in --details)" if len(identifiers) > 1 else ""
        terminal_field(emit, label, identifiers[0] + remaining)
    else:
        terminal_field(emit, "Rule ID / CVE", "Unavailable")
    if package:
        terminal_field(emit, "Dependency", component)
        terminal_field(emit, "Installed version", version or "Unavailable")
        versions, availability = dependency_fix_evidence(findings, metadata)
        reported = ", ".join(versions[:5]) or "Not reported"
        if len(versions) > 5:
            reported += f" (+{len(versions) - 5} in --details)"
        terminal_field(emit, "Reported fixes", reported)
        terminal_field(emit, "Advisory fix status", availability)
        terminal_field(emit, "Dependency type", dependency_type)
        if parents:
            terminal_field(emit, "Direct parent(s)", ", ".join(parents))
    terminal_field(emit, "Problem", brief(problem))
    for index, risk in enumerate(risks):
        terminal_field(emit, "Security risk" if index == 0 else "", brief(risk))
    for index, step in enumerate(filter(None, steps), 1):
        terminal_field(emit, "How to fix" if index == 1 else "", f"{index}. {brief(step)}")
    terminal_field(emit, "Verification", verification)
    for directory, command in verification_commands(project, locations, package, primary["rule_id"]):
        terminal_field(emit, "Working directory", directory if directory != "." else ". (project directory)")
        terminal_field(emit, "Command", command)
    if details:
        terminal_evidence(findings, emit, metadata)


def terminal_summary(issues, metadata, project, emit, *, details=False, statuses=None, inventory=None):
    unique_groups, counts = terminal_groups(issues, metadata)
    evidence_by_issue = {id(issue): dict(row) for issue, row in zip(issues, metadata)}
    review = Counter(groups=len(unique_groups))
    for package, findings in unique_groups:
        review["dependency" if package else "source"] += len(findings)
        for rows, aliases in findings:
            if package and (package[0] == "reported" or not aliases):
                review["unverified"] += 1
            scanners = {row["scanner_name"] for row in rows}
            severities = {terminal_severity(row) for row in rows} - {"UNKNOWN"}
            conflict = len(severities) > 1
            overlap = len(scanners) > 1
            review["severity_conflicts"] += conflict
            review["overlap"] += overlap
            if overlap or conflict:
                reported = sorted({f"{row['scanner_name']} {row['severity']}" for row in rows})
                advisory = ", ".join(sorted(aliases))
                label = "Severity conflict" if conflict else "Corroborated finding"
                description = " | ".join(filter(None, (label, advisory, ", ".join(reported))))
                for row in rows:
                    evidence_by_issue[id(row)]["review"] = description
    by_scanner = defaultdict(list)
    for issue, evidence in zip(issues, metadata):
        by_scanner[issue["scanner_name"]].append((issue, evidence))
    for key, title in SCANNER_SECTIONS:
        label = NAMES.get(key, "Syft")
        heading = f"=== {label} - {title} ==="
        emit(f"\n{heading}")
        emit("-" * len(heading))
        entry = statuses[key] if statuses is not None else None
        if entry is not None:
            duration = f"{entry.get('durationSeconds', 0):.2f}s"
            terminal_field(emit, "Execution", f"{entry['status']} | {duration}")
            if entry["report"]:
                terminal_field(emit, "JSON report", Path(entry["report"]).name)
        if key == "syft":
            terminal_inventory(inventory, emit)
            continue

        rows = by_scanner[label]
        findings, evidence = zip(*rows) if rows else ((), ())
        groups, scanner_counts = terminal_groups(findings, evidence)
        grouped = sum(scanner_counts.values())
        native = entry["nativeFindingCount"] if entry is not None else len(rows)
        terminal_field(emit, "Raw findings", native if native is not None else "Unavailable")
        if native is not None or groups:
            terminal_field(emit, "Unique findings in this scanner", grouped)
            terminal_field(emit, "Review groups in this scanner", len(groups))
        for number, (package, findings) in enumerate(groups, 1):
            terminal_issue(number, label, package, findings, project, emit, details, evidence_by_issue)
    return counts, review
ACCIDION_8e6218555a58cb2141b231436c0cb3d1beea0896bcb899eeaff976887c38e0ba
  command cat > "$1/python-bootstrap.sh" <<'ACCIDION_044e7a0c6ae1ea7f7a198755873d091bacaa5447b3445b42c35c011cfccc25f2'
#!/usr/bin/env bash

bootstrap_managed_python() (
  set -euo pipefail
  umask 077

  version=0.13.10
  case "$arch" in
    amd64) cpu=x86_64 ;;
    arm64) cpu=aarch64 ;;
    *) exit 1 ;;
  esac

  case "$system" in
    windows) asset="uv-${cpu}-pc-windows-msvc.zip" ;;
    macos) asset="uv-${cpu}-apple-darwin.tar.gz" ;;
    linux) asset="uv-${cpu}-unknown-linux-gnu.tar.gz" ;;
    *) exit 1 ;;
  esac

  command -v curl >/dev/null || exit 1

  tmp="$(mktemp -d)" || exit 1
  trap 'rm -rf -- "$tmp"' EXIT

  url="https://github.com/astral-sh/uv/releases/download/$version/$asset"

  curl --proto '=https' --tlsv1.2 -fsSL \
    --connect-timeout 15 --max-time 180 --retry 3 "$url" -o "$tmp/$asset" || exit 1

  curl --proto '=https' --tlsv1.2 -fsSL \
    --connect-timeout 15 --max-time 180 --retry 3 "$url.sha256" -o "$tmp/checksum" || exit 1

  expected="$(awk 'NR==1 {print $1}' "$tmp/checksum")"
  [[ $expected =~ ^[a-fA-F0-9]{64}$ ]] || exit 1

  if command -v sha256sum >/dev/null; then
    actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
  elif command -v shasum >/dev/null; then
    actual="$(shasum -a 256 "$tmp/$asset" | awk '{print $1}')"
  else
    echo "SHA-256 verification unavailable." >&2
    exit 1
  fi

  [[ $actual == "$expected" ]] || {
    echo "Python bootstrap checksum mismatch." >&2
    exit 1
  }

  mkdir -p "$tmp/extracted" || exit 1

  case "$asset" in
    *.zip)
      unzip -q "$tmp/$asset" -d "$tmp/extracted" || exit 1
      executable=uv.exe ;;
    *)
      tar -xzf "$tmp/$asset" -C "$tmp/extracted" || exit 1
      executable=uv ;;
  esac

  uv_bin="$(find "$tmp/extracted" -type f \
    -name "$executable" -print)" || exit 1
  uv_bin="${uv_bin%%$'\n'*}"

  [[ -n $uv_bin ]] || exit 1
  chmod +x "$uv_bin" || exit 1

  "$uv_bin" python install 3.12 --no-bin >&2 || exit 1
  "$uv_bin" python find --managed-python 3.12
)
ACCIDION_044e7a0c6ae1ea7f7a198755873d091bacaa5447b3445b42c35c011cfccc25f2
  command cat > "$1/.gitleaks.toml" <<'ACCIDION_f52e26d522293a8b5ce7a27e5fa7ce7ef0aa23347d1dc60c6a023392fea20503'
title = "Accidion Gitleaks Security Rules"

[extend]
useDefault = true

[allowlist]
description = "Exclude generated Accidion scanner artifacts"
paths = ['''(?i)(?:^|[\\/])(?:gitleaks-report|semgrep-report|dependency-check-report|syft-sbom|grype(?:-sbom)?-report|checkov-report|security-summary)\.json$''']

[[rules]]
id = "hardcoded-password"
description = "Hardcoded password detected"
regex = '''(?im)\bpassword\s*=\s*["']?([a-zA-Z0-9_@!#$%.-]+)(?:["']|[ \t\r]*(?:$|[;#]))'''
secretGroup = 1
tags = ["password", "credentials"]

[[rules]]
id = "hardcoded-token"
description = "Hardcoded token detected"
regex = '''(?im)\btoken\s*=\s*["']?([a-zA-Z0-9_@!#$%.-]+)(?:["']|[ \t\r]*(?:$|[;#]))'''
secretGroup = 1
tags = ["token", "credentials"]
ACCIDION_f52e26d522293a8b5ce7a27e5fa7ce7ef0aa23347d1dc60c6a023392fea20503
  command cat > "$1/semgrep.yml" <<'ACCIDION_ce97fea8f6de6ed4c6352269fab81c340075328f3fdcc08450fbd8b300259536'
rules:
  - id: java-sql-injection
    languages: [java]
    severity: ERROR
    message: SQL injection risk due to unsafe query concatenation
    metadata:
      issue_name: Potential SQL Injection from Query Concatenation
      vulnerability_class: SQL Injection
      cwe: CWE-89
      root_cause: The rule detected a string constructed by concatenating an input expression.
      security_impact: If input is attacker-controlled and reaches a SQL execution sink, it can change the query.
      recommended_remediation: Use a parameterized query with bound values and verify that the string reaches a database sink.
    pattern: |
      String $QUERY = "..." + $INPUT;

  - id: insecure-dynamic-sql
    languages: [generic]
    severity: ERROR
    message: Unsafe dynamic SQL execution
    metadata:
      issue_name: Dynamic SQL Execution
      vulnerability_class: SQL Injection
      cwe: CWE-89
      root_cause: The rule detected execution of a SQL statement stored in a variable.
      security_impact: Untrusted values concatenated into that statement can change the executed query.
      recommended_remediation: Use a static query or pass data as bound parameters to sp_executesql.
    pattern-regex: '(?i)EXEC\s*\(\s*@\w+\s*\)'
    paths:
      include:
        - "*.sql"

  - id: vulnerable-log4j
    languages: [generic]
    severity: ERROR
    message: Vulnerable Log4j 2.14.1 - CVE-2021-44228
    metadata:
      issue_name: Vulnerable Log4j Dependency
      affected_dependency: org.apache.logging.log4j:log4j-core
      installed_version: "2.14.1"
      cve: CVE-2021-44228
      recommended_remediation: Upgrade Log4j to a vendor-supported patched release and verify the resolved dependency.
    pattern-regex: '(?s)<artifactId>log4j-core</artifactId>\s*<version>2\.14\.1</version>'
    paths:
      include:
        - "pom.xml"

  - id: vulnerable-jackson
    languages: [generic]
    severity: ERROR
    message: Vulnerable Jackson Databind 2.9.8
    metadata:
      issue_name: Vulnerable Jackson Databind Dependency
      affected_dependency: com.fasterxml.jackson.core:jackson-databind
      installed_version: "2.9.8"
      recommended_remediation: Upgrade Jackson Databind to a vendor-supported patched release and verify the resolved dependency.
    pattern-regex: '(?s)<artifactId>jackson-databind</artifactId>\s*<version>2\.9\.8</version>'
    paths:
      include:
        - "pom.xml"

  - id: vulnerable-commons-collections
    languages: [generic]
    severity: ERROR
    message: Vulnerable Commons Collections 3.2.1
    metadata:
      issue_name: Vulnerable Commons Collections Dependency
      affected_dependency: commons-collections:commons-collections
      installed_version: "3.2.1"
      recommended_remediation: Upgrade Commons Collections to a vendor-supported patched release and verify the resolved dependency.
    pattern-regex: '(?s)<artifactId>commons-collections</artifactId>\s*<version>3\.2\.1</version>'
    paths:
      include:
        - "pom.xml"
ACCIDION_ce97fea8f6de6ed4c6352269fab81c340075328f3fdcc08450fbd8b300259536
  command cat > "$1/.checkov.yml" <<'ACCIDION_057cd55fff06ea502a13263196cc9e89fe11b67c7bea37ec3cd4c498ba07e224'
framework:
  - terraform
  - dockerfile
  - kubernetes
  - cloudformation
  - arm
  - bicep

output:
  - json

soft-fail: true
ACCIDION_057cd55fff06ea502a13263196cc9e89fe11b67c7bea37ec3cd4c498ba07e224
  command cat > "$1/accidion-dependencies.gradle" <<'ACCIDION_20491848f68a7af77b5c97f81ed45672f38931f966fd414c9c5dd7cac793f5d0'
// Resolve runtime and compile artifacts without editing the application's build files.
gradle.projectsEvaluated {
    def root = gradle.rootProject
    root.tasks.register("accidionCollectDependencies") {
        doLast {
            def destination = new File(root.property("accidionDependencyDirectory").toString())
            root.allprojects.eachWithIndex { project, index ->
                def configurations = project.configurations.findAll {
                    it.canBeResolved && it.name in ["runtimeClasspath", "compileClasspath"]
                }
                configurations.each { configuration ->
                    def module = org.gradle.api.artifacts.component.ModuleComponentIdentifier
                    configuration.incoming.artifacts.artifacts.eachWithIndex { resolved, artifactIndex ->
                        def artifact = resolved.file
                        def id = resolved.id.componentIdentifier
                        def folder = "$index/${configuration.name}/$artifactIndex"
                        if (module.isInstance(id)) {
                            def group = id.group.replace('.', '/')
                            folder = "gradle-modules/$folder/$group/${id.module}/${id.version}"
                        }
                        if (artifact.isFile()) {
                            project.copy {
                                from artifact
                                into new File(destination, folder)
                            }
                        }
                    }
                }
            }
        }
    }

    root.tasks.register("accidionDependencyPaths") {
        doLast {
            def destination = new File(root.property("accidionDependencyDirectory").toString())
            def output = new File(destination.parentFile.parentFile,
                                  "gradle-dependency-paths-${destination.name}.json")
            def resolved = org.gradle.api.artifacts.result.ResolvedDependencyResult
            def module = org.gradle.api.artifacts.component.ModuleComponentIdentifier
            def projectComponent = org.gradle.api.artifacts.component.ProjectComponentIdentifier
            def rows = [] as Set
            root.allprojects.eachWithIndex { project, projectIndex ->
                def source = root.projectDir.toPath().relativize(project.buildFile.toPath()).toString()
                project.configurations.findAll {
                    it.canBeResolved && it.name in ["runtimeClasspath", "compileClasspath"]
                }.each { configuration ->
                    configuration.incoming.resolutionResult.root.dependencies.findAll {
                        resolved.isInstance(it) && !it.constraint &&
                            (module.isInstance(it.selected.id) || projectComponent.isInstance(it.selected.id))
                    }.each { direct ->
                        def requested = direct.requested
                        def selector = org.gradle.api.artifacts.component.ModuleComponentSelector
                        def projectSelector = org.gradle.api.artifacts.component.ProjectComponentSelector
                        def requestedProject = projectSelector.isInstance(requested)
                        def coordinate = selector.isInstance(requested) ? "${requested.group}:${requested.module}".toString() :
                            (requestedProject ? requested.projectPath : null)
                        def pending = [[direct.selected, [[project.path, null]]]]
                        def seen = [] as Set
                        while (pending) {
                            def (node, ancestors) = pending.remove(pending.size() - 1)
                            def id = node.id
                            if (!seen.add(id)) {
                                continue
                            }
                            def chain = ancestors + [module.isInstance(id) ?
                                ["${id.group}:${id.module}".toString(), id.version] : [id.displayName, null]]
                            if (module.isInstance(id)) {
                                rows.add([chain: chain, source: source, requested: coordinate, requestedProject: requestedProject,
                                          configuration: configuration.name, projectIndex: projectIndex])
                            }
                            node.dependencies.findAll { resolved.isInstance(it) && !it.constraint }.each {
                                pending.add([it.selected, chain])
                            }
                        }
                    }
                }
            }
            output.setText(groovy.json.JsonOutput.toJson(rows), "UTF-8")
        }
    }
}
ACCIDION_20491848f68a7af77b5c97f81ed45672f38931f966fd414c9c5dd7cac793f5d0
}

preview_payload() {
  "${python_cmd[@]}" -E -s -B -c '
import sys
from pathlib import Path
from types import ModuleType

launcher = Path(sys.argv.pop(1))
source = launcher.read_text(encoding="utf-8")
for name in ("starter_install", "starter_findings", "starter_kit"):
    quote = chr(39)
    prefix = "  command cat > " + chr(34) + "$1/" + name + ".py" + chr(34) + " <<" + quote
    _, found, component = source.partition(prefix)
    marker, opened, payload = component.partition(quote + "\n")
    code, closed, _ = payload.partition("\n" + marker + "\n")
    if not (found and opened and closed):
        raise SystemExit("Embedded preview component missing: " + name)
    module = ModuleType(name)
    module.__file__ = str(launcher.parent / (name + ".py"))
    sys.modules[name] = module
    exec(compile(code, module.__file__, "exec"), module.__dict__)
raise SystemExit(module.main(in_memory_preview=True))
' "$launcher" "$@"
}

set -euo pipefail
umask 077
case "$(uname -s)" in
  MINGW*|MSYS*) system=windows ;;
  Darwin) system=macos ;;
  Linux) system=linux ;;
  *) printf 'Unsupported operating system: %s\n' "$(uname -s)" >&2; exit 2 ;;
esac
launcher_source=${BASH_SOURCE[0]}
if [[ $system == windows ]]; then launcher_source="$(cygpath -u -- "$launcher_source")"; fi
kit_dir="$(cd -- "$(dirname -- "$launcher_source")" && pwd -P)"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) printf 'Unsupported architecture: %s\n' "$(uname -m)" >&2; exit 2 ;;
esac

usable_python() {
  "$@" -c 'import os, sys; sys.exit(sys.version_info < (3, 10) or (sys.argv[1] == "windows" and os.name != "nt"))' \
    "$system" >/dev/null 2>&1
}

find_python() {
  local candidate suffix=bin/python3.12
  for candidate in python3.12 python3.13 python3.11 python3.10 python3.14 python3 python; do
    if command -v "$candidate" >/dev/null && usable_python "$candidate"; then
      python_cmd=("$candidate")
      return
    fi
  done
  if [[ $system == windows ]]; then
    if command -v py >/dev/null; then
      for candidate in -3.12 -3.13 -3; do
        if usable_python py "$candidate"; then
          python_cmd=(py "$candidate")
          return
        fi
      done
    fi
    if [[ -n ${LOCALAPPDATA:-} ]]; then
      candidate="$(cygpath -u "$LOCALAPPDATA")/Programs/Python/Python312/python.exe"
      if [[ -x $candidate ]] && usable_python "$candidate"; then python_cmd=("$candidate"); return; fi
    fi
  fi
  if [[ -n $managed_python_root ]]; then
    if [[ $system == windows ]]; then suffix=python.exe; fi
    for candidate in "$managed_python_root"/cpython-3.12.*/"$suffix"; do
      if [[ -x $candidate ]] && usable_python "$candidate"; then
        python_cmd=("$candidate")
        return
      fi
    done
  fi
  return 1
}

linux_identity() {
  local file line id= family=
  for file in /etc/os-release /usr/lib/os-release; do
    [[ -r $file ]] || continue
    while IFS= read -r line; do
      case "$line" in
        ID=*) id=${line#ID=} ;;
        ID_LIKE=*) family=${line#ID_LIKE=} ;;
      esac
    done < "$file"
    break
  done
  id=${id//\"/}
  family=${family//\"/}
  printf '%s\n' "$id $family"
}

usage_error() {
  printf 'security-scan.sh: %s\nSee --help for usage.\n' "$1" >&2
  exit 2
}

parse_args() {
  local option value
  while (( $# )); do
    option=$1
    case "$option" in
      -h|--help) help=true ;;
      --dry-run) dry=true ;;
      --setup-only) setup=true ;;
      --no-install) install=false ;;
      --build-image) build_image=true ;;
      --details) details=true ;;
      --verbose) verbose=true ;;
      --project-path|--report-dir|--image|--scanner|--config)
        if [[ $# -lt 2 || $2 == -* && $2 != - && ! $2 =~ ^-([0-9]+|[0-9]*\.[0-9]+)$ ]]; then
          usage_error "$option requires a value. Use $option=VALUE for a value beginning with '-'."
        fi
        value=$2
        shift ;;
      --project-path=*|--report-dir=*|--image=*|--scanner=*|--config=*)
        value=${option#*=}
        option=${option%%=*} ;;
      *) usage_error "Unknown argument: $option" ;;
    esac
    case "$option" in
      --project-path|--report-dir|--image|--scanner|--config)
        [[ $value =~ [^[:space:]] ]] || usage_error "$option requires a non-empty value."
        [[ ! $value =~ [[:cntrl:]] ]] || usage_error "$option contains a control character."
        case "$option" in
          --project-path) project=$value ;;
          --report-dir) report=$value ;;
          --image) image=$value ;;
          --config) config=$value ;;
          --scanner) scanner=$value ;;
        esac ;;
    esac
    shift
  done
}

# Resolve existing ancestors physically without creating the requested directory.
resolve_directory() {
  local path=$1 parent leaf
  if [[ -d $path ]]; then
    (cd -P -- "$path" 2>/dev/null && pwd -P)
  elif [[ -e $path || -L $path ]]; then
    return 1
  else
    leaf=${path##*/}
    parent=${path%/*}
    parent=$(resolve_directory "${parent:-/}") || return 1
    case "$leaf" in
      ''|.) printf '%s\n' "$parent" ;;
      ..) parent=${parent%/*}; printf '%s\n' "${parent:-/}" ;;
      *) printf '%s/%s\n' "${parent%/}" "$leaf" ;;
    esac
  fi
}

validate_output_path() (
  local label=$1 path=$2 ancestor
  if [[ $system == windows ]]; then
    path="$(cygpath -au -- "$path")" || usage_error "Invalid $label path: $2"
    shopt -s nocasematch
  elif [[ $path != /* ]]; then
    path="$PWD/$path"
  fi
  path=${path%/}
  path="$(resolve_directory "${path:-/}")" || usage_error "$label must use an accessible directory path: $2"
  if [[ $path == "$project" || $path == "${project%/}/"* ]]; then
    usage_error "$label must be outside the application: $path"
  fi
  ancestor=$path
  while [[ ! -d $ancestor ]]; do
    ancestor=${ancestor%/*}
    ancestor=${ancestor:-/}
  done
  [[ -w $ancestor && -x $ancestor ]] || usage_error "$label requires a writable directory: $ancestor"
)

# Properties are data. Resolve their relative paths from the configuration directory.
property_path() {
  local path=$1 base=$2
  case "$path" in
    /*) printf '%s\n' "$path" ;;
    *)
      if [[ $system == windows && ( $path == [a-zA-Z]:* || $path == \\* ) ]]; then
        printf '%s\n' "$path"
      else
        printf '%s/%s\n' "$base" "$path"
      fi ;;
  esac
}

load_scan_properties() {
  local file=$1 line key value base seen=,
  [[ -f $file && -r $file ]] || usage_error "Cannot read configuration file: $file"
  base="$(cd -- "$(dirname -- "$file")" && pwd -P)"
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line == *=* ]] || usage_error "Expected KEY=VALUE in the properties file."
    key=${line%%=*}
    value=${line#*=}
    [[ $seen != *",$key,"* ]] || usage_error "Duplicate property: $key"
    seen="$seen$key,"
    if [[ -n $value && ( ! $value =~ [^[:space:]] || $value =~ [[:cntrl:]] ) ]]; then
      usage_error "Invalid value for $key."
    fi
    case "$key" in
      PROJECT_ROOT) prop_project=$value; if [[ -n $value ]]; then prop_project="$(property_path "$value" "$base")"; fi ;;
      OUTPUT_DIR) prop_report=$value; if [[ -n $value ]]; then prop_report="$(property_path "$value" "$base")"; fi ;;
      SCANNERS) prop_scanner=$value ;;
      DOCKER_IMAGE) prop_image=$value ;;
      BUILD_IMAGE)
        case "$value" in
          true|false) prop_build=$value ;;
          '') prop_build=false ;;
          *) usage_error "BUILD_IMAGE must be true or false." ;;
        esac ;;
      *) usage_error "Unknown property. Use only PROJECT_ROOT, OUTPUT_DIR, SCANNERS, DOCKER_IMAGE and BUILD_IMAGE." ;;
    esac
  done < "$file"
}

valid_scanners() {
  [[ $1 == all || $1 =~ ^(gitleaks|semgrep|dependency-check|syft|grype|checkov)(,(gitleaks|semgrep|dependency-check|syft|grype|checkov))*$ ]]
}

valid_image() {
  [[ -z $1 || $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/@-]*$ ]]
}

help=false dry=false setup=false install=true build_image=false details=false verbose=false
project= report= scanner= image= config=
parse_args "$@"

if $help; then
  [[ -z ${ACCIDION_REQUIRED_SCANNERS:-} ]] || usage_error "Configured policy requires a full scan execution."
  printf '%s\n' 'Usage: bash ./security-scan.sh [--project-path PATH] [--dry-run | --setup-only]' \
    '       [--config PATH] [--no-install] [--report-dir PATH] [--image IMAGE | --build-image] [--scanner NAME[,NAME...]] [--details] [--verbose]' \
    '  --scanner NAMES     Select all or comma-separated scanner names.' \
    '                      gitleaks, semgrep, dependency-check, syft, grype, checkov.' \
    '  --config PATH        Read the specified properties file.' \
    '  --project-path PATH  Application directory (default: current directory).' \
    '  --report-dir PATH    Private report parent outside the application.' \
    '                      Full scans also refresh JSON in the application reports/ folder.' \
    '  --dry-run            Preview the scan without installing tools or writing reports.' \
    '  --setup-only         Verify or install tools without running scans.' \
    '  --no-install         Use existing tools. Can be combined with either mode.' \
    '  --details            Show all findings and per-scanner evidence.' \
    '  --verbose            Show scanner and dependency-resolution diagnostics.' \
    '  --image IMAGE        Scan an existing local Docker image.' \
    '  --build-image        Build and scan the selected application Dockerfile.'
  exit 0
fi

prop_project= prop_report= prop_scanner= prop_image= prop_build=false
default_config=
if [[ -n $config ]]; then
  if [[ $system == windows ]]; then
    config="$(cygpath -au -- "$config")" || usage_error "Invalid configuration path."
  fi
  load_scan_properties "$config"
else
  initial_project=${project:-.}
  if [[ $system == windows ]]; then
    initial_project="$(cygpath -au -- "$initial_project")"
  elif [[ $initial_project != /* ]]; then
    initial_project="$PWD/$initial_project"
  fi
  initial_project="$(resolve_directory "${initial_project}")" || usage_error "Application path must be an accessible directory."
  default_config="$initial_project/security-scan.properties"
  if [[ -e $default_config || -L $default_config ]]; then
    load_scan_properties "$default_config"
  elif [[ -z $project ]] && ! declare -F extract_payload >/dev/null &&
       [[ -f $kit_dir/security-scan.properties ]]; then
    load_scan_properties "$kit_dir/security-scan.properties"
  fi
fi

valid_scanners "${prop_scanner:-all}" || usage_error "Invalid SCANNERS property."
valid_image "$prop_image" || usage_error "Invalid DOCKER_IMAGE property. Use a local image reference without credentials."
project=${project:-${prop_project:-.}}
report=${report:-$prop_report}
scanner=${scanner:-${prop_scanner:-all}}
if [[ -z $image ]] && ! $build_image; then
  image=$prop_image
  build_image=$prop_build
fi

valid_scanners "$scanner" || usage_error "Invalid scanner selection."
valid_image "$image" || usage_error "Invalid Docker image reference."
if $dry && $setup; then usage_error "--dry-run and --setup-only cannot be combined."; fi
if [[ -n $image ]] && $build_image; then usage_error "--image and --build-image cannot be combined."; fi
if [[ -n $image ]] || $build_image; then
  if [[ $scanner != all && ",$scanner," != *,grype,* ]]; then
    usage_error "Docker image scanning requires Grype."
  fi
fi

# A managed caller can require coverage independent of the application configuration.
if [[ -n ${ACCIDION_REQUIRED_SCANNERS:-} ]]; then
  valid_scanners "$ACCIDION_REQUIRED_SCANNERS" || usage_error "Invalid ACCIDION_REQUIRED_SCANNERS."
  if $dry || $setup; then usage_error "Configured policy requires a full scan execution."; fi
  if [[ $scanner != all ]]; then
    IFS=, read -r -a required_scanners <<< "$ACCIDION_REQUIRED_SCANNERS"
    for required in ${required_scanners[@]+"${required_scanners[@]}"}; do
      [[ ",$scanner," == *",$required,"* ]] ||
        usage_error "Scanner selection omits scanners required by ACCIDION_REQUIRED_SCANNERS."
    done
  fi
fi
if [[ ${ACCIDION_SCAN_TIMEOUT+x} && ! ${ACCIDION_SCAN_TIMEOUT:-} =~ ^0*[1-9][0-9]*$ ]]; then
  usage_error "ACCIDION_SCAN_TIMEOUT must be a positive number of seconds."
fi

if [[ $system == windows ]]; then
  project="$(cygpath -au -- "$project")" || usage_error "Invalid application path."
elif [[ $project != /* ]]; then
  project="$PWD/$project"
fi
[[ -d $project && -r $project && -x $project ]] &&
  project="$(cd -P -- "$project" && pwd -P)" ||
  usage_error "Application path must be an accessible directory: $project"
default_home=${HOME:-}
if [[ $system == windows && -n ${USERPROFILE:-} ]]; then
  default_home="$(cygpath -au -- "$USERPROFILE")"
fi
if [[ -n $report ]]; then
  validate_output_path 'Private report directory' "$report"
elif [[ ${ACCIDION_HOME+x} ]]; then
  validate_output_path 'Private report directory' "${ACCIDION_HOME:-.}/reports"
elif [[ -n $default_home ]]; then
  validate_output_path 'Private report directory' "$default_home/.accidion/reports"
fi

embedded=false
source_dir="$kit_dir"
if declare -F extract_payload >/dev/null; then embedded=true; fi

# Normalize the effective arguments once. The Python runner receives no unparsed configuration.
runner_project=$project
runner_report=$report
if [[ $system == windows ]]; then
  runner_project="$(cygpath -am -- "$project")"
  if [[ -n ${JAVA_HOME:-} ]]; then
    JAVA_HOME="$(cygpath -am -- "$JAVA_HOME")" || usage_error "Invalid JAVA_HOME path."
    export JAVA_HOME
  fi
  if [[ -n $report ]]; then runner_report="$(cygpath -am -- "$report")"; fi
fi
set -- "--project-path=$runner_project" "--scanner=$scanner"
if [[ -n $runner_report ]]; then set -- "$@" "--report-dir=$runner_report"; fi
if [[ -n $image ]]; then set -- "$@" "--image=$image"; fi
if $build_image; then set -- "$@" --build-image; fi
if $dry; then set -- "$@" --dry-run; fi
if $setup; then set -- "$@" --setup-only; fi
if ! $install; then set -- "$@" --no-install; fi
if $details; then set -- "$@" --details; fi
if $verbose; then set -- "$@" --verbose; fi

managed_python_root=${UV_PYTHON_INSTALL_DIR:-}
if [[ -z $managed_python_root ]]; then
  if [[ $system == windows && -n ${APPDATA:-} ]]; then
    managed_python_root="$(cygpath -au -- "$APPDATA")/uv/data/python"
  elif [[ $system != windows && -n ${XDG_DATA_HOME:-${HOME:-}} ]]; then
    managed_python_root="${XDG_DATA_HOME:-$HOME/.local/share}/uv/python"
  fi
fi
if [[ -n $managed_python_root ]]; then
  if [[ $system == windows ]]; then
    managed_python_root="$(cygpath -au -- "$managed_python_root")"
  elif [[ $managed_python_root != /* ]]; then
    managed_python_root="$PWD/$managed_python_root"
  fi
  # Only reuse managed runtimes outside the project.
  if ! validate_output_path 'Managed Python directory' "$managed_python_root" 2>/dev/null; then
    managed_python_root=
  fi
fi

launcher="$source_dir/${launcher_source##*/}"
if [[ $system == windows ]]; then launcher="$(cygpath -am -- "$launcher")"; fi

if $dry && $embedded; then
  if ! find_python; then
    printf 'Python: WARNING (dry run on %s/%s needs Python 3.10+ for project discovery)\n' "$system" "$arch"
    exit 0
  fi
  preview_payload "$@"
  exit
fi

# Only the generated distribution defines the fixed-file payload.
if $embedded; then
  temp_parent="${TMPDIR:-/tmp}"
  if [[ $system == windows ]]; then
    temp_parent="$(cygpath -au -- "$temp_parent")"
    if [[ ${#temp_parent} -gt 115 && -n ${LOCALAPPDATA:-} ]]; then
      short_temp="$(cygpath -au -- "$LOCALAPPDATA")"
      if [[ ${#short_temp} -le 115 ]] && validate_output_path 'Toolkit temporary directory' "$short_temp" 2>/dev/null; then
        temp_parent=$short_temp
      fi
    fi
  elif [[ $temp_parent != /* ]]; then
    temp_parent="$PWD/$temp_parent"
  fi
  validate_output_path 'Toolkit temporary directory' "$temp_parent"
  kit_dir="$(mktemp -d "${temp_parent%/}/accidion-kit.XXXXXXXX")"
  trap 'rm -rf -- "$kit_dir"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  extract_payload "$kit_dir"
fi

for file in starter_kit.py starter_install.py starter_findings.py .gitleaks.toml semgrep.yml \
  .checkov.yml accidion-dependencies.gradle; do
  if [[ ! -f $kit_dir/$file || ! -r $kit_dir/$file ]]; then
    usage_error "Required toolkit file is missing or unreadable: $kit_dir/$file. Restore the complete kit and retry."
  fi
done

if ! find_python; then
  if $dry; then
    printf 'Python: WARNING (dry run on %s/%s needs Python 3.10+ for project discovery)\n' "$system" "$arch"
    exit 0
  fi
  if ! $install; then
    printf 'Python: FAILED (Python 3.10+ is required; installation disabled)\n' >&2
    exit 2
  fi
  python_log_dir="$(dirname -- "$kit_dir")"
  validate_output_path 'Python installation log directory' "$python_log_dir"
  python_install_log="$(mktemp "${python_log_dir%/}/accidion-python-install.XXXXXXXX")"
  printf 'Python: INSTALLING (log: %s)\n' "$python_install_log"
  installer=()

  case "$system" in
    windows)
      installer=(winget install --exact --id Python.Python.3.12 --source winget --scope user --disable-interactivity)
      ;;
    macos)
      installer=(brew install python@3.12)
      ;;
    linux)
      if [[ $EUID == 0 ]]; then
        if command -v apt-get >/dev/null; then
          installer=(apt-get install -y python3 python3-venv)
        elif command -v dnf >/dev/null; then
          installer=(dnf install -y python3.12 python3.12-pip)
        elif command -v yum >/dev/null; then
          installer=(yum install -y python3.12 python3.12-pip)
        fi
      fi
      ;;
  esac

  if [[ ${installer[0]+set} ]] &&
     command -v "${installer[0]}" >/dev/null 2>&1; then
    printf 'Trying system package manager: %s\n' "${installer[0]}" >> "$python_install_log"
    if "${installer[@]}" >> "$python_install_log" 2>&1; then
      hash -r
    fi
  fi

  if ! find_python; then
    printf 'Trying user-level Python installation...\n' >> "$python_install_log"

    [[ -r "$kit_dir/python-bootstrap.sh" ]] ||
      usage_error "Python: FAILED (bootstrap script is missing)."

    source "$kit_dir/python-bootstrap.sh"

    if [[ -z $managed_python_root ]]; then
      usage_error "Python: FAILED (automatic installation needs a writable UV_PYTHON_INSTALL_DIR outside the application)."
    fi
    UV_PYTHON_INSTALL_DIR="$managed_python_root"
    if [[ $system == windows ]]; then
      UV_PYTHON_INSTALL_DIR="$(cygpath -am -- "$managed_python_root")"
    fi
    export UV_PYTHON_INSTALL_DIR
    if managed_python="$(cd -- "$kit_dir" && bootstrap_managed_python 2>> "$python_install_log")"; then
      managed_python="${managed_python%$'\r'}"

      if [[ $system == windows ]]; then
        managed_python="$(cygpath -u "$managed_python")"
      fi

      if usable_python "$managed_python"; then
        python_cmd=("$managed_python")
      else
        usage_error "Python: FAILED (managed Python validation failed)."
      fi
    else
      usage_error "Python: FAILED (check network access and installation permissions)."
    fi
  fi

  export ACCIDION_PYTHON_BOOTSTRAPPED=1
fi

runner="$kit_dir/starter_kit.py"
if [[ $system == windows ]]; then runner="$(cygpath -am "$runner")"; fi
if $embedded; then
  ACCIDION_STANDALONE_LAUNCHER="$launcher" "${python_cmd[@]}" -E -s -B "$runner" "$@"
else
  exec "${python_cmd[@]}" -B "$runner" "$@"
fi
