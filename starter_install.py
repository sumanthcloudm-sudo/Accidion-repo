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
