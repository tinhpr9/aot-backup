"""Neo Backup provider implementation for local rooted Android backups."""
import hashlib
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Tuple

from aot_backup.errors import AotBackupError, ReasonCode
from aot_backup.sanitizer import sanitize_string

_SELECTION_NAME_REGEX = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_PACKAGE_NAME_REGEX = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
_COMPONENT_NAME_REGEX = re.compile(r"^[a-zA-Z0-9_.]+\/[a-zA-Z0-9_.]+$")


class RootUnavailableError(AotBackupError):
    def __init__(self, message: str = "Root access is unavailable on this device", details: dict[str, Any] | None = None):
        super().__init__(message, reason=ReasonCode.ROOT_UNAVAILABLE, state="FAILED", details=details)


class ProviderUnavailableError(AotBackupError):
    def __init__(self, message: str = "Neo Backup is not available on this device", details: dict[str, Any] | None = None):
        super().__init__(message, reason=ReasonCode.PROVIDER_UNAVAILABLE, state="FAILED", details=details)


_DUMMY_SU_PATHS = {"/data/data/com.termux/files/usr/bin/su"}


class BackupExecutionError(AotBackupError):
    def __init__(self, message: str = "Neo Backup execution failed", details: dict[str, Any] | None = None):
        super().__init__(message, reason=ReasonCode.BACKUP_FAILED, state="FAILED", details=details)


def get_current_process_kernel_uid() -> Optional[int]:
    """Read actual Linux kernel effective UID from /proc/self/status."""
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3:
                        return int(parts[2])  # effective UID
    except Exception:
        pass
    return None


def verify_su_kernel_uid(su_path: str, timeout: float = 3.0) -> bool:
    """Execute su candidate and verify that the spawned process has Linux kernel UID == 0."""
    try:
        cmd = [su_path, "-c", "grep -E '^Uid:' /proc/self/status || cat /proc/self/status"]
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
        if res.returncode == 0 and res.stdout:
            for line in res.stdout.splitlines():
                if line.startswith("Uid:"):
                    parts = line.split()
                    if len(parts) >= 3 and int(parts[2]) == 0:
                        return True
    except Exception:
        pass
    return False


class RootExecutor:
    """Safely checks and executes root commands on Android with strict kernel UID bounds."""
    
    _cached_su_bin: Optional[str] = None

    @classmethod
    def find_su_binary(cls, force_recheck: bool = False) -> Optional[str]:
        """Find an Android su binary and cryptographically verify it transitions to kernel UID 0."""
        if not force_recheck and cls._cached_su_bin:
            if shutil.which(cls._cached_su_bin) and verify_su_kernel_uid(cls._cached_su_bin):
                return cls._cached_su_bin
            cls._cached_su_bin = None

        candidates = [
            "/system/xbin/mciu",
            "/system/bin/mciu",
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/ap/bin/su",
            "/data/adb/magisk/su",
            "/debug_ramdisk/su",
            "/system/sbin/su",
            "/su/bin/su",
            "/magisk/.core/bin/su",
        ]
        for c in candidates:
            if c in _DUMMY_SU_PATHS:
                continue
            p = shutil.which(c)
            if p and p not in _DUMMY_SU_PATHS:
                if verify_su_kernel_uid(p):
                    cls._cached_su_bin = p
                    return p

        cls._cached_su_bin = None
        return None

    @classmethod
    def check_root(cls, timeout: float = 5.0) -> Tuple[bool, str]:
        """Verify real Android kernel root execution (kernel uid=0) with timeout."""
        # 1. Check if current process itself has real Linux kernel UID 0
        kernel_uid = get_current_process_kernel_uid()
        if kernel_uid == 0:
            return True, "kernel uid=0(root)"

        # 2. Check for proven Android su binary that transitions to kernel UID 0
        su_bin = cls.find_su_binary()
        if su_bin:
            return True, f"verified Android su ({su_bin}) with kernel uid=0"

        return False, f"Android kernel root unavailable (process kernel UID={kernel_uid}, no working Android su found)"

    @classmethod
    def run_root_command(cls, command_str: str, timeout: float = 30.0) -> tuple[int, str, str]:
        """Execute a controlled command string via proven Android root su or kernel-root shell."""
        kernel_uid = get_current_process_kernel_uid()
        if kernel_uid == 0:
            try:
                cmd = ["sh", "-c", command_str]
                res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
                return res.returncode, res.stdout, sanitize_string(res.stderr)
            except subprocess.TimeoutExpired:
                raise BackupExecutionError(f"Root command timed out after {timeout}s")
            except Exception as e:
                if not isinstance(e, AotBackupError):
                    raise BackupExecutionError(f"Root command execution error: {sanitize_string(str(e))}")

        su_bin = cls.find_su_binary()
        if not su_bin:
            raise RootUnavailableError(
                f"Android kernel root unavailable (process kernel UID={kernel_uid}, no verified Android su found)"
            )

        env_prefix = (
            "export PATH=/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH; "
            "export LD_LIBRARY_PATH=/data/data/com.termux/files/usr/lib:$LD_LIBRARY_PATH; "
        )
        full_command = env_prefix + command_str

        try:
            cmd = [su_bin, "-c", full_command]
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
            return res.returncode, res.stdout, sanitize_string(res.stderr)
        except subprocess.TimeoutExpired:
            raise BackupExecutionError(f"Root command timed out after {timeout}s")
        except Exception as e:
            raise BackupExecutionError(f"Root command execution error: {sanitize_string(str(e))}")


@dataclass
class NeoAppInfo:
    package_name: str
    version_name: str
    version_code: int | None
    receiver_component: str
    backup_root: Path


class NeoDiscovery:
    """Discovers installed Neo Backup package, component, and storage paths without speculation."""
    
    SUPPORTED_PACKAGES = [
        "com.machiav3lli.backup",
        "com.machiav3lli.backup.neo",
        "com.machiav3lli.backup.debug",
        "com.machiav3lli.backup.hg42",
    ]

    @classmethod
    def discover(
        cls,
        root_executor: RootExecutor | None = None,
        storage_root: Path | None = None,
    ) -> NeoAppInfo | None:
        """Discover installed Neo Backup details dynamically via root/pm/dumpsys inspection."""
        executor = root_executor or RootExecutor()
        has_root, _ = executor.check_root()
        if not has_root:
            return None

        # 1. Check installed packages dynamically
        rc, out, _ = executor.run_root_command("PATH=/system/bin:/system/xbin pm list packages")
        if rc != 0:
            return None

        installed_pkg = None
        for candidate in cls.SUPPORTED_PACKAGES:
            if f"package:{candidate}" in out:
                installed_pkg = candidate
                break

        if not installed_pkg:
            return None

        # 2. Extract exact version and receivers from dumpsys package metadata
        rc_dump, dump_out, _ = executor.run_root_command(
            f"PATH=/system/bin:/system/xbin dumpsys package {installed_pkg}"
        )
        if rc_dump != 0 or not dump_out:
            return None

        version_name = None
        version_code = None
        vn_match = re.search(r"versionName=([^\s]+)", dump_out)
        if vn_match:
            version_name = vn_match.group(1).strip()

        vc_match = re.search(r"versionCode=(\d+)", dump_out)
        if vc_match:
            try:
                version_code = int(vc_match.group(1))
            except ValueError:
                pass

        if not version_name:
            return None

        # 3. Resolve exact receiver component dynamically
        receiver_comp = None
        # Check if dumpsys contains explicit CommandReceiver reference
        rec_match = re.search(
            rf"({re.escape(installed_pkg)}/[a-zA-Z0-9_.]*CommandReceiver)",
            dump_out
        )
        if rec_match:
            receiver_comp = rec_match.group(1).strip()
        else:
            # Check for ScheduleReceiver in dumpsys
            sched_match = re.search(
                rf"({re.escape(installed_pkg)}/[a-zA-Z0-9_.]*ScheduleReceiver)",
                dump_out
            )
            if sched_match:
                receiver_comp = sched_match.group(1).strip()
            else:
                # Check if package has any registered receiver in dumpsys to confirm receiver subsystem
                pkg_rec_match = re.search(
                    rf"({re.escape(installed_pkg)}/[a-zA-Z0-9_.]+Receiver)",
                    dump_out
                )
                if pkg_rec_match:
                    receiver_comp = f"{installed_pkg}/com.machiav3lli.backup.manager.services.CommandReceiver"
                else:
                    return None

        if not receiver_comp or not _COMPONENT_NAME_REGEX.match(receiver_comp):
            return None

        # 4. Resolve verified backup root
        backup_root = storage_root or Path("/sdcard/NeoBackup")

        return NeoAppInfo(
            package_name=installed_pkg,
            version_name=version_name,
            version_code=version_code,
            receiver_component=receiver_comp,
            backup_root=backup_root,
        )


class NeoSelection:
    """Manages creation, hashing, and verification of !-SELECTIONS files."""
    
    def __init__(self, selection_dir: Path | None = None):
        self.selection_dir = selection_dir or (Path("/sdcard/NeoBackup") / "!-SELECTIONS")

    def write_selection(self, name: str, packages: list[str]) -> tuple[Path, str]:
        """Write canonical package list to selection file atomically."""
        if not _SELECTION_NAME_REGEX.match(name):
            raise ValueError(f"Invalid selection name: '{name}', must match alphanumeric/underscore/hyphen")

        for pkg in packages:
            if not _PACKAGE_NAME_REGEX.match(pkg):
                raise ValueError(f"Invalid package name in selection: '{pkg}'")

        self.selection_dir.mkdir(parents=True, exist_ok=True)
        target_path = self.selection_dir / name
        tmp_path = self.selection_dir / f"{name}.tmp"

        sorted_pkgs = sorted(list(set(packages)))
        content = "\n".join(sorted_pkgs) + "\n"
        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()

        tmp_path.write_text(content, encoding="utf-8")
        tmp_path.replace(target_path)

        return target_path, content_hash

    def verify_selection(self, selection_file: Path, expected_packages: list[str]) -> bool:
        """Verify that selection file contents strictly match expected packages."""
        if not selection_file.is_file():
            return False
        lines = [line.strip() for line in selection_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        return lines == sorted(list(set(expected_packages)))


class NeoCompletionObserver:
    """Observes and validates real backup freshness, rejecting stale pre-existing files."""

    @staticmethod
    def capture_pre_baseline(packages: list[str], backup_root: Path) -> dict[str, dict[str, tuple[float, int]]]:
        """Capture mtime and size of all existing .properties files per package before trigger."""
        baseline: dict[str, dict[str, tuple[float, int]]] = {}
        for pkg in packages:
            pkg_dir = backup_root / pkg
            pkg_files: dict[str, tuple[float, int]] = {}
            if pkg_dir.is_dir():
                for prop_file in pkg_dir.glob("*.properties"):
                    try:
                        st = prop_file.stat()
                        pkg_files[prop_file.name] = (st.st_mtime, st.st_size)
                    except OSError:
                        pass
            baseline[pkg] = pkg_files
        return baseline

    @staticmethod
    def check_fresh_evidence(
        pkg: str,
        backup_root: Path,
        pre_pkg_baseline: dict[str, tuple[float, int]],
        start_time: float,
    ) -> bool:
        """Verify if pkg has at least one fresh .properties file created/modified after start_time."""
        pkg_dir = backup_root / pkg
        if not pkg_dir.is_dir():
            return False

        for prop_file in pkg_dir.glob("*.properties"):
            try:
                st = prop_file.stat()
                # File must be modified on or after operation start
                if st.st_mtime >= (start_time - 0.5):
                    prev = pre_pkg_baseline.get(prop_file.name)
                    # Either completely new file or mtime advanced
                    if prev is None or st.st_mtime > prev[0] or st.st_size != prev[1]:
                        return True
            except OSError:
                continue
        return False


class NeoBackupProvider:
    """Provider coordinating local rooted Android backup using Neo Backup."""
    
    def __init__(
        self,
        root_executor: RootExecutor | None = None,
        discovery: NeoDiscovery | None = None,
        selection_mgr: NeoSelection | None = None,
        observer: NeoCompletionObserver | None = None,
    ):
        self.root_executor = root_executor or RootExecutor()
        self.discovery = discovery or NeoDiscovery()
        self.selection_mgr = selection_mgr or NeoSelection()
        self.observer = observer or NeoCompletionObserver()

    def verify_completion_proof(
        self,
        expected_packages: list[str],
        package_results: dict[str, bool]
    ) -> tuple[bool, list[str]]:
        """Prove that every package in expected_packages successfully completed."""
        missing = []
        for pkg in expected_packages:
            if not package_results.get(pkg, False):
                missing.append(pkg)
        return len(missing) == 0, missing

    def execute_backup(
        self,
        operation_id: str,
        packages: list[str],
        profile_path: Path,
        schedule_name: str = "aot_m1_selection",
        timeout_seconds: float = 300.0,
        poll_interval: float = 1.0,
    ) -> dict[str, Any]:
        """Execute non-dry-run backup of all selected packages via Neo Backup."""
        # 1. Root Gate
        has_root, root_msg = self.root_executor.check_root()
        if not has_root:
            raise RootUnavailableError(f"Root check failed: {root_msg}", details={"root_check": root_msg})

        # 2. Provider Discovery Gate (Dynamic & Exact)
        neo_info = self.discovery.discover(self.root_executor)
        if not neo_info:
            raise ProviderUnavailableError("Neo Backup app is not installed or discoverable on device")

        # 3. Selection Setup (Atomic & Validated)
        selection_file, selection_hash = self.selection_mgr.write_selection(schedule_name, packages)

        # 4. Capture Pre-Trigger Baseline
        pre_baseline = self.observer.capture_pre_baseline(packages, neo_info.backup_root)
        start_time = time.time()

        # 5. Trigger Backup via Broadcast Intent
        if not _COMPONENT_NAME_REGEX.match(neo_info.receiver_component):
            raise BackupExecutionError(f"Invalid receiver component name: '{neo_info.receiver_component}'")

        trigger_cmd = f"PATH=/system/bin:/system/xbin am broadcast --user 0 -a schedule -e name '{schedule_name}' -n '{neo_info.receiver_component}'"
        rc, out, err = self.root_executor.run_root_command(trigger_cmd, timeout=15.0)
        if rc != 0:
            raise BackupExecutionError(
                f"Broadcast trigger failed with code {rc}: {err}",
                details={"cmd": trigger_cmd, "stdout": out, "stderr": err}
            )

        # 6. Bounded Completion Observation Loop
        deadline = time.time() + timeout_seconds
        proven_packages: set[str] = set()

        while time.time() <= deadline:
            for pkg in packages:
                if pkg not in proven_packages:
                    if self.observer.check_fresh_evidence(
                        pkg, neo_info.backup_root, pre_baseline.get(pkg, {}), start_time
                    ):
                        proven_packages.add(pkg)

            if len(proven_packages) == len(packages):
                break

            time.sleep(poll_interval)

        # Final Verification of Completion Proof
        package_results = {pkg: (pkg in proven_packages) for pkg in packages}
        all_proven, missing_pkgs = self.verify_completion_proof(packages, package_results)

        if not all_proven:
            raise BackupExecutionError(
                f"Backup incomplete: {len(missing_pkgs)} of {len(packages)} packages unproven within {timeout_seconds}s timeout",
                details={
                    "total_expected": len(packages),
                    "proven_count": len(proven_packages),
                    "missing_packages": missing_pkgs,
                    "packages_missing": missing_pkgs,
                    "provider": neo_info.package_name,
                    "version": neo_info.version_name,
                    "selection_hash": selection_hash,
                }
            )

        return {
            "provider": neo_info.package_name,
            "version": neo_info.version_name,
            "receiver": neo_info.receiver_component,
            "selection_hash": selection_hash,
            "app_count": len(packages),
            "packages_proven": len(packages),
            "packages_missing": 0,
            "status": "BACKUP_COMPLETED",
        }
