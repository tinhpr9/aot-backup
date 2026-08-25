"""Package APK and Split-APK capture, discovery, and installation engine for aot-backup (M3)."""
import hashlib
import re
import shlex
import shutil
from pathlib import Path
from typing import Any

from aot_backup.errors import AotBackupError, ReasonCode
from aot_backup.sanitizer import sanitize_string

_PACKAGE_NAME_REGEX = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")


class ApkManagementError(AotBackupError):
    """Raised when APK capture, verification, or installation fails."""
    def __init__(self, message: str, details: dict[str, Any] | None = None):
        super().__init__(message, reason=ReasonCode.RESTORE_FAILED, state="FAILED", details=details)


class PackageApkManager:
    """Manages discovery, capture, and session-based installation of Android base and split APKs."""

    def __init__(self, root_executor: Any | None = None):
        if root_executor is None:
            from aot_backup.providers.neo import RootExecutor
            self.root_executor = RootExecutor()
        else:
            self.root_executor = root_executor

    def discover_package_apks(self, package_name: str) -> tuple[bool, str, dict[str, Any]]:
        """Query Android package manager for all installed APK files (base and splits) and version metadata."""
        if not _PACKAGE_NAME_REGEX.match(package_name):
            return False, f"Invalid package name: '{package_name}'", {}

        # 1. Query APK Paths
        code, stdout, stderr = self.root_executor.run_root_command(
            f"/system/bin/pm path {shlex.quote(package_name)} || /system/bin/cmd package path {shlex.quote(package_name)}"
        )
        if code != 0 or not stdout.strip():
            return False, f"Package '{package_name}' is not installed: {sanitize_string(stderr)}", {}

        apk_paths: list[str] = []
        for line in stdout.splitlines():
            line = line.strip()
            if line.startswith("package:"):
                p = line[len("package:"):].strip()
                if p:
                    apk_paths.append(p)

        if not apk_paths:
            return False, f"No APK paths returned for package '{package_name}'", {}

        # Categorize base vs split APKs
        base_apk_path = apk_paths[0]
        split_apk_paths: list[str] = []
        for p in apk_paths:
            if Path(p).name == "base.apk" or (not base_apk_path and "split" not in Path(p).name.lower()):
                base_apk_path = p
            elif p != base_apk_path:
                split_apk_paths.append(p)

        # 2. Query Version and Signature Metadata from dumpsys
        version_code = None
        version_name = None
        signing_digest = None
        signing_version = None

        d_code, d_stdout, _ = self.root_executor.run_root_command(
            f"/system/bin/dumpsys package {shlex.quote(package_name)}"
        )
        if d_code == 0 and d_stdout.strip():
            vc_m = re.search(r"versionCode=(\d+)", d_stdout)
            if vc_m:
                version_code = int(vc_m.group(1))

            vn_m = re.search(r"versionName=([^\s]+)", d_stdout)
            if vn_m:
                version_name = vn_m.group(1)

            sig_m = re.search(r"signatures:\[([0-9a-fA-F, ]+)\]", d_stdout) or re.search(r"signatures=PackageSignatures\{.*signatures:\[([0-9a-fA-F, ]+)\]", d_stdout)
            if sig_m:
                signing_digest = sig_m.group(1).strip()

            sv_m = re.search(r"apkSigningVersion=(\d+)", d_stdout)
            if sv_m:
                signing_version = int(sv_m.group(1))

        return True, "APKs discovered", {
            "package_name": package_name,
            "base_apk_path": base_apk_path,
            "split_apk_paths": split_apk_paths,
            "version_code": version_code,
            "version_name": version_name,
            "signing_digest": signing_digest,
            "signing_version": signing_version,
        }

    def capture_package_apks(self, package_name: str, dest_dir: Path) -> dict[str, Any]:
        """Copy all base and split APKs for a package into the snapshot and compute checksums."""
        found, msg, meta = self.discover_package_apks(package_name)
        if not found:
            raise ApkManagementError(
                f"Cannot capture APKs for '{package_name}': {msg}",
                details={"package": package_name, "error": msg},
            )

        pkg_apk_dir = dest_dir / package_name
        pkg_apk_dir.mkdir(parents=True, exist_ok=True)

        # 1. Copy and Hash Base APK
        base_src = Path(meta["base_apk_path"])
        base_dest = pkg_apk_dir / "base.apk"
        try:
            shutil.copy2(str(base_src), str(base_dest))
        except Exception:
            # Fallback to root copy if permission restricted
            self.root_executor.run_root_command(f"cp {shlex.quote(str(base_src))} {shlex.quote(str(base_dest))}")

        if not base_dest.is_file():
            raise ApkManagementError(
                f"Failed to copy base APK for '{package_name}' from {base_src}",
                details={"package": package_name, "source": str(base_src)},
            )

        base_sha = hashlib.sha256(base_dest.read_bytes()).hexdigest()
        base_size = base_dest.stat().st_size

        # 2. Copy and Hash Split APKs
        split_entries: list[dict[str, Any]] = []
        for split_src_str in meta.get("split_apk_paths", []):
            split_src = Path(split_src_str)
            split_name = split_src.name
            split_dest = pkg_apk_dir / split_name
            try:
                shutil.copy2(str(split_src), str(split_dest))
            except Exception:
                self.root_executor.run_root_command(f"cp {shlex.quote(str(split_src))} {shlex.quote(str(split_dest))}")

            if not split_dest.is_file():
                raise ApkManagementError(
                    f"Failed to copy split APK '{split_name}' for '{package_name}'",
                    details={"package": package_name, "split": split_name},
                )

            split_sha = hashlib.sha256(split_dest.read_bytes()).hexdigest()
            split_size = split_dest.stat().st_size
            split_entries.append({
                "name": split_name,
                "file": f"apks/{package_name}/{split_name}",
                "sha256": split_sha,
                "size_bytes": split_size,
            })

        return {
            "has_apk": True,
            "package_name": package_name,
            "version_code": meta.get("version_code"),
            "version_name": meta.get("version_name"),
            "signing_digest": meta.get("signing_digest"),
            "signing_version": meta.get("signing_version"),
            "base_apk": {
                "file": f"apks/{package_name}/base.apk",
                "sha256": base_sha,
                "size_bytes": base_size,
            },
            "split_apks": split_entries,
        }

    def install_package(
        self,
        package_name: str,
        base_apk: Path,
        split_apks: list[Path] | None = None,
    ) -> tuple[bool, str]:
        """Install package and any split APKs via root package manager with session-based installation."""
        if not base_apk.is_file():
            return False, f"Base APK file not found: {base_apk}"

        split_apks = split_apks or []
        for s in split_apks:
            if not s.is_file():
                return False, f"Split APK file not found: {s}"

        if not split_apks:
            # Single APK install
            cmd = f"/system/bin/pm install -r -d {shlex.quote(str(base_apk))}"
            code, stdout, stderr = self.root_executor.run_root_command(cmd, timeout=60.0)
            if code != 0 or "success" not in stdout.lower():
                return False, f"pm install failed for '{package_name}': {sanitize_string(stdout + ' ' + stderr)}"
        else:
            # Session install for base + splits
            create_cmd = "/system/bin/pm install-create -r -d"
            c_code, c_stdout, c_stderr = self.root_executor.run_root_command(create_cmd)
            if c_code != 0 or "success" not in c_stdout.lower():
                return False, f"pm install-create failed: {sanitize_string(c_stdout + ' ' + c_stderr)}"

            sess_match = re.search(r"(\d+)", c_stdout)
            if not sess_match:
                return False, f"Could not parse install session ID from: {sanitize_string(c_stdout)}"
            session_id = sess_match.group(1)

            # Write Base APK
            base_write_cmd = (
                f"/system/bin/pm install-write -S {base_apk.stat().st_size} "
                f"{session_id} base.apk {shlex.quote(str(base_apk))}"
            )
            bw_code, _, bw_err = self.root_executor.run_root_command(base_write_cmd)
            if bw_code != 0:
                self.root_executor.run_root_command(f"/system/bin/pm install-abandon {session_id}")
                return False, f"pm install-write base.apk failed: {sanitize_string(bw_err)}"

            # Write each split APK
            for split_file in split_apks:
                split_write_cmd = (
                    f"/system/bin/pm install-write -S {split_file.stat().st_size} "
                    f"{session_id} {shlex.quote(split_file.name)} {shlex.quote(str(split_file))}"
                )
                sw_code, _, sw_err = self.root_executor.run_root_command(split_write_cmd)
                if sw_code != 0:
                    self.root_executor.run_root_command(f"/system/bin/pm install-abandon {session_id}")
                    return False, f"pm install-write {split_file.name} failed: {sanitize_string(sw_err)}"

            # Commit install session
            commit_cmd = f"/system/bin/pm install-commit {session_id}"
            com_code, com_stdout, com_stderr = self.root_executor.run_root_command(commit_cmd, timeout=60.0)
            if com_code != 0 or "success" not in com_stdout.lower():
                return False, f"pm install-commit failed for '{package_name}': {sanitize_string(com_stdout + ' ' + com_stderr)}"

        # Post-install verification
        check_code, check_stdout, _ = self.root_executor.run_root_command(
            f"/system/bin/pm path {shlex.quote(package_name)} || /system/bin/cmd package path {shlex.quote(package_name)}"
        )
        if check_code != 0 or not check_stdout.strip():
            return False, f"Package '{package_name}' not reported as installed after install commit"

        return True, "Package successfully installed"
