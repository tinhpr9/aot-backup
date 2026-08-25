"""Safe transactional Android app data restore engine (M2)."""
import json
import shlex
from pathlib import Path
from typing import Any

from aot_backup.apk import PackageApkManager
from aot_backup.errors import AotBackupError, ReasonCode
from aot_backup.providers.native import DEFAULT_DATA_ROOTS, DEFAULT_STORAGE_ROOT
from aot_backup.providers.neo import (
    _PACKAGE_NAME_REGEX,
    RootExecutor,
    RootUnavailableError,
)
from aot_backup.sanitizer import sanitize_string
from aot_backup.verify import SnapshotVerifier

_RESTORE_WORKER_SCRIPT = (
    "import os, sys, tarfile\n"
    "archive_path = sys.argv[1]\n"
    "staging_dir = sys.argv[2]\n"
    "package_name = sys.argv[3]\n"
    "try:\n"
    "    with tarfile.open(archive_path, mode='r:gz') as tar:\n"
    "        for member in tar.getmembers():\n"
    "            if member.name.startswith('/') or '..' in member.name.split('/'):\n"
    "                raise ValueError(f'Dangerous path in member: {member.name}')\n"
    "            tar.extract(member, path=staging_dir, filter='tar' if hasattr(tarfile, 'tar_filter') else ('data' if hasattr(tarfile, 'data_filter') else None))\n"
    "    print('OK')\n"
    "except Exception as e:\n"
    "    print(f'ERROR: {e}', file=sys.stderr)\n"
    "    sys.exit(1)\n"
)


class RestoreExecutionError(AotBackupError):
    """Raised when application restore fails."""
    def __init__(self, message: str, details: dict[str, Any] | None = None):
        super().__init__(message, reason=ReasonCode.RESTORE_FAILED, state="FAILED", details=details)


class SafeRestoreEngine:
    """Transactional, fail-safe Android app data restore engine with staging and automatic rollback."""

    def __init__(
        self,
        root_executor: RootExecutor | None = None,
        storage_root: Path | None = None,
        data_roots: list[Path] | None = None,
    ):
        self.root_executor = root_executor or RootExecutor()
        self.storage_root = storage_root or DEFAULT_STORAGE_ROOT
        self.data_roots = data_roots or DEFAULT_DATA_ROOTS
        self.verifier = SnapshotVerifier(storage_root=self.storage_root)
        self.apk_manager = PackageApkManager(root_executor=self.root_executor)

    def resolve_target_data_dir(self, package_name: str) -> Path:
        """Determine the canonical data directory destination for a package."""
        for root in self.data_roots:
            cand = root / package_name
            if cand.exists() or root.exists():
                return cand
        # Fallback to primary data root
        return self.data_roots[0] / package_name

    def execute_restore(
        self,
        operation_id: str,
        snapshot_id: str,
        packages: list[str] | None = None,
        dry_run: bool = False,
        timeout: float = 600.0,
    ) -> dict[str, Any]:
        """Execute transactional, fail-safe restore from a verified snapshot."""
        # 1. Pre-Restore Verification Gate
        is_valid, v_msg, v_details = self.verifier.verify_snapshot(snapshot_id)
        if not is_valid:
            raise RestoreExecutionError(
                f"Pre-restore verification failed for snapshot '{snapshot_id}': {v_msg}",
                details={"snapshot_id": snapshot_id, "verification_error": v_msg, "verify_details": v_details},
            )

        manifest_file = Path(v_details["manifest_path"])
        manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
        all_snap_packages = manifest_data["packages"]
        archives_map = manifest_data["archives"]

        # Filter packages
        target_packages = packages or all_snap_packages
        for pkg in target_packages:
            if pkg not in all_snap_packages:
                raise RestoreExecutionError(
                    f"Requested package '{pkg}' not present in snapshot '{snapshot_id}'",
                    details={"package": pkg, "snapshot_id": snapshot_id},
                )
            if not _PACKAGE_NAME_REGEX.match(pkg):
                raise RestoreExecutionError(
                    f"Invalid target package syntax: '{pkg}'",
                    details={"package": pkg},
                )

        if dry_run:
            return {
                "dry_run": True,
                "snapshot_id": snapshot_id,
                "packages": target_packages,
                "app_count": len(target_packages),
                "state": "SUCCEEDED",
            }

        # 2. Root Authority Gate
        has_root, root_msg = self.root_executor.check_root()
        if not has_root:
            raise RootUnavailableError(
                f"Root access required for package restore: {root_msg}",
                details={"root_check": root_msg},
            )

        # 3. Termux Self-Restore Check
        if "com.termux" in target_packages:
            # Self-restore during in-process execution is blocked to prevent active inode unmapping
            raise RestoreExecutionError(
                "In-process self-restore of com.termux is blocked during active execution to prevent runtime corruption",
                details={"package": "com.termux", "reason": "in_process_self_restore_blocked"},
            )

        restored_packages: list[str] = []
        rolled_back_packages: list[str] = []
        packages_installed: list[str] = []

        # 4. Transactional Per-Package Restore
        for pkg in target_packages:
            pkg_archive_entry = archives_map[pkg]
            apk_payload = pkg_archive_entry.get("apk_payload") or manifest_data.get("packages_apk", {}).get(pkg)

            target_live_dir = self.resolve_target_data_dir(pkg)

            # Check if package is installed on the target device
            is_pkg_installed, _, _ = self.apk_manager.discover_package_apks(pkg)
            c_live, o_live, _ = self.root_executor.run_root_command(f"test -e {shlex.quote(str(target_live_dir))} && echo 1 || echo 0")
            has_existing_live = (c_live == 0 and o_live.strip() == "1")

            if not is_pkg_installed and not has_existing_live:
                if not apk_payload or not apk_payload.get("has_apk"):
                    raise RestoreExecutionError(
                        f"Package '{pkg}' is not installed on device and snapshot is DATA_ONLY. Fresh install requires install-capable snapshot.",
                        details={"package": pkg, "reason": "package_uninstalled_data_only"},
                    )

                # Execute package installation from snapshot
                base_apk_path = Path(apk_payload["base_apk"]["file"])
                if not base_apk_path.is_absolute():
                    base_apk_path = manifest_file.parent / base_apk_path

                split_apk_paths: list[Path] = []
                for s in apk_payload.get("split_apks", []):
                    sp = Path(s["file"])
                    if not sp.is_absolute():
                        sp = manifest_file.parent / sp
                    split_apk_paths.append(sp)

                inst_success, inst_msg = self.apk_manager.install_package(
                    package_name=pkg,
                    base_apk=base_apk_path,
                    split_apks=split_apk_paths,
                    expected_version_code=apk_payload.get("version_code"),
                    expected_version_name=apk_payload.get("version_name"),
                    expected_signing_cert=apk_payload.get("signing_cert_sha256"),
                )
                if not inst_success:
                    raise RestoreExecutionError(
                        f"Failed to install package '{pkg}' from snapshot: {inst_msg}",
                        details={"package": pkg, "error": inst_msg},
                    )
                packages_installed.append(pkg)

            archive_path = Path(pkg_archive_entry["file"])
            if not archive_path.is_absolute():
                archive_path = manifest_file.parent / archive_path
            parent_dir = target_live_dir.parent

            staging_dir = parent_dir / f".aot_staging_{operation_id}_{pkg}"
            rollback_dir = parent_dir / f".aot_rollback_{operation_id}_{pkg}"

            self.root_executor.run_root_command(f"mkdir -p {shlex.quote(str(staging_dir))}")

            py_bin = "python3"
            extract_cmd = (
                f"{shlex.quote(py_bin)} -c {shlex.quote(_RESTORE_WORKER_SCRIPT)} "
                f"{shlex.quote(str(archive_path))} "
                f"{shlex.quote(str(staging_dir))} "
                f"{shlex.quote(pkg)}"
            )

            # Extract archive into staging directory under root authority
            code, stdout, stderr = self.root_executor.run_root_command(extract_cmd, timeout=timeout)
            if code != 0 or "OK" not in stdout:
                self.root_executor.run_root_command(f"rm -rf {shlex.quote(str(staging_dir))}")
                raise RestoreExecutionError(
                    f"Extraction to staging failed for package '{pkg}': {sanitize_string(stderr)}",
                    details={"package": pkg, "error": sanitize_string(stderr)},
                )

            staged_pkg_data = staging_dir / pkg
            c_staged, o_staged, _ = self.root_executor.run_root_command(f"test -d {shlex.quote(str(staged_pkg_data))} && echo 1 || echo 0")
            if c_staged != 0 or o_staged.strip() != "1":
                self.root_executor.run_root_command(f"rm -rf {shlex.quote(str(staging_dir))}")
                raise RestoreExecutionError(
                    f"Staged data missing package directory for '{pkg}'",
                    details={"package": pkg, "staged_path": str(staged_pkg_data)},
                )

            # Stop app cleanly before mutation
            self.root_executor.run_root_command(f"/system/bin/am force-stop {shlex.quote(pkg)}")

            # Atomic Swap & Rollback capture
            c_live2, o_live2, _ = self.root_executor.run_root_command(f"test -e {shlex.quote(str(target_live_dir))} && echo 1 || echo 0")
            has_existing_live = (c_live2 == 0 and o_live2.strip() == "1")
            rollback_captured = False

            try:
                # Capture rollback if existing target is present
                if has_existing_live:
                    swap_to_rollback = (
                        f"rm -rf {shlex.quote(str(rollback_dir))} && "
                        f"mv {shlex.quote(str(target_live_dir))} {shlex.quote(str(rollback_dir))}"
                    )
                    code, _, err = self.root_executor.run_root_command(swap_to_rollback)
                    if code != 0:
                        raise RestoreExecutionError(
                            f"Failed to capture rollback state for '{pkg}': {sanitize_string(err)}",
                            details={"package": pkg, "error": sanitize_string(err)},
                        )
                    rollback_captured = True

                # Commit staged data to live target
                commit_cmd = f"mv {shlex.quote(str(staged_pkg_data))} {shlex.quote(str(target_live_dir))}"
                code, _, err = self.root_executor.run_root_command(commit_cmd)
                if code != 0:
                    raise RestoreExecutionError(
                        f"Failed to commit staged data for '{pkg}': {sanitize_string(err)}",
                        details={"package": pkg, "error": sanitize_string(err)},
                    )

                # Fix Ownership & Permissions using dynamically resolved package UID
                uid_cmd = f"/system/bin/dumpsys package {shlex.quote(pkg)}"
                c_uid, o_uid, _ = self.root_executor.run_root_command(uid_cmd)
                pkg_uid = None
                if c_uid == 0:
                    import re
                    m_uid = re.search(r"\buserId=(\d+)", o_uid)
                    if m_uid:
                        pkg_uid = int(m_uid.group(1))

                if pkg_uid is not None and pkg_uid >= 10000:
                    chown_cmd = f"/system/bin/chown -R {pkg_uid}:{pkg_uid} {shlex.quote(str(target_live_dir))}"
                    code, _, err = self.root_executor.run_root_command(chown_cmd)
                    if code != 0:
                        raise RestoreExecutionError(
                            f"Ownership restoration failed for '{pkg}' (uid={pkg_uid}): {sanitize_string(err)}",
                            details={"package": pkg, "error": sanitize_string(err), "uid": pkg_uid},
                        )
                    # Enforce secure directory permissions
                    self.root_executor.run_root_command(f"/system/bin/chmod 700 {shlex.quote(str(target_live_dir))}")

                # Fix SELinux Context (restorecon)
                selinux_cmd = (
                    f"if [ -x /system/bin/restorecon ]; then /system/bin/restorecon -R {shlex.quote(str(target_live_dir))}; "
                    f"elif [ -x /system/bin/toybox ]; then /system/bin/toybox restorecon -R {shlex.quote(str(target_live_dir))}; "
                    f"else /system/bin/restorecon -R {shlex.quote(str(target_live_dir))} || true; fi"
                )
                code, _, err = self.root_executor.run_root_command(selinux_cmd)
                if code != 0:
                    raise RestoreExecutionError(
                        f"SELinux restorecon failed for '{pkg}': {sanitize_string(err)}",
                        details={"package": pkg, "error": sanitize_string(err)},
                    )

                # Post-Restore Verification
                verify_restore_cmd = f"test -d {shlex.quote(str(target_live_dir))} && echo 1 || echo 0"
                code, out, _ = self.root_executor.run_root_command(verify_restore_cmd)
                if code != 0 or out.strip() != "1":
                    raise RestoreExecutionError(
                        f"Post-restore verification failed: directory missing for '{pkg}'",
                        details={"package": pkg},
                    )

                # Success -> cleanup staging and rollback
                self.root_executor.run_root_command(f"rm -rf {shlex.quote(str(staging_dir))} {shlex.quote(str(rollback_dir))}")
                restored_packages.append(pkg)

            except Exception as e:
                # Automatic Rollback
                if rollback_captured:
                    rollback_restore_cmd = (
                        f"rm -rf {shlex.quote(str(target_live_dir))} && "
                        f"mv {shlex.quote(str(rollback_dir))} {shlex.quote(str(target_live_dir))}"
                    )
                    self.root_executor.run_root_command(rollback_restore_cmd)
                    self.root_executor.run_root_command(
                        f"if [ -x /system/bin/restorecon ]; then /system/bin/restorecon -R {shlex.quote(str(target_live_dir))}; fi"
                    )
                    rolled_back_packages.append(pkg)

                self.root_executor.run_root_command(f"rm -rf {shlex.quote(str(staging_dir))}")
                if isinstance(e, AotBackupError):
                    raise
                raise RestoreExecutionError(
                    f"Restore transaction failed for package '{pkg}': {sanitize_string(str(e))}",
                    details={
                        "package": pkg,
                        "error": sanitize_string(str(e)),
                        "rolled_back": rollback_captured,
                    },
                ) from e

        return {
            "state": "SUCCEEDED",
            "operation": "restore",
            "operation_id": operation_id,
            "snapshot_id": snapshot_id,
            "app_count": len(restored_packages),
            "packages_restored": restored_packages,
            "packages_installed": packages_installed,
            "packages_rolled_back": rolled_back_packages,
        }
