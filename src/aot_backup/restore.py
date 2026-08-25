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

            # Check if package is installed on the target device
            is_pkg_installed, _, installed_meta = self.apk_manager.discover_package_apks(pkg)

            # Installed-Target Compatibility Gate (F6-H)
            if is_pkg_installed and apk_payload:
                # 1. Signing Cert Compatibility
                snap_cert = apk_payload.get("signing_cert_sha256")
                inst_cert = installed_meta.get("signing_cert_sha256")
                if snap_cert and inst_cert and inst_cert.lower() != snap_cert.lower():
                    raise RestoreExecutionError(
                        f"Target compatibility check failed for '{pkg}': installed signing cert '{inst_cert}' does not match snapshot signing cert '{snap_cert}'",
                        details={"package": pkg, "reason": "signing_cert_mismatch", "installed_cert": inst_cert, "expected_cert": snap_cert},
                    )

                # 2. Version Compatibility (prevent restoring newer snapshot data into older incompatible app)
                snap_vc = apk_payload.get("version_code")
                inst_vc = installed_meta.get("version_code")
                if snap_vc is not None and inst_vc is not None and inst_vc < snap_vc:
                    raise RestoreExecutionError(
                        f"Target compatibility check failed for '{pkg}': installed versionCode ({inst_vc}) is older than snapshot versionCode ({snap_vc})",
                        details={"package": pkg, "reason": "version_incompatible", "installed_vc": inst_vc, "expected_vc": snap_vc},
                    )

            target_live_dir = self.resolve_target_data_dir(pkg)
            c_live, o_live, _ = self.root_executor.run_root_command(f"test -e {shlex.quote(str(target_live_dir))} && echo 1 || echo 0")
            has_existing_live = (c_live == 0 and o_live.strip() == "1")

            package_installed_by_this_tx = False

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
                package_installed_by_this_tx = True

            archive_path = Path(pkg_archive_entry["file"])
            if not archive_path.is_absolute():
                archive_path = manifest_file.parent / archive_path
            parent_dir = target_live_dir.parent

            staging_dir = parent_dir / f".aot_staging_{operation_id}_{pkg}"
            rollback_dir = parent_dir / f".aot_rollback_{operation_id}_{pkg}"

            # Ensure staging directory is provably clean and empty (F6-G)
            self.root_executor.run_root_command(
                f"rm -rf {shlex.quote(str(staging_dir))} && mkdir -p {shlex.quote(str(staging_dir))}"
            )

            py_bin = "python3"
            extract_cmd = (
                f"{shlex.quote(py_bin)} -c {shlex.quote(_RESTORE_WORKER_SCRIPT)} "
                f"{shlex.quote(str(archive_path))} "
                f"{shlex.quote(str(staging_dir))} "
                f"{shlex.quote(pkg)}"
            )

            rollback_captured = False

            try:
                # Extract archive into staging directory under root authority
                code, stdout, stderr = self.root_executor.run_root_command(extract_cmd, timeout=timeout)
                if code != 0 or "OK" not in stdout:
                    raise RestoreExecutionError(
                        f"Extraction to staging failed for package '{pkg}': {sanitize_string(stderr)}",
                        details={"package": pkg, "error": sanitize_string(stderr)},
                    )

                staged_pkg_data = staging_dir / pkg
                c_staged, o_staged, _ = self.root_executor.run_root_command(f"test -d {shlex.quote(str(staged_pkg_data))} && echo 1 || echo 0")
                if c_staged != 0 or o_staged.strip() != "1":
                    raise RestoreExecutionError(
                        f"Staged data missing package directory for '{pkg}'",
                        details={"package": pkg, "staged_path": str(staged_pkg_data)},
                    )

                # Stop app cleanly before mutation
                self.root_executor.run_root_command(f"/system/bin/am force-stop {shlex.quote(pkg)}")

                # Atomic Swap & Rollback capture
                c_live2, o_live2, _ = self.root_executor.run_root_command(f"test -e {shlex.quote(str(target_live_dir))} && echo 1 || echo 0")
                has_existing_live = (c_live2 == 0 and o_live2.strip() == "1")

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

                # Fix Ownership & Permissions using dynamically resolved package UID (F6-C)
                uid_cmd = f"/system/bin/dumpsys package {shlex.quote(pkg)}"
                c_uid, o_uid, err_uid = self.root_executor.run_root_command(uid_cmd)
                pkg_uid = None
                if c_uid == 0:
                    import re
                    m_uid = re.search(r"\buserId=(\d+)", o_uid)
                    if m_uid:
                        pkg_uid = int(m_uid.group(1))

                # Fallback to pre-existing directory UID if package is not registered in dumpsys (e.g. unmanaged data dir / test harness)
                if pkg_uid is None and rollback_captured:
                    c_stat, o_stat, _ = self.root_executor.run_root_command(
                        f"stat -c %u {shlex.quote(str(rollback_dir))} 2>/dev/null"
                    )
                    if c_stat == 0 and o_stat.strip().isdigit():
                        pkg_uid = int(o_stat.strip())

                # Fail-closed check: if package is installed in Android OS, valid Android UID (>= 10000) is mandatory
                if is_pkg_installed or package_installed_by_this_tx:
                    if pkg_uid is None or pkg_uid < 10000:
                        raise RestoreExecutionError(
                            f"Failed to resolve valid Android UID for installed package '{pkg}' (parsed: {pkg_uid}): {sanitize_string(err_uid)}",
                            details={"package": pkg, "error": sanitize_string(err_uid), "parsed_uid": pkg_uid},
                        )
                elif pkg_uid is None:
                    # Package not installed in OS and no existing directory UID found
                    raise RestoreExecutionError(
                        f"Failed to resolve valid Android UID for package '{pkg}': dumpsys returned no userId and no existing directory owner found",
                        details={"package": pkg, "error": sanitize_string(err_uid)},
                    )

                if pkg_uid is not None:
                    chown_cmd = f"/system/bin/chown -R {pkg_uid}:{pkg_uid} {shlex.quote(str(target_live_dir))}"
                    code, _, err = self.root_executor.run_root_command(chown_cmd)
                    if code != 0:
                        raise RestoreExecutionError(
                            f"Ownership restoration (chown) failed for '{pkg}' (uid={pkg_uid}): {sanitize_string(err)}",
                            details={"package": pkg, "error": sanitize_string(err), "uid": pkg_uid},
                        )

                # Enforce secure directory permissions with status check (F6-D)
                c_chmod, _, err_chmod = self.root_executor.run_root_command(
                    f"/system/bin/chmod 700 {shlex.quote(str(target_live_dir))}"
                )
                if c_chmod != 0:
                    raise RestoreExecutionError(
                        f"Directory permission hardening (chmod 700) failed for '{pkg}': {sanitize_string(err_chmod)}",
                        details={"package": pkg, "error": sanitize_string(err_chmod)},
                    )

                # Fix SELinux Context (restorecon) - fail-closed (F6-J)
                selinux_cmd = (
                    f"if [ -x /system/bin/restorecon ]; then /system/bin/restorecon -R {shlex.quote(str(target_live_dir))}; "
                    f"elif [ -x /system/bin/toybox ]; then /system/bin/toybox restorecon -R {shlex.quote(str(target_live_dir))}; "
                    f"else exit 127; fi"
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
                # Automatic Transactional Rollback (F6-E, F6-F, F6-I)
                rollback_failed = False
                rollback_errors = []

                if rollback_captured:
                    # Restore previous live directory
                    c_rb, _, e_rb = self.root_executor.run_root_command(
                        f"rm -rf {shlex.quote(str(target_live_dir))} && mv {shlex.quote(str(rollback_dir))} {shlex.quote(str(target_live_dir))}"
                    )
                    if c_rb != 0:
                        rollback_failed = True
                        rollback_errors.append(f"live data rollback mv failed: {sanitize_string(e_rb)}")
                    else:
                        self.root_executor.run_root_command(
                            f"if [ -x /system/bin/restorecon ]; then /system/bin/restorecon -R {shlex.quote(str(target_live_dir))}; fi"
                        )
                        rolled_back_packages.append(pkg)
                elif not has_existing_live:
                    # Fresh install: remove newly created live directory
                    c_rm, _, e_rm = self.root_executor.run_root_command(f"rm -rf {shlex.quote(str(target_live_dir))}")
                    if c_rm != 0:
                        rollback_failed = True
                        rollback_errors.append(f"live directory cleanup failed: {sanitize_string(e_rm)}")

                # If package was newly installed in this transaction, uninstall it on rollback
                if package_installed_by_this_tx:
                    c_un, _, e_un = self.root_executor.run_root_command(
                        f"/system/bin/pm uninstall --user 0 {shlex.quote(pkg)}"
                    )
                    if c_un != 0:
                        rollback_failed = True
                        rollback_errors.append(f"package uninstall rollback failed: {sanitize_string(e_un)}")
                    else:
                        if pkg in packages_installed:
                            packages_installed.remove(pkg)

                # Clean staging directory
                self.root_executor.run_root_command(f"rm -rf {shlex.quote(str(staging_dir))} {shlex.quote(str(rollback_dir))}")

                if rollback_failed:
                    raise RestoreExecutionError(
                        f"Restore transaction failed and rollback encountered fatal errors for '{pkg}': {'; '.join(rollback_errors)} (original: {sanitize_string(str(e))})",
                        details={
                            "package": pkg,
                            "rollback_state": "ROLLBACK_FAILED",
                            "recovery_required": True,
                            "errors": rollback_errors,
                            "original_error": sanitize_string(str(e)),
                        },
                    ) from e

                if isinstance(e, AotBackupError):
                    raise
                raise RestoreExecutionError(
                    f"Restore transaction failed for package '{pkg}': {sanitize_string(str(e))}",
                    details={
                        "package": pkg,
                        "error": sanitize_string(str(e)),
                        "rolled_back": rollback_captured or not has_existing_live,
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
