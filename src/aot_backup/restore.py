"""Safe transactional Android app data restore engine (M2)."""
import json
import re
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
        super().__init__(
            message,
            reason=ReasonCode.RESTORE_FAILED,
            state="FAILED",
            details=details,
        )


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
        return self.data_roots[0] / package_name

    def _root_path_exists(self, path: Path, label: str) -> bool:
        """Check root-visible path existence without converting command failures into absence."""
        code, stdout, stderr = self.root_executor.run_root_command(
            f"test -e {shlex.quote(str(path))} && echo 1 || echo 0"
        )
        out = stdout.strip()
        if code != 0 or out not in {"0", "1"}:
            raise RestoreExecutionError(
                f"Unable to prove {label} existence for '{path}': {sanitize_string(stderr or stdout)}",
                details={
                    "path": str(path),
                    "label": label,
                    "exit_code": code,
                    "output": sanitize_string(stdout),
                    "error": sanitize_string(stderr),
                },
            )
        return out == "1"

    def _probe_package_presence(self, package_name: str) -> bool:
        """Prove PackageManager presence without converting operational failure into absence."""
        try:
            code, stdout, stderr = self.root_executor.run_root_command(
                f"/system/bin/pm path {shlex.quote(package_name)}"
            )
        except Exception as exc:
            raise RestoreExecutionError(
                f"Unable to prove package state for '{package_name}': {sanitize_string(str(exc))}",
                details={
                    "package": package_name,
                    "reason": "package_presence_probe_failed",
                    "error": sanitize_string(str(exc)),
                },
            ) from exc

        lines = [line.strip() for line in stdout.splitlines() if line.strip()]
        package_lines = [line for line in lines if line.startswith("package:") and line[len("package:"):].strip()]
        if code == 0:
            if package_lines and len(package_lines) == len(lines):
                return True
            raise RestoreExecutionError(
                f"Unable to prove package state for '{package_name}': PackageManager returned success without valid package paths",
                details={
                    "package": package_name,
                    "reason": "package_presence_probe_invalid_output",
                    "exit_code": code,
                    "output": sanitize_string(stdout),
                    "error": sanitize_string(stderr),
                },
            )

        diagnostic = f"{stdout}\n{stderr}".strip().lower()
        absence_markers = (
            "package not found",
            "unknown package",
            "was not found",
            "not installed",
        )
        if code == 1 and not package_lines and (
            not diagnostic or any(marker in diagnostic for marker in absence_markers)
        ):
            return False

        raise RestoreExecutionError(
            f"Unable to prove package state for '{package_name}': {sanitize_string(stderr or stdout)}",
            details={
                "package": package_name,
                "reason": "package_presence_probe_failed",
                "exit_code": code,
                "output": sanitize_string(stdout),
                "error": sanitize_string(stderr),
            },
        )

    def _discover_package_for_restore(self, package_name: str) -> tuple[bool, dict[str, Any]]:
        """Return installed metadata or prove absence before any restore mutation."""
        try:
            found, message, metadata = self.apk_manager.discover_package_apks(package_name)
        except Exception as exc:
            raise RestoreExecutionError(
                f"Package discovery failed for '{package_name}': {sanitize_string(str(exc))}",
                details={
                    "package": package_name,
                    "reason": "package_discovery_failed",
                    "error": sanitize_string(str(exc)),
                },
            ) from exc

        if found:
            return True, metadata

        present = self._probe_package_presence(package_name)
        if present:
            raise RestoreExecutionError(
                f"Package discovery for '{package_name}' is inconsistent: PackageManager proves the package exists but APK metadata discovery failed",
                details={
                    "package": package_name,
                    "reason": "package_discovery_inconsistent",
                    "discovery_message": sanitize_string(message),
                },
            )
        return False, {}

    def _selinux_restore_cmd(self, target: Path) -> str:
        quoted = shlex.quote(str(target))
        return (
            f"if [ -x /system/bin/restorecon ]; then /system/bin/restorecon -R {quoted}; "
            f"elif [ -x /system/bin/toybox ]; then /system/bin/toybox restorecon -R {quoted}; "
            f"else exit 127; fi"
        )

    def _validate_installed_target(
        self,
        package_name: str,
        apk_payload: dict[str, Any],
        installed_meta: dict[str, Any],
    ) -> None:
        """Require exact APK identity before mutating data of an already-installed target."""
        if not apk_payload.get("has_apk"):
            return

        if installed_meta.get("package_name") not in (None, package_name):
            raise RestoreExecutionError(
                f"Target compatibility check failed for '{package_name}': installed package identity mismatch",
                details={
                    "package": package_name,
                    "reason": "package_identity_mismatch",
                    "installed_package": installed_meta.get("package_name"),
                },
            )

        snap_cert = apk_payload.get("signing_cert_sha256")
        inst_cert = installed_meta.get("signing_cert_sha256")
        if not snap_cert or not inst_cert or inst_cert.lower() != snap_cert.lower():
            raise RestoreExecutionError(
                f"Target compatibility check failed for '{package_name}': signing certificate is missing or mismatched",
                details={
                    "package": package_name,
                    "reason": "signing_cert_mismatch",
                    "installed_cert": inst_cert,
                    "expected_cert": snap_cert,
                },
            )

        snap_vc = apk_payload.get("version_code")
        inst_vc = installed_meta.get("version_code")
        if snap_vc is None or inst_vc is None or inst_vc != snap_vc:
            raise RestoreExecutionError(
                f"Target compatibility check failed for '{package_name}': installed versionCode ({inst_vc}) does not exactly match snapshot versionCode ({snap_vc})",
                details={
                    "package": package_name,
                    "reason": "version_incompatible",
                    "installed_vc": inst_vc,
                    "expected_vc": snap_vc,
                },
            )

        expected_splits = sorted(
            str(entry.get("name") or Path(str(entry.get("file", ""))).name)
            for entry in apk_payload.get("split_apks", [])
        )
        installed_splits = sorted(
            Path(str(path)).name for path in installed_meta.get("split_apk_paths", [])
        )
        if installed_splits != expected_splits:
            raise RestoreExecutionError(
                f"Target compatibility check failed for '{package_name}': split APK topology does not match snapshot",
                details={
                    "package": package_name,
                    "reason": "split_topology_mismatch",
                    "installed_splits": installed_splits,
                    "expected_splits": expected_splits,
                },
            )

    def execute_restore(
        self,
        operation_id: str,
        snapshot_id: str,
        packages: list[str] | None = None,
        dry_run: bool = False,
        timeout: float = 600.0,
    ) -> dict[str, Any]:
        """Execute transactional, fail-safe restore from a verified snapshot."""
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

        has_root, root_msg = self.root_executor.check_root()
        if not has_root:
            raise RootUnavailableError(
                f"Root access required for package restore: {root_msg}",
                details={"root_check": root_msg},
            )

        if "com.termux" in target_packages:
            raise RestoreExecutionError(
                "In-process self-restore of com.termux is blocked during active execution to prevent runtime corruption",
                details={"package": "com.termux", "reason": "in_process_self_restore_blocked"},
            )

        restored_packages: list[str] = []
        rolled_back_packages: list[str] = []
        packages_installed: list[str] = []

        for pkg in target_packages:
            pkg_archive_entry = archives_map[pkg]
            apk_payload = pkg_archive_entry.get("apk_payload") or manifest_data.get("packages_apk", {}).get(pkg)

            is_pkg_installed, installed_meta = self._discover_package_for_restore(pkg)
            if is_pkg_installed and apk_payload:
                self._validate_installed_target(pkg, apk_payload, installed_meta)

            target_live_dir = self.resolve_target_data_dir(pkg)
            preexisting_live = self._root_path_exists(target_live_dir, "pre-restore live data")

            archive_path = Path(pkg_archive_entry["file"])
            if not archive_path.is_absolute():
                archive_path = manifest_file.parent / archive_path
            parent_dir = target_live_dir.parent
            staging_dir = parent_dir / f".aot_staging_{operation_id}_{pkg}"
            rollback_dir = parent_dir / f".aot_rollback_{operation_id}_{pkg}"

            package_installed_by_this_tx = False
            package_state_unknown_after_failed_install = False
            package_state_probe_error = ""
            rollback_captured = False
            rollback_performed = False
            committed = False
            staging_prepared = False

            try:
                if not is_pkg_installed and not preexisting_live:
                    if not apk_payload or not apk_payload.get("has_apk"):
                        raise RestoreExecutionError(
                            f"Package '{pkg}' is not installed on device and snapshot is DATA_ONLY. Fresh install requires install-capable snapshot.",
                            details={"package": pkg, "reason": "package_uninstalled_data_only"},
                        )

                    base_apk_path = Path(apk_payload["base_apk"]["file"])
                    if not base_apk_path.is_absolute():
                        base_apk_path = manifest_file.parent / base_apk_path

                    split_apk_paths: list[Path] = []
                    for split_entry in apk_payload.get("split_apks", []):
                        split_path = Path(split_entry["file"])
                        if not split_path.is_absolute():
                            split_path = manifest_file.parent / split_path
                        split_apk_paths.append(split_path)

                    inst_success, inst_msg = self.apk_manager.install_package(
                        package_name=pkg,
                        base_apk=base_apk_path,
                        split_apks=split_apk_paths,
                        expected_version_code=apk_payload.get("version_code"),
                        expected_version_name=apk_payload.get("version_name"),
                        expected_signing_cert=apk_payload.get("signing_cert_sha256"),
                    )
                    if not inst_success:
                        try:
                            post_install_found = self._probe_package_presence(pkg)
                        except RestoreExecutionError as probe_err:
                            package_state_unknown_after_failed_install = True
                            package_state_probe_error = sanitize_string(str(probe_err))
                            raise RestoreExecutionError(
                                f"Failed to install package '{pkg}' from snapshot and package state could not be proven: {package_state_probe_error}",
                                details={
                                    "package": pkg,
                                    "error": inst_msg,
                                    "reason": "post_install_state_unknown",
                                    "recovery_required": True,
                                },
                            ) from probe_err
                        if post_install_found:
                            package_installed_by_this_tx = True
                            packages_installed.append(pkg)
                        raise RestoreExecutionError(
                            f"Failed to install package '{pkg}' from snapshot: {inst_msg}",
                            details={"package": pkg, "error": inst_msg},
                        )
                    packages_installed.append(pkg)
                    package_installed_by_this_tx = True

                prep_code, _, prep_err = self.root_executor.run_root_command(
                    f"rm -rf {shlex.quote(str(staging_dir))} && mkdir -p {shlex.quote(str(staging_dir))}"
                )
                if prep_code != 0:
                    raise RestoreExecutionError(
                        f"Failed to prepare a clean staging directory for '{pkg}': {sanitize_string(prep_err)}",
                        details={"package": pkg, "error": sanitize_string(prep_err), "stage": "prepare_staging"},
                    )
                staging_prepared = True

                py_bin = "python3"
                extract_cmd = (
                    f"{shlex.quote(py_bin)} -c {shlex.quote(_RESTORE_WORKER_SCRIPT)} "
                    f"{shlex.quote(str(archive_path))} "
                    f"{shlex.quote(str(staging_dir))} "
                    f"{shlex.quote(pkg)}"
                )
                code, stdout, stderr = self.root_executor.run_root_command(extract_cmd, timeout=timeout)
                if code != 0 or "OK" not in stdout:
                    raise RestoreExecutionError(
                        f"Extraction to staging failed for package '{pkg}': {sanitize_string(stderr)}",
                        details={"package": pkg, "error": sanitize_string(stderr)},
                    )

                staged_pkg_data = staging_dir / pkg
                c_staged, o_staged, e_staged = self.root_executor.run_root_command(
                    f"test -d {shlex.quote(str(staged_pkg_data))} && echo 1 || echo 0"
                )
                if c_staged != 0 or o_staged.strip() != "1":
                    raise RestoreExecutionError(
                        f"Staged data missing package directory for '{pkg}': {sanitize_string(e_staged)}",
                        details={"package": pkg, "staged_path": str(staged_pkg_data)},
                    )

                c_stop, _, e_stop = self.root_executor.run_root_command(
                    f"/system/bin/am force-stop {shlex.quote(pkg)}"
                )
                if c_stop != 0:
                    raise RestoreExecutionError(
                        f"Failed to quiesce package '{pkg}' before restore: {sanitize_string(e_stop)}",
                        details={
                            "package": pkg,
                            "error": sanitize_string(e_stop),
                            "reason": "quiescence_failed",
                        },
                    )

                live_before_commit = self._root_path_exists(target_live_dir, "pre-commit live data")

                if preexisting_live:
                    if not live_before_commit:
                        raise RestoreExecutionError(
                            f"Pre-existing live data for '{pkg}' disappeared before rollback capture",
                            details={"package": pkg, "reason": "live_state_changed"},
                        )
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
                elif live_before_commit:
                    c_rm_fresh, _, e_rm_fresh = self.root_executor.run_root_command(
                        f"rm -rf {shlex.quote(str(target_live_dir))}"
                    )
                    if c_rm_fresh != 0:
                        raise RestoreExecutionError(
                            f"Failed to remove transaction-created live data for '{pkg}': {sanitize_string(e_rm_fresh)}",
                            details={"package": pkg, "error": sanitize_string(e_rm_fresh)},
                        )

                code, _, err = self.root_executor.run_root_command(
                    f"mv {shlex.quote(str(staged_pkg_data))} {shlex.quote(str(target_live_dir))}"
                )
                if code != 0:
                    raise RestoreExecutionError(
                        f"Failed to commit staged data for '{pkg}': {sanitize_string(err)}",
                        details={"package": pkg, "error": sanitize_string(err)},
                    )
                committed = True

                c_uid, o_uid, err_uid = self.root_executor.run_root_command(
                    f"/system/bin/dumpsys package {shlex.quote(pkg)}"
                )
                pkg_uid = None
                if c_uid == 0:
                    m_uid = re.search(r"\buserId=(\d+)", o_uid)
                    if m_uid:
                        pkg_uid = int(m_uid.group(1))

                if not is_pkg_installed and not package_installed_by_this_tx and rollback_captured:
                    c_stat, o_stat, _ = self.root_executor.run_root_command(
                        f"stat -c %u {shlex.quote(str(rollback_dir))} 2>/dev/null"
                    )
                    if c_stat == 0 and o_stat.strip().isdigit():
                        pkg_uid = int(o_stat.strip())

                if is_pkg_installed or package_installed_by_this_tx:
                    if pkg_uid is None or pkg_uid < 10000:
                        raise RestoreExecutionError(
                            f"Failed to resolve valid Android UID for installed package '{pkg}' (parsed: {pkg_uid}): {sanitize_string(err_uid)}",
                            details={"package": pkg, "error": sanitize_string(err_uid), "parsed_uid": pkg_uid},
                        )
                elif pkg_uid is None:
                    raise RestoreExecutionError(
                        f"Failed to resolve valid Android UID for package '{pkg}': dumpsys returned no userId and no existing directory owner found",
                        details={"package": pkg, "error": sanitize_string(err_uid)},
                    )

                chown_cmd = f"/system/bin/chown -R {pkg_uid}:{pkg_uid} {shlex.quote(str(target_live_dir))}"
                code, _, err = self.root_executor.run_root_command(chown_cmd)
                if code != 0:
                    raise RestoreExecutionError(
                        f"Ownership restoration (chown) failed for '{pkg}' (uid={pkg_uid}): {sanitize_string(err)}",
                        details={"package": pkg, "error": sanitize_string(err), "uid": pkg_uid},
                    )

                c_chmod, _, err_chmod = self.root_executor.run_root_command(
                    f"/system/bin/chmod 700 {shlex.quote(str(target_live_dir))}"
                )
                if c_chmod != 0:
                    raise RestoreExecutionError(
                        f"Directory permission hardening (chmod 700) failed for '{pkg}': {sanitize_string(err_chmod)}",
                        details={"package": pkg, "error": sanitize_string(err_chmod)},
                    )

                code, _, err = self.root_executor.run_root_command(
                    self._selinux_restore_cmd(target_live_dir)
                )
                if code != 0:
                    raise RestoreExecutionError(
                        f"SELinux restorecon failed for '{pkg}': {sanitize_string(err)}",
                        details={"package": pkg, "error": sanitize_string(err)},
                    )

                code, out, err = self.root_executor.run_root_command(
                    f"test -d {shlex.quote(str(target_live_dir))} && echo 1 || echo 0"
                )
                if code != 0 or out.strip() != "1":
                    raise RestoreExecutionError(
                        f"Post-restore verification failed: directory missing for '{pkg}': {sanitize_string(err)}",
                        details={"package": pkg},
                    )

                c_stage_cleanup, _, e_stage_cleanup = self.root_executor.run_root_command(
                    f"rm -rf {shlex.quote(str(staging_dir))}"
                )
                if c_stage_cleanup != 0:
                    raise RestoreExecutionError(
                        f"Staging cleanup failed for '{pkg}': {sanitize_string(e_stage_cleanup)}",
                        details={"package": pkg, "error": sanitize_string(e_stage_cleanup)},
                    )
                staging_prepared = False

            except Exception as e:
                rollback_failed = False
                rollback_errors: list[str] = []

                if package_state_unknown_after_failed_install:
                    rollback_failed = True
                    rollback_errors.append(
                        "package state after failed install is unknown; recovery is required before another restore attempt"
                        + (f": {package_state_probe_error}" if package_state_probe_error else "")
                    )

                if rollback_captured:
                    c_rb, _, e_rb = self.root_executor.run_root_command(
                        f"rm -rf {shlex.quote(str(target_live_dir))} && "
                        f"mv {shlex.quote(str(rollback_dir))} {shlex.quote(str(target_live_dir))}"
                    )
                    if c_rb != 0:
                        rollback_failed = True
                        rollback_errors.append(f"live data rollback failed: {sanitize_string(e_rb)}")
                    else:
                        c_rc, _, e_rc = self.root_executor.run_root_command(
                            self._selinux_restore_cmd(target_live_dir)
                        )
                        if c_rc != 0:
                            rollback_failed = True
                            rollback_errors.append(f"rollback restorecon failed: {sanitize_string(e_rc)}")
                        else:
                            rollback_performed = True
                            rolled_back_packages.append(pkg)
                elif not preexisting_live and (committed or package_installed_by_this_tx):
                    c_rm, _, e_rm = self.root_executor.run_root_command(
                        f"rm -rf {shlex.quote(str(target_live_dir))}"
                    )
                    if c_rm != 0:
                        rollback_failed = True
                        rollback_errors.append(f"live directory cleanup failed: {sanitize_string(e_rm)}")
                    else:
                        rollback_performed = True

                if package_installed_by_this_tx:
                    c_un, _, e_un = self.root_executor.run_root_command(
                        f"/system/bin/pm uninstall --user 0 {shlex.quote(pkg)}"
                    )
                    if c_un != 0:
                        rollback_failed = True
                        rollback_errors.append(f"package uninstall rollback failed: {sanitize_string(e_un)}")
                    else:
                        try:
                            post_found = self._probe_package_presence(pkg)
                        except RestoreExecutionError as probe_err:
                            rollback_failed = True
                            rollback_errors.append(
                                f"package state could not be proven after rollback uninstall: {sanitize_string(str(probe_err))}"
                            )
                        else:
                            if post_found:
                                rollback_failed = True
                                rollback_errors.append("package still installed after rollback uninstall")
                            else:
                                rollback_performed = True
                                if pkg in packages_installed:
                                    packages_installed.remove(pkg)

                if staging_prepared or rollback_captured:
                    c_cleanup, _, e_cleanup = self.root_executor.run_root_command(
                        f"rm -rf {shlex.quote(str(staging_dir))} {shlex.quote(str(rollback_dir))}"
                    )
                    if c_cleanup != 0:
                        rollback_failed = True
                        rollback_errors.append(f"rollback cleanup failed: {sanitize_string(e_cleanup)}")

                if rollback_failed:
                    raise RestoreExecutionError(
                        f"Restore transaction failed and rollback encountered fatal errors for '{pkg}': {'; '.join(rollback_errors)} (original: {sanitize_string(str(e))})",
                        details={
                            "package": pkg,
                            "rollback_state": "ROLLBACK_FAILED",
                            "recovery_required": True,
                            "errors": rollback_errors,
                            "original_error": sanitize_string(str(e)),
                            "committed": committed,
                        },
                    ) from e

                rollback_state = "ROLLED_BACK" if rollback_performed else "NOT_REQUIRED"
                raise RestoreExecutionError(
                    f"Restore transaction failed for package '{pkg}': {sanitize_string(str(e))}",
                    details={
                        "package": pkg,
                        "error": sanitize_string(str(e)),
                        "rollback_state": rollback_state,
                        "rolled_back": rollback_performed,
                        "committed": committed,
                    },
                ) from e

            if rollback_captured:
                c_rb_cleanup, _, e_rb_cleanup = self.root_executor.run_root_command(
                    f"rm -rf {shlex.quote(str(rollback_dir))}"
                )
                if c_rb_cleanup != 0:
                    raise RestoreExecutionError(
                        f"Restore succeeded but rollback-artifact cleanup failed for '{pkg}': {sanitize_string(e_rb_cleanup)}",
                        details={
                            "package": pkg,
                            "recovery_required": True,
                            "rollback_state": "CLEANUP_FAILED",
                            "error": sanitize_string(e_rb_cleanup),
                        },
                    )

            restored_packages.append(pkg)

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
