"""Explicit AOT Native rooted archive provider (POSIX PAX tar.gz, unbounded symlink support, and cryptographic verification)."""
import hashlib
import json
import os
import shlex
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aot_backup.apk import PackageApkManager
from aot_backup.errors import AotBackupError
from aot_backup.providers.neo import (
    _PACKAGE_NAME_REGEX,
    BackupExecutionError,
    RootExecutor,
    RootUnavailableError,
)
from aot_backup.sanitizer import sanitize_string
from aot_backup.version import get_snapshot_path_format

DEFAULT_DATA_ROOTS = [
    Path("/data/data"),
    Path("/data/user/0"),
    Path("/data/user_de/0"),
]

DEFAULT_STORAGE_ROOT = Path("/sdcard/aot_backup/archives")

_WORKER_SCRIPT = (
    "import hashlib, json, os, sys, tarfile\n"
    "src_dir = sys.argv[1]\n"
    "dest_path = sys.argv[2]\n"
    "tmp_dest = sys.argv[3]\n"
    "sha256 = hashlib.sha256()\n"
    "file_count = 0\n"
    "try:\n"
    "    with tarfile.open(tmp_dest, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:\n"
    "        for root, dirs, files in os.walk(src_dir, followlinks=False):\n"
    "            for name in dirs + files:\n"
    "                full_path = os.path.join(root, name)\n"
    "                rel_path = os.path.relpath(full_path, os.path.dirname(src_dir))\n"
    "                tar.add(full_path, arcname=rel_path, recursive=False)\n"
    "                file_count += 1\n"
    "    with open(tmp_dest, 'rb') as f:\n"
    "        while chunk := f.read(65536):\n"
    "            sha256.update(chunk)\n"
    "    os.replace(tmp_dest, dest_path)\n"
    "    size_bytes = os.path.getsize(dest_path)\n"
    "    print(json.dumps({'sha256': sha256.hexdigest(), 'size_bytes': size_bytes, 'file_count': file_count}))\n"
    "except Exception as e:\n"
    "    if os.path.exists(tmp_dest):\n"
    "        try: os.unlink(tmp_dest)\n"
    "        except OSError: pass\n"
    "    print(json.dumps({'error': str(e)}), file=sys.stderr)\n"
    "    sys.exit(1)\n"
)


class NativeTarProvider:
    """Explicit, bounded Android rooted archive provider preserving POSIX PAX metadata and arbitrary-length symlinks."""

    def __init__(
        self,
        root_executor: RootExecutor | None = None,
        storage_root: Path | None = None,
        data_roots: list[Path] | None = None,
    ):
        self.root_executor = root_executor or RootExecutor()
        self.storage_root = storage_root or DEFAULT_STORAGE_ROOT
        self.data_roots = data_roots or DEFAULT_DATA_ROOTS
        self.apk_manager = PackageApkManager(root_executor=self.root_executor)

    def resolve_package_data_dir(self, package_name: str) -> Path | None:
        """Find the root data directory for a package and surface root-probe failures."""
        if not _PACKAGE_NAME_REGEX.match(package_name):
            return None

        for root in self.data_roots:
            candidate = root / package_name
            try:
                if candidate.exists() and (candidate.is_dir() or candidate.is_symlink()):
                    return candidate
            except PermissionError:
                pass

            quoted_cand = shlex.quote(str(candidate))
            try:
                res = self.root_executor.run_root_command(
                    f"test -d {quoted_cand} && echo 1 || echo 0"
                )
            except Exception as exc:
                raise BackupExecutionError(
                    f"Root package-data discovery failed for '{package_name}': {sanitize_string(str(exc))}",
                    details={
                        "package": package_name,
                        "candidate": str(candidate),
                        "error": sanitize_string(str(exc)),
                        "reason": "root_discovery_failed",
                    },
                ) from exc

            if not isinstance(res, (tuple, list)) or len(res) < 2:
                continue

            code = res[0]
            out = str(res[1]).strip()
            stderr = str(res[2]) if len(res) >= 3 else ""
            if code != 0:
                raise BackupExecutionError(
                    f"Root package-data discovery command failed for '{package_name}': {sanitize_string(stderr)}",
                    details={
                        "package": package_name,
                        "candidate": str(candidate),
                        "exit_code": code,
                        "error": sanitize_string(stderr),
                        "reason": "root_discovery_failed",
                    },
                )
            if out == "1":
                return candidate
            if out == "0":
                continue

            raise BackupExecutionError(
                f"Root package-data discovery returned an invalid result for '{package_name}': {sanitize_string(out)}",
                details={
                    "package": package_name,
                    "candidate": str(candidate),
                    "output": sanitize_string(out),
                    "reason": "root_discovery_invalid_result",
                },
            )

        return None

    def _archive_via_root_worker(
        self,
        package_name: str,
        source_dir: Path,
        destination_archive: Path,
        timeout: float = 600.0,
    ) -> tuple[str, int, int]:
        """Execute PAX archive creation under root authority via RootExecutor."""
        if not _PACKAGE_NAME_REGEX.match(package_name):
            raise BackupExecutionError(
                f"Invalid package name for root worker: {package_name}",
                details={"package": package_name},
            )

        tmp_archive = destination_archive.with_suffix(".tmp")
        tmp_archive.parent.mkdir(parents=True, exist_ok=True)

        py_bin = "python3"
        cmd = (
            f"{shlex.quote(py_bin)} -c {shlex.quote(_WORKER_SCRIPT)} "
            f"{shlex.quote(str(source_dir))} "
            f"{shlex.quote(str(destination_archive))} "
            f"{shlex.quote(str(tmp_archive))}"
        )

        code, stdout, stderr = self.root_executor.run_root_command(cmd, timeout=timeout)
        if code != 0 or not stdout.strip():
            if tmp_archive.exists():
                try:
                    tmp_archive.unlink()
                except OSError:
                    pass
            raise BackupExecutionError(
                f"Root archiving worker failed for package '{package_name}': {sanitize_string(stderr)}",
                details={"package": package_name, "error": sanitize_string(stderr), "exit_code": code},
            )

        try:
            last_line = stdout.strip().splitlines()[-1]
            data = json.loads(last_line)
            if not isinstance(data, dict) or "sha256" not in data or "size_bytes" not in data or "file_count" not in data:
                raise ValueError(f"Malformed output schema from root worker: {stdout.strip()}")
            return str(data["sha256"]), int(data["size_bytes"]), int(data["file_count"])
        except Exception as parse_err:
            raise BackupExecutionError(
                f"Failed to parse root archiving result for '{package_name}': {sanitize_string(str(parse_err))}",
                details={"package": package_name, "stdout": sanitize_string(stdout)},
            ) from parse_err

    def archive_package_pax(
        self,
        package_name: str,
        source_dir: Path,
        destination_archive: Path,
        timeout: float = 600.0,
    ) -> tuple[str, int, int]:
        """Archive package data using standard POSIX.1-2001 (PAX) format with SHA-256 checksum."""
        can_read_inprocess = False
        try:
            if source_dir.is_dir():
                os.listdir(str(source_dir))
                can_read_inprocess = True
        except (PermissionError, FileNotFoundError, OSError):
            can_read_inprocess = False

        if not can_read_inprocess:
            return self._archive_via_root_worker(package_name, source_dir, destination_archive, timeout=timeout)

        tmp_archive = destination_archive.with_suffix(".tmp")
        tmp_archive.parent.mkdir(parents=True, exist_ok=True)

        sha256_hash = hashlib.sha256()
        file_count = 0

        try:
            with tarfile.open(str(tmp_archive), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
                for root, dirs, files in os.walk(str(source_dir), followlinks=False):
                    for name in dirs + files:
                        full_path = os.path.join(root, name)
                        rel_path = os.path.relpath(full_path, str(source_dir.parent))
                        try:
                            tar.add(full_path, arcname=rel_path, recursive=False)
                            file_count += 1
                        except PermissionError:
                            return self._archive_via_root_worker(
                                package_name, source_dir, destination_archive, timeout=timeout
                            )

            if file_count == 0:
                return self._archive_via_root_worker(package_name, source_dir, destination_archive, timeout=timeout)

            with open(tmp_archive, "rb") as f:
                while chunk := f.read(65536):
                    sha256_hash.update(chunk)

            digest = sha256_hash.hexdigest()
            size_bytes = tmp_archive.stat().st_size
            tmp_archive.replace(destination_archive)
            return digest, size_bytes, file_count

        except PermissionError:
            return self._archive_via_root_worker(package_name, source_dir, destination_archive, timeout=timeout)
        except Exception as e:
            if tmp_archive.exists():
                try:
                    tmp_archive.unlink()
                except OSError:
                    pass
            if isinstance(e, AotBackupError):
                raise
            raise BackupExecutionError(
                f"Failed to create PAX archive for package '{package_name}': {sanitize_string(str(e))}",
                details={"package": package_name, "error": sanitize_string(str(e))},
            ) from e

    def verify_archive(self, archive_path: Path, expected_sha256: str) -> tuple[bool, str]:
        """Cryptographically and structurally verify an archive's integrity."""
        if not archive_path.is_file():
            return False, f"Archive file not found: {archive_path}"

        sha256_hash = hashlib.sha256()
        try:
            with open(archive_path, "rb") as f:
                while chunk := f.read(65536):
                    sha256_hash.update(chunk)
            actual_digest = sha256_hash.hexdigest()
            if actual_digest != expected_sha256:
                return False, f"SHA-256 mismatch: expected {expected_sha256}, got {actual_digest}"
        except Exception as e:
            return False, f"Error reading archive for checksum: {sanitize_string(str(e))}"

        try:
            with tarfile.open(str(archive_path), mode="r:gz") as tar:
                for member in tar.getmembers():
                    if member.size < 0:
                        return False, f"Corrupted member with negative size: {member.name}"
            return True, "Archive integrity verified"
        except Exception as e:
            return False, f"Archive structure corrupted: {sanitize_string(str(e))}"

    def execute_backup(
        self,
        operation_id: str,
        packages: list[str],
        profile_path: Path,
        activity_timeout: float = 600.0,
        max_total_timeout: float = 1800.0,
    ) -> dict[str, Any]:
        """Execute non-dry-run backup of all selected packages via Native PAX Archive Engine."""
        has_root, root_msg = self.root_executor.check_root()
        if not has_root:
            raise RootUnavailableError(f"Root check failed: {root_msg}", details={"root_check": root_msg})

        existing_manifest = self.storage_root / operation_id / "manifest.json"
        if existing_manifest.is_file():
            raise BackupExecutionError(
                f"Operation ID '{operation_id}' has already produced a finalized immutable snapshot and cannot be overwritten.",
                details={"operation_id": operation_id, "manifest": str(existing_manifest), "reason": "snapshot_immutable"},
            )

        op_storage = self.storage_root / operation_id
        op_storage.mkdir(parents=True, exist_ok=True)

        start_time = time.time()
        deadline = start_time + max_total_timeout
        last_activity_time = start_time

        proven_packages: set[str] = set()
        missing_packages: list[str] = []
        package_archives: dict[str, Any] = {}
        now_ts = int(time.time())

        for pkg in packages:
            current_time = time.time()
            if current_time > deadline:
                raise BackupExecutionError(
                    f"Backup exceeded maximum total timeout of {max_total_timeout}s",
                    details={
                        "operation_id": operation_id,
                        "proven_count": len(proven_packages),
                        "total_expected": len(packages),
                        "timeout_type": "max_total_timeout",
                    },
                )
            if current_time - last_activity_time > activity_timeout:
                raise BackupExecutionError(
                    f"Backup stalled: no progress observed for {activity_timeout}s",
                    details={
                        "operation_id": operation_id,
                        "proven_count": len(proven_packages),
                        "total_expected": len(packages),
                        "timeout_type": "activity_timeout",
                    },
                )

            if pkg != "com.termux":
                c_stop, _, e_stop = self.root_executor.run_root_command(
                    f"/system/bin/am force-stop {shlex.quote(pkg)}"
                )
                if c_stop != 0:
                    raise BackupExecutionError(
                        f"Failed to quiesce package '{pkg}' before backup: {sanitize_string(e_stop)}",
                        details={
                            "package": pkg,
                            "error": sanitize_string(e_stop),
                            "reason": "quiescence_failed",
                        },
                    )

            pkg_data_dir = self.resolve_package_data_dir(pkg)
            if not pkg_data_dir:
                missing_packages.append(pkg)
                continue

            archive_name = f"{pkg}_{now_ts}.tar.gz"
            dest_archive = op_storage / archive_name

            digest, size_bytes, file_count = self.archive_package_pax(
                pkg, pkg_data_dir, dest_archive, timeout=activity_timeout
            )

            is_valid, v_msg = self.verify_archive(dest_archive, digest)
            if not is_valid:
                raise BackupExecutionError(
                    f"Generated archive for '{pkg}' failed verification: {v_msg}",
                    details={"package": pkg, "verification_error": v_msg},
                )

            apk_payload = None
            try:
                apk_payload = self.apk_manager.capture_package_apks(pkg, op_storage / "apks")
            except Exception as apk_err:
                apk_payload = {
                    "has_apk": False,
                    "package_name": pkg,
                    "error": str(apk_err),
                }

            package_archives[pkg] = {
                "file": str(dest_archive),
                "sha256": digest,
                "size_bytes": size_bytes,
                "file_count": file_count,
                "apk_payload": apk_payload,
            }
            proven_packages.add(pkg)
            last_activity_time = time.time()

        if len(proven_packages) != len(packages) or missing_packages:
            all_missing = [p for p in packages if p not in proven_packages]
            raise BackupExecutionError(
                f"Native backup incomplete: {len(all_missing)} of {len(packages)} packages unproven",
                details={
                    "total_expected": len(packages),
                    "proven_count": len(proven_packages),
                    "missing_packages": all_missing,
                    "packages_missing": all_missing,
                    "provider": "aot_native",
                    "archive_backend": "pax_tar",
                },
            )

        all_apks_complete = all(
            package_archives[p].get("apk_payload", {}).get("has_apk") is True
            for p in proven_packages
        )
        install_capability = "COMPLETE" if all_apks_complete else "DATA_ONLY"

        manifest_archives: dict[str, Any] = {}
        for pkg in sorted(packages):
            manifest_entry = dict(package_archives[pkg])
            archive_path = Path(str(manifest_entry["file"]))
            try:
                manifest_entry["file"] = archive_path.relative_to(op_storage).as_posix()
            except ValueError as exc:
                raise BackupExecutionError(
                    f"Snapshot archive path for '{pkg}' is outside its snapshot directory",
                    details={
                        "package": pkg,
                        "archive_path": str(archive_path),
                        "snapshot_dir": str(op_storage),
                        "reason": "snapshot_path_not_portable",
                    },
                ) from exc
            manifest_archives[pkg] = manifest_entry

        manifest_data = {
            "schema_version": 1,
            "snapshot_id": f"snap-{operation_id}",
            "operation_id": operation_id,
            "provider": "aot_native",
            "archive_backend": "pax_tar",
            "archive_format": "tar.gz (POSIX PAX)",
            "path_format": get_snapshot_path_format(),
            "capabilities": {
                "install_payload": install_capability,
            },
            "created_at": datetime.now(timezone.utc).isoformat(),
            "profile_path": str(profile_path),
            "app_count": len(packages),
            "packages": sorted(packages),
            "packages_apk": {
                p: package_archives[p].get("apk_payload")
                for p in sorted(packages)
                if package_archives[p].get("apk_payload")
            },
            "archives": manifest_archives,
        }
        manifest_path = op_storage / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

        return {
            "provider": "aot_native",
            "archive_backend": "pax_tar",
            "archive_format": "tar.gz (POSIX PAX)",
            "capabilities": {
                "install_payload": install_capability,
            },
            "app_count": len(packages),
            "packages_proven": len(proven_packages),
            "packages_missing": 0,
            "manifest_path": str(manifest_path),
            "archives": package_archives,
        }
