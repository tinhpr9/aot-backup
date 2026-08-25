"""Explicit AOT Native rooted archive provider (POSIX PAX tar.gz, unbounded symlink support, and cryptographic verification)."""
import hashlib
import json
import os
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aot_backup.errors import AotBackupError
from aot_backup.providers.neo import (
    BackupExecutionError,
    RootExecutor,
    RootUnavailableError,
)
from aot_backup.sanitizer import sanitize_string

DEFAULT_DATA_ROOTS = [
    Path("/data/data"),
    Path("/data/user/0"),
    Path("/data/user_de/0"),
]

DEFAULT_STORAGE_ROOT = Path("/sdcard/aot_backup/archives")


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

    def resolve_package_data_dir(self, package_name: str) -> Path | None:
        """Find the root data directory for a given package across known Android mount roots."""
        for root in self.data_roots:
            candidate = root / package_name
            if candidate.exists() and (candidate.is_dir() or candidate.is_symlink()):
                return candidate
        return None

    def archive_package_pax(
        self,
        package_name: str,
        source_dir: Path,
        destination_archive: Path,
    ) -> tuple[str, int, int]:
        """Archive package data using standard POSIX.1-2001 (PAX) format with SHA-256 checksum."""
        tmp_archive = destination_archive.with_suffix(".tmp")
        tmp_archive.parent.mkdir(parents=True, exist_ok=True)

        sha256_hash = hashlib.sha256()
        file_count = 0

        try:
            with tarfile.open(str(tmp_archive), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
                # Add data directory recursively with PAX format
                for root, dirs, files in os.walk(str(source_dir), followlinks=False):
                    for name in dirs + files:
                        full_path = os.path.join(root, name)
                        rel_path = os.path.relpath(full_path, str(source_dir.parent))
                        try:
                            tar.add(full_path, arcname=rel_path, recursive=False)
                            file_count += 1
                        except Exception as add_err:
                            # Log and propagate error
                            raise BackupExecutionError(
                                f"Failed to archive path '{full_path}' in package '{package_name}': {sanitize_string(str(add_err))}",
                                details={"package": package_name, "path": full_path},
                            ) from add_err

            # Compute SHA-256 of the generated compressed archive
            with open(tmp_archive, "rb") as f:
                while chunk := f.read(65536):
                    sha256_hash.update(chunk)

            digest = sha256_hash.hexdigest()
            size_bytes = tmp_archive.stat().st_size

            # Atomic rename from tmp to final archive
            tmp_archive.replace(destination_archive)
            return digest, size_bytes, file_count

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

        # 1. SHA-256 Checksum Verification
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

        # 2. Structural Tar/Gzip Integrity Check
        try:
            with tarfile.open(str(archive_path), mode="r:gz") as tar:
                # Read all members to verify EOF and header integrity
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
        activity_timeout: float = 60.0,
        max_total_timeout: float = 1800.0,
    ) -> dict[str, Any]:
        """Execute non-dry-run backup of all selected packages via Native PAX Archive Engine."""
        # 1. Root Gate
        has_root, root_msg = self.root_executor.check_root()
        if not has_root:
            raise RootUnavailableError(f"Root check failed: {root_msg}", details={"root_check": root_msg})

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
            # Check timeouts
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

            pkg_data_dir = self.resolve_package_data_dir(pkg)
            if not pkg_data_dir:
                missing_packages.append(pkg)
                continue

            archive_name = f"{pkg}_{now_ts}.tar.gz"
            dest_archive = op_storage / archive_name

            digest, size_bytes, file_count = self.archive_package_pax(pkg, pkg_data_dir, dest_archive)

            # Verify immediately after creation
            is_valid, v_msg = self.verify_archive(dest_archive, digest)
            if not is_valid:
                raise BackupExecutionError(
                    f"Generated archive for '{pkg}' failed verification: {v_msg}",
                    details={"package": pkg, "verification_error": v_msg},
                )

            package_archives[pkg] = {
                "file": str(dest_archive),
                "sha256": digest,
                "size_bytes": size_bytes,
                "file_count": file_count,
            }
            proven_packages.add(pkg)
            last_activity_time = time.time()

        # 2. Strict All-or-Nothing Completion Proof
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

        # 3. Write Snapshot Manifest
        manifest_data = {
            "schema_version": 1,
            "snapshot_id": f"snap-{operation_id}",
            "operation_id": operation_id,
            "provider": "aot_native",
            "archive_backend": "pax_tar",
            "archive_format": "tar.gz (POSIX PAX)",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "profile_path": str(profile_path),
            "app_count": len(packages),
            "packages": sorted(packages),
            "archives": package_archives,
        }
        manifest_path = op_storage / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

        return {
            "provider": "aot_native",
            "archive_backend": "pax_tar",
            "archive_format": "tar.gz (POSIX PAX)",
            "app_count": len(packages),
            "packages_proven": len(proven_packages),
            "packages_missing": 0,
            "manifest_path": str(manifest_path),
            "archives": package_archives,
        }
