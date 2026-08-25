"""Snapshot and archive verification engine for aot-backup (M2)."""
import hashlib
import json
import re
import tarfile
from pathlib import Path
from typing import Any

from aot_backup.apk import extract_cert_from_apk, parse_package_name_from_apk
from aot_backup.errors import AotBackupError, ReasonCode
from aot_backup.providers.neo import _PACKAGE_NAME_REGEX
from aot_backup.sanitizer import sanitize_string

DEFAULT_STORAGE_ROOT = Path("/sdcard/aot_backup/archives")
_SNAPSHOT_ID_REGEX = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")


class VerifyExecutionError(AotBackupError):
    """Raised when snapshot verification fails."""
    def __init__(self, message: str, details: dict[str, Any] | None = None):
        super().__init__(message, reason=ReasonCode.VERIFY_FAILED, state="FAILED", details=details)


class SnapshotVerifier:
    """Rigorous pre-restore and snapshot verification engine with security defenses."""

    def __init__(self, storage_root: Path | None = None):
        self.storage_root = storage_root or DEFAULT_STORAGE_ROOT

    def resolve_snapshot_dir(self, snapshot_id: str) -> tuple[bool, str, Path | None]:
        """Validate snapshot_id syntax and resolve snapshot directory within storage root."""
        if not snapshot_id or not _SNAPSHOT_ID_REGEX.match(snapshot_id):
            return False, f"Invalid snapshot_id syntax: '{snapshot_id}'", None

        # Check direct path or stripped 'snap-' prefix
        candidates = [
            self.storage_root / snapshot_id,
        ]
        if snapshot_id.startswith("snap-"):
            candidates.append(self.storage_root / snapshot_id[5:])

        storage_root_resolved = self.storage_root.resolve()
        for cand in candidates:
            try:
                cand_resolved = cand.resolve()
                if not cand_resolved.is_relative_to(storage_root_resolved):
                    return False, f"Snapshot directory escapes storage root: '{snapshot_id}'", None
                if cand.is_dir():
                    return True, "Snapshot directory resolved", cand
            except Exception as e:
                return False, f"Error resolving snapshot path: {sanitize_string(str(e))}", None

        return False, f"Snapshot directory not found for ID '{snapshot_id}'", None

    def verify_tar_member_security(self, package_name: str, member: tarfile.TarInfo, seen_members: set[str]) -> tuple[bool, str]:
        """Validate security constraints on a single tar archive member (Anti-Traversal & Anti-Escape)."""
        name = member.name
        # 1. Absolute Path Defense
        if name.startswith("/") or name.startswith("\\") or (len(name) > 1 and name[1] == ":"):
            return False, f"Archive member contains forbidden absolute path: '{name}'"

        # 2. Dot-Dot Traversal Defense
        parts = Path(name).parts
        if ".." in parts or "." in parts:
            # Note: Path('.').parts contains '.', but inside relative paths '.' or '..' must be checked
            clean_parts = [p for p in parts if p != "."]
            if ".." in clean_parts:
                return False, f"Archive member contains forbidden directory traversal component: '{name}'"

        # 3. Package Sandbox Isolation Defense
        if not (name == package_name or name.startswith(f"{package_name}/")):
            return False, f"Archive member '{name}' does not belong to package sandbox '{package_name}'"

        # 4. Special File Types Defense
        if member.isdev() or member.isfifo() or member.ischr() or member.isblk():
            return False, f"Archive member contains forbidden special device or FIFO: '{name}'"

        # 5. Symlink Escape Defense
        if member.issym():
            target = member.linkname
            if target.startswith("/") or target.startswith("\\"):
                # Check for PRoot / Linux container guest rootfs absolute symlinks
                if package_name == "com.termux" and ("/containers/" in name or "/rootfs/" in name or "/proot" in name):
                    guest_allowed = ("/usr/", "/bin/", "/sbin/", "/lib", "/etc/", "/var/", "/opt/", "/run", "/tmp", "/dev", "/proc", "/sys", "/root", "/home")
                    if any(target == g or target.startswith(g) for g in guest_allowed):
                        return True, "Container guest symlink valid"

                # Check for Termux ~/storage shared storage symlinks
                if package_name == "com.termux" and (name.startswith("com.termux/files/home/storage") or "/storage/" in name):
                    storage_allowed = ("/storage/emulated/0", "/sdcard", "/storage/")
                    if any(target == s or target.startswith(s) for s in storage_allowed):
                        return True, "Termux storage symlink valid"

                allowed_prefixes = (
                    f"/data/data/{package_name}/",
                    f"/data/data/{package_name}",
                    f"/data/user/0/{package_name}/",
                    f"/data/user/0/{package_name}",
                )
                if not any(target == p or target.startswith(p) for p in allowed_prefixes):
                    return False, f"Symlink member '{name}' points to forbidden absolute target: '{target}'"
            else:
                member_parent = Path(name).parent
                resolved_target = member_parent / target
                norm_parts: list[str] = []
                for part in resolved_target.parts:
                    if part == "." or not part:
                        continue
                    elif part == "..":
                        if norm_parts:
                            norm_parts.pop()
                        else:
                            return False, f"Symlink member '{name}' contains '..' directory traversal escaping sandbox: '{target}'"
                    else:
                        norm_parts.append(part)
                if not norm_parts or norm_parts[0] != package_name:
                    return False, f"Symlink member '{name}' escapes package sandbox: '{target}'"

        # 6. Hardlink Escape Defense
        if member.islnk():
            link_target = member.linkname
            if link_target not in seen_members:
                return False, f"Hardlink member '{name}' points to unknown or unvalidated target: '{link_target}'"

        return True, "Member valid"

    def verify_package_archive(self, package_name: str, archive_path: Path, expected_sha256: str) -> tuple[bool, str, int]:
        """Verify an archive file's presence, SHA-256 checksum, and structural integrity."""
        if not archive_path.is_file():
            return False, f"Archive file not found: {archive_path}", 0

        # 1. Checksum Verification
        sha256_hash = hashlib.sha256()
        try:
            with open(archive_path, "rb") as f:
                while chunk := f.read(65536):
                    sha256_hash.update(chunk)
            actual_digest = sha256_hash.hexdigest()
            if actual_digest != expected_sha256:
                return False, f"SHA-256 mismatch for '{package_name}': expected {expected_sha256}, got {actual_digest}", 0
        except Exception as e:
            return False, f"Error computing SHA-256 for '{package_name}': {sanitize_string(str(e))}", 0

        # 2. Structural & Security Member Verification
        file_count = 0
        seen_members: set[str] = set()
        try:
            with tarfile.open(str(archive_path), mode="r:gz") as tar:
                for member in tar.getmembers():
                    if member.size < 0:
                        return False, f"Corrupted member size for '{member.name}'", 0
                    is_safe, sec_msg = self.verify_tar_member_security(package_name, member, seen_members)
                    if not is_safe:
                        return False, f"Security verification failed for '{package_name}': {sec_msg}", 0
                    seen_members.add(member.name)
                    file_count += 1
            return True, "Archive verified", file_count
        except Exception as e:
            return False, f"Archive corruption or reading error for '{package_name}': {sanitize_string(str(e))}", 0

    def verify_snapshot(self, snapshot_id: str) -> tuple[bool, str, dict[str, Any]]:
        """Perform end-to-end cryptographic, structural, and security verification of a snapshot."""
        # 1. Resolve Snapshot Directory
        is_resolved, res_msg, snapshot_dir = self.resolve_snapshot_dir(snapshot_id)
        if not is_resolved or not snapshot_dir:
            return False, res_msg, {"verify_state": "REJECTED", "error": res_msg}

        # 2. Manifest Verification
        manifest_file = snapshot_dir / "manifest.json"
        if not manifest_file.is_file():
            msg = f"Snapshot manifest not found at {manifest_file}"
            return False, msg, {"verify_state": "REJECTED", "error": msg}

        try:
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception as json_err:
            msg = f"Invalid JSON manifest: {sanitize_string(str(json_err))}"
            return False, msg, {"verify_state": "REJECTED", "error": msg}

        # Validate manifest fields
        manifest_snap_id = manifest_data.get("snapshot_id")
        manifest_op_id = manifest_data.get("operation_id")
        if manifest_snap_id != snapshot_id and f"snap-{manifest_op_id}" != snapshot_id and manifest_op_id != snapshot_id:
            msg = f"Manifest snapshot_id '{manifest_snap_id}' does not match requested '{snapshot_id}'"
            return False, msg, {"verify_state": "REJECTED", "error": msg}

        provider = manifest_data.get("provider", "aot_native")
        backend = manifest_data.get("archive_backend", "pax_tar")
        if provider not in {"aot_native", "neo"}:
            msg = f"Unsupported provider in manifest: '{provider}'"
            return False, msg, {"verify_state": "REJECTED", "error": msg}

        packages = manifest_data.get("packages")
        if not packages or not isinstance(packages, list):
            msg = "Manifest missing valid packages list"
            return False, msg, {"verify_state": "REJECTED", "error": msg}

        for pkg in packages:
            if not isinstance(pkg, str) or not _PACKAGE_NAME_REGEX.match(pkg):
                msg = f"Invalid package name in manifest: '{pkg}'"
                return False, msg, {"verify_state": "REJECTED", "error": msg}

        archives = manifest_data.get("archives", {})
        if not isinstance(archives, dict):
            msg = "Manifest missing valid archives mapping"
            return False, msg, {"verify_state": "REJECTED", "error": msg}

        snapshot_dir_resolved = snapshot_dir.resolve()

        # 3. Verify Every Package Archive
        verified_packages: list[str] = []
        total_files = 0
        total_bytes = 0

        for pkg in packages:
            if pkg not in archives:
                msg = f"Package '{pkg}' declared in packages but missing from archives manifest"
                return False, msg, {"verify_state": "REJECTED", "error": msg}

            pkg_entry = archives[pkg]
            if not isinstance(pkg_entry, dict) or "sha256" not in pkg_entry:
                msg = f"Invalid archive metadata entry for package '{pkg}'"
                return False, msg, {"verify_state": "REJECTED", "error": msg}

            declared_file = pkg_entry.get("file")
            if not declared_file:
                msg = f"Missing archive file path for package '{pkg}'"
                return False, msg, {"verify_state": "REJECTED", "error": msg}

            archive_path = Path(declared_file)
            if not archive_path.is_absolute():
                archive_path = snapshot_dir / archive_path

            # Strict path confinement: archive must reside inside snapshot_dir
            try:
                archive_path_resolved = archive_path.resolve()
                if not archive_path_resolved.is_relative_to(snapshot_dir_resolved):
                    msg = f"Archive path for '{pkg}' escapes snapshot directory: {declared_file}"
                    return False, msg, {"verify_state": "REJECTED", "error": msg}
            except Exception as e:
                msg = f"Error resolving archive path for '{pkg}': {sanitize_string(str(e))}"
                return False, msg, {"verify_state": "REJECTED", "error": msg}

            is_pkg_valid, pkg_msg, count = self.verify_package_archive(
                pkg,
                archive_path,
                expected_sha256=pkg_entry["sha256"],
            )
            if not is_pkg_valid:
                return False, pkg_msg, {"verify_state": "REJECTED", "error": pkg_msg, "failing_package": pkg}

            # 4. Verify APK Payload if Present
            apk_payload = pkg_entry.get("apk_payload") or manifest_data.get("packages_apk", {}).get(pkg)
            if apk_payload and isinstance(apk_payload, dict) and apk_payload.get("has_apk"):
                base_info = apk_payload.get("base_apk")
                if not base_info or not isinstance(base_info, dict) or "file" not in base_info or "sha256" not in base_info:
                    msg = f"Package '{pkg}' has incomplete base_apk payload in manifest"
                    return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                base_apk_path = Path(base_info["file"])
                if not base_apk_path.is_absolute():
                    base_apk_path = snapshot_dir / base_apk_path

                try:
                    base_apk_resolved = base_apk_path.resolve()
                    if not base_apk_resolved.is_relative_to(snapshot_dir_resolved):
                        msg = f"Base APK path for '{pkg}' escapes snapshot directory: {base_info['file']}"
                        return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}
                except Exception as e:
                    msg = f"Error resolving base APK path for '{pkg}': {sanitize_string(str(e))}"
                    return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                if not base_apk_path.is_file():
                    msg = f"Base APK file for '{pkg}' not found at: {base_apk_path}"
                    return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                # Verify Base APK SHA-256
                base_sha = hashlib.sha256(base_apk_path.read_bytes()).hexdigest()
                if base_sha != base_info["sha256"]:
                    msg = f"SHA-256 mismatch for base APK of '{pkg}': expected {base_info['sha256']}, got {base_sha}"
                    return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                # Verify APK Package Identity from AndroidManifest.xml (Fails Closed if None or mismatch)
                actual_pkg = parse_package_name_from_apk(base_apk_path)
                if actual_pkg is None or actual_pkg != pkg:
                    msg = f"APK package identity verification failed for '{pkg}': AndroidManifest declares '{actual_pkg}', expected '{pkg}'"
                    return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                # Verify Signing Certificate SHA-256 if Declared (Fails Closed if None or mismatch)
                declared_cert = apk_payload.get("signing_cert_sha256")
                if declared_cert:
                    actual_cert, _, _ = extract_cert_from_apk(base_apk_path)
                    if actual_cert is None or actual_cert.lower() != declared_cert.lower():
                        msg = f"Signing certificate SHA-256 mismatch for '{pkg}': expected {declared_cert}, got {actual_cert}"
                        return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                # Verify Split APKs
                for split in apk_payload.get("split_apks", []):
                    if not isinstance(split, dict) or "file" not in split or "sha256" not in split:
                        msg = f"Package '{pkg}' has invalid split APK entry in manifest"
                        return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                    split_path = Path(split["file"])
                    if not split_path.is_absolute():
                        split_path = snapshot_dir / split_path

                    try:
                        split_resolved = split_path.resolve()
                        if not split_resolved.is_relative_to(snapshot_dir_resolved):
                            msg = f"Split APK path for '{pkg}' escapes snapshot directory: {split['file']}"
                            return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}
                    except Exception as e:
                        msg = f"Error resolving split APK path for '{pkg}': {sanitize_string(str(e))}"
                        return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                    if not split_path.is_file():
                        msg = f"Split APK file '{split.get('name')}' for '{pkg}' not found at: {split_path}"
                        return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

                    split_sha = hashlib.sha256(split_path.read_bytes()).hexdigest()
                    if split_sha != split["sha256"]:
                        msg = f"SHA-256 mismatch for split APK '{split.get('name')}' of '{pkg}': expected {split['sha256']}, got {split_sha}"
                        return False, msg, {"verify_state": "REJECTED", "error": msg, "failing_package": pkg}

            verified_packages.append(pkg)
            total_files += count
            total_bytes += archive_path.stat().st_size

        # Determine install payload capability
        all_apks_complete = (
            len(verified_packages) > 0
            and all(
                (
                    (archives[p].get("apk_payload") or manifest_data.get("packages_apk", {}).get(p) or {}).get("has_apk") is True
                )
                for p in verified_packages
            )
        )
        install_payload = "COMPLETE" if all_apks_complete else "DATA_ONLY"

        return True, "Snapshot cryptographically, structurally, and securely verified", {
            "verify_state": "VERIFIED",
            "snapshot_id": snapshot_id,
            "provider": provider,
            "archive_backend": backend,
            "install_payload": install_payload,
            "app_count": len(packages),
            "packages_verified": verified_packages,
            "total_files": total_files,
            "total_bytes": total_bytes,
            "manifest_path": str(manifest_file),
        }
