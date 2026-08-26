"""Package APK and Split-APK capture, discovery, cryptographic certificate extraction, and installation engine for aot-backup (M3)."""
import hashlib
import re
import shlex
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path
from typing import Any

from aot_backup.errors import AotBackupError, ReasonCode
from aot_backup.sanitizer import sanitize_string

_PACKAGE_NAME_REGEX = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")


class ApkManagementError(AotBackupError):
    """Raised when APK capture, verification, or installation fails."""
    def __init__(self, message: str, details: dict[str, Any] | None = None):
        super().__init__(message, reason=ReasonCode.RESTORE_FAILED, state="FAILED", details=details)


def extract_cert_from_apk(apk_path: Path) -> tuple[str | None, list[str], str]:
    """Extract true X.509 signing certificate SHA-256 fingerprint(s) from an APK file.

    Locates the APK Signing Block structurally relative to the ZIP End of Central Directory (EOCD)
    and Central Directory records (supports APK Signature Scheme v2, v3, and v1 X.509 extraction).
    Returns (primary_cert_sha256, all_certs_sha256, description).
    """
    if not apk_path.is_file():
        return None, [], "File not found"

    # 1. Structural APK Signing Block Locator via ZIP EOCD
    try:
        with open(apk_path, "rb") as f:
            f.seek(0, 2)
            file_size = f.tell()

            # Locate EOCD (min 22 bytes, max 65535 + 22 bytes comment)
            max_search = min(file_size, 65535 + 22)
            if max_search < 22:
                return None, [], "Invalid ZIP: file smaller than minimum EOCD"

            f.seek(file_size - max_search)
            tail_data = f.read(max_search)
            eocd_idx = tail_data.rfind(b"PK\x05\x06")
            if eocd_idx == -1:
                return None, [], "Invalid ZIP: no EOCD found"

            # CD offset is at eocd + 16 (uint32)
            cd_offset = struct.unpack("<I", tail_data[eocd_idx + 16:eocd_idx + 20])[0]
            if cd_offset >= 24 and cd_offset <= file_size:
                # Check APK Signing Block magic immediately preceding Central Directory
                f.seek(cd_offset - 16)
                magic = f.read(16)
                if magic == b"APK Sig Block 42":
                    f.seek(cd_offset - 24)
                    block_size = struct.unpack("<Q", f.read(8))[0]
                    block_start = cd_offset - 8 - block_size
                    if 0 <= block_start < cd_offset - 24:
                        f.seek(block_start)
                        first_size = struct.unpack("<Q", f.read(8))[0]
                        if first_size == block_size:
                            pairs_len = block_size - 16 - 8
                            pairs_data = f.read(pairs_len)

                            # Parse ID-value pairs in the verified block
                            offset = 0
                            all_certs: list[str] = []
                            schemes: list[str] = []

                            while offset + 12 <= len(pairs_data):
                                pair_len = struct.unpack("<Q", pairs_data[offset:offset + 8])[0]
                                pair_id = struct.unpack("<I", pairs_data[offset + 8:offset + 12])[0]
                                pair_val = pairs_data[offset + 12:offset + 8 + pair_len]
                                offset += 8 + pair_len

                                if pair_id in (0x7109871a, 0xf05368c0) and len(pair_val) >= 4:
                                    schemes.append("v2" if pair_id == 0x7109871a else "v3")
                                    signers_len = struct.unpack("<I", pair_val[0:4])[0]
                                    signers_data = pair_val[4:4 + signers_len]

                                    s_off = 0
                                    while s_off + 4 <= len(signers_data):
                                        s_len = struct.unpack("<I", signers_data[s_off:s_off + 4])[0]
                                        s_data = signers_data[s_off + 4:s_off + 4 + s_len]
                                        s_off += 4 + s_len

                                        if len(s_data) >= 4:
                                            sd_len = struct.unpack("<I", s_data[0:4])[0]
                                            sd_data = s_data[4:4 + sd_len]
                                            if len(sd_data) >= 4:
                                                d_len = struct.unpack("<I", sd_data[0:4])[0]
                                                certs_off = 4 + d_len
                                                if certs_off + 4 <= len(sd_data):
                                                    certs_len = struct.unpack("<I", sd_data[certs_off:certs_off + 4])[0]
                                                    certs_data = sd_data[certs_off + 4:certs_off + 4 + certs_len]
                                                    c_off = 0
                                                    while c_off + 4 <= len(certs_data):
                                                        c_len = struct.unpack("<I", certs_data[c_off:c_off + 4])[0]
                                                        c_der = certs_data[c_off + 4:c_off + 4 + c_len]
                                                        c_off += 4 + c_len
                                                        fp = hashlib.sha256(c_der).hexdigest()
                                                        all_certs.append(fp)

                            if all_certs:
                                primary = all_certs[0]
                                scheme_str = "/".join(set(schemes))
                                return primary, all_certs, f"APK Signature Scheme {scheme_str}"
    except Exception as e:
        return None, [], f"Structural locator error: {e}"

    # 2. Fallback to v1 (JAR signing) META-INF/*.RSA / *.DSA / *.EC with true X.509 extraction
    try:
        with zipfile.ZipFile(str(apk_path)) as z:
            for name in z.namelist():
                if name.startswith("META-INF/") and (name.endswith(".RSA") or name.endswith(".DSA") or name.endswith(".EC")):
                    pkcs7_bytes = z.read(name)
                    # Extract true X.509 DER certificate via openssl if available
                    cmd = ["openssl", "pkcs7", "-inform", "DER", "-print_certs"]
                    proc = subprocess.run(cmd, input=pkcs7_bytes, capture_output=True, timeout=5.0)
                    if proc.returncode == 0 and b"BEGIN CERTIFICATE" in proc.stdout:
                        # Convert PEM to DER to compute canonical X.509 SHA-256
                        conv = subprocess.run(["openssl", "x509", "-outform", "DER"], input=proc.stdout, capture_output=True, timeout=5.0)
                        if conv.returncode == 0 and conv.stdout:
                            sha256_fp = hashlib.sha256(conv.stdout).hexdigest()
                            return sha256_fp, [sha256_fp], f"v1 JAR Signing ({name})"
    except Exception:
        pass

    return None, [], "No valid cryptographic signing block found"


def parse_package_name_from_axml(axml_data: bytes) -> str | None:
    """Parse AndroidManifest.xml Binary XML (AXML) to extract declared package name.

    Strictly parses the `<manifest package="...">` root tag attribute.
    Returns None if the attribute is missing, malformed, or cannot be deterministically verified.
    """
    if len(axml_data) < 8:
        return None
    res_type, header_size, file_size = struct.unpack("<HHI", axml_data[0:8])
    if res_type != 0x0003:
        return None

    # Chunk 1: String Pool (type 0x0001)
    offset = 8
    if offset + 28 > len(axml_data):
        return None
    chunk_type, chunk_hdr_size, chunk_size = struct.unpack("<HHI", axml_data[offset:offset + 8])
    if chunk_type != 0x0001 or chunk_size <= 0:
        return None

    string_count, style_count, flags, strings_start, styles_start = struct.unpack(
        "<IIIII", axml_data[offset + 8:offset + 28]
    )
    is_utf8 = bool(flags & (1 << 8))

    string_offsets: list[int] = []
    for i in range(string_count):
        off_pos = offset + 28 + i * 4
        if off_pos + 4 > len(axml_data):
            break
        off = struct.unpack("<I", axml_data[off_pos:off_pos + 4])[0]
        string_offsets.append(off)

    strings_data_base = offset + strings_start
    strings: list[str] = []
    for off in string_offsets:
        cur = strings_data_base + off
        if cur >= len(axml_data):
            strings.append("")
            continue
        if is_utf8:
            u8len = axml_data[cur]
            cur += 2 if (u8len & 0x80) else 1
            if cur >= len(axml_data):
                strings.append("")
                continue
            blen = axml_data[cur]
            if blen & 0x80 and cur + 1 < len(axml_data):
                blen = ((blen & 0x7F) << 8) | axml_data[cur + 1]
                cur += 2
            else:
                cur += 1
            s = axml_data[cur:cur + blen].decode("utf-8", errors="replace")
            strings.append(s)
        else:
            if cur + 2 > len(axml_data):
                strings.append("")
                continue
            u16len = struct.unpack("<H", axml_data[cur:cur + 2])[0]
            cur += 2
            s = axml_data[cur:cur + u16len * 2].decode("utf-16le", errors="replace")
            strings.append(s)

    # Search strictly for <manifest package="..."> START_TAG element
    tag_offset = offset + chunk_size
    while tag_offset + 8 <= len(axml_data):
        t_type, t_hdr_size, t_size = struct.unpack("<HHI", axml_data[tag_offset:tag_offset + 8])
        if t_size <= 0:
            break
        if t_type == 0x0102 and tag_offset + 30 <= len(axml_data):  # START_TAG
            name_idx = struct.unpack("<I", axml_data[tag_offset + 20:tag_offset + 24])[0]
            tag_name = strings[name_idx] if name_idx < len(strings) else ""
            if tag_name == "manifest":
                attr_start = struct.unpack("<H", axml_data[tag_offset + 24:tag_offset + 26])[0]
                attr_size = struct.unpack("<H", axml_data[tag_offset + 26:tag_offset + 28])[0]
                attr_count = struct.unpack("<H", axml_data[tag_offset + 28:tag_offset + 30])[0]
                cur_attr = tag_offset + 16 + attr_start
                for _ in range(attr_count):
                    if cur_attr + 20 > len(axml_data):
                        break
                    ns_idx, name_idx, val_idx, a_type, a_data = struct.unpack(
                        "<IIIII", axml_data[cur_attr:cur_attr + 20]
                    )
                    attr_name = strings[name_idx] if name_idx < len(strings) else ""
                    if attr_name == "package" and val_idx < len(strings):
                        cand = strings[val_idx].strip()
                        if _PACKAGE_NAME_REGEX.match(cand):
                            return cand
                    cur_attr += attr_size
        tag_offset += t_size

    # Fail closed if exact <manifest package="..."> attribute is missing
    return None


def parse_package_name_from_apk(apk_path: Path) -> str | None:
    """Read AndroidManifest.xml from an APK zip archive and parse its declared package name."""
    if not apk_path.is_file():
        return None
    try:
        with zipfile.ZipFile(str(apk_path)) as z:
            if "AndroidManifest.xml" in z.namelist():
                axml_data = z.read("AndroidManifest.xml")
                return parse_package_name_from_axml(axml_data)
    except Exception:
        pass
    return None


class PackageApkManager:
    """Manages discovery, capture, and session-based installation of Android base and split APKs."""

    def __init__(self, root_executor: Any | None = None):
        if root_executor is None:
            from aot_backup.providers.neo import RootExecutor
            self.root_executor = RootExecutor()
        else:
            self.root_executor = root_executor

    def discover_package_apks(self, package_name: str) -> tuple[bool, str, dict[str, Any]]:
        """Query Android package manager for all installed APK files (base and splits) and version/signing metadata."""
        if not _PACKAGE_NAME_REGEX.match(package_name):
            return False, f"Invalid package name: '{package_name}'", {}

        # 1. Query APK Paths
        code, stdout, stderr = self.root_executor.run_root_command(
            f"/system/bin/pm path {shlex.quote(package_name)} || /system/bin/cmd package path {shlex.quote(package_name)}"
        )
        if code != 0 or not stdout.strip():
            return False, f"Package '{package_name}' is not installed: {sanitize_string(stderr)}", {}

        raw_apk_paths: list[str] = []
        for line in stdout.splitlines():
            line = line.strip()
            if line.startswith("package:"):
                p = line[len("package:"):].strip()
                if p:
                    raw_apk_paths.append(p)

        if not raw_apk_paths:
            return False, f"No APK paths returned for package '{package_name}'", {}

        # Deduplicate paths deterministically
        unique_paths = list(dict.fromkeys(raw_apk_paths))

        # Robust Base vs Split Identification
        base_candidates: list[str] = []
        split_candidates: list[str] = []

        for p in unique_paths:
            filename = Path(p).name
            if filename == "base.apk":
                base_candidates.append(p)
            else:
                split_candidates.append(p)

        if len(base_candidates) == 1:
            base_apk_path = base_candidates[0]
        elif len(base_candidates) == 0 and len(unique_paths) == 1:
            # Single non-split APK with non-standard base name
            base_apk_path = unique_paths[0]
            split_candidates = []
        elif len(base_candidates) == 0:
            return False, f"No unambiguous base APK found among: {unique_paths}", {}
        else:
            return False, f"Multiple conflicting base APK candidates found: {base_candidates}", {}

        # Validate unique split names and sort deterministically
        split_names = [Path(s).name for s in split_candidates]
        if len(split_names) != len(set(split_names)):
            return False, f"Duplicate split APK filenames detected for '{package_name}': {split_names}", {}

        split_apk_paths = sorted(split_candidates, key=lambda s: Path(s).name)

        # 2. Query Version and Dumpsys Token from dumpsys
        version_code = None
        version_name = None
        dumpsys_token = None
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

            sig_m = re.search(r"signatures:\[([0-9a-fA-F, ]+)\]", d_stdout) or re.search(
                r"signatures=PackageSignatures\{.*signatures:\[([0-9a-fA-F, ]+)\]", d_stdout
            )
            if sig_m:
                dumpsys_token = sig_m.group(1).strip()

            sv_m = re.search(r"apkSigningVersion=(\d+)", d_stdout)
            if sv_m:
                signing_version = int(sv_m.group(1))

        # 3. Extract True Cryptographic Certificate Fingerprint from Base APK
        signing_cert_sha256, all_certs, _ = extract_cert_from_apk(Path(base_apk_path))

        return True, "APKs discovered", {
            "package_name": package_name,
            "base_apk_path": base_apk_path,
            "split_apk_paths": split_apk_paths,
            "version_code": version_code,
            "version_name": version_name,
            "signing_cert_sha256": signing_cert_sha256,
            "all_signing_certs_sha256": all_certs,
            "multi_signer": len(all_certs) > 1,
            "dumpsys_token": dumpsys_token,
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
            self.root_executor.run_root_command(f"cp {shlex.quote(str(base_src))} {shlex.quote(str(base_dest))}")

        if not base_dest.is_file():
            raise ApkManagementError(
                f"Failed to copy base APK for '{package_name}' from {base_src}",
                details={"package": package_name, "source": str(base_src)},
            )

        base_sha = hashlib.sha256(base_dest.read_bytes()).hexdigest()
        base_size = base_dest.stat().st_size

        # Strict Pre-capture package identity verification (fails closed if None or mismatch)
        actual_pkg = parse_package_name_from_apk(base_dest)
        if actual_pkg is None or actual_pkg != package_name:
            raise ApkManagementError(
                f"Package identity verification failed for captured APK of '{package_name}': actual '{actual_pkg}'",
                details={"expected": package_name, "actual": actual_pkg},
            )

        # True certificate SHA-256 fingerprint from copied artifact
        cert_sha256, all_certs, _ = extract_cert_from_apk(base_dest)
        if not cert_sha256:
            cert_sha256 = meta.get("signing_cert_sha256")
            all_certs = meta.get("all_signing_certs_sha256", [])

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
            "signing_cert_sha256": cert_sha256,
            "all_signing_certs_sha256": all_certs,
            "multi_signer": len(all_certs) > 1,
            "dumpsys_token": meta.get("dumpsys_token"),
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
        expected_version_code: int | None = None,
        expected_version_name: str | None = None,
        expected_signing_cert: str | None = None,
    ) -> tuple[bool, str]:
        """Install package and any split APKs via root package manager with session-based installation and post-install proof."""
        if not base_apk.is_file():
            return False, f"Base APK file not found: {base_apk}"

        # 1. Pre-Install Verification of APK Package Identity (Fails Closed if None or Mismatch)
        actual_pkg = parse_package_name_from_apk(base_apk)
        if actual_pkg is None or actual_pkg != package_name:
            return False, f"Pre-install package identity verification failed: APK declares '{actual_pkg}', expected '{package_name}'"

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

        # 2. Strict Post-Install Verification (Fails closed on missing or mismatched values)
        post_found, post_msg, post_meta = self.discover_package_apks(package_name)
        if not post_found:
            return False, f"Post-install check failed: Package '{package_name}' not reported as installed ({post_msg})"

        # Verify versionCode (fails closed if expected is set but observed is missing or different)
        if expected_version_code is not None:
            observed_vc = post_meta.get("version_code")
            if observed_vc is None or observed_vc != expected_version_code:
                return False, (
                    f"Post-install versionCode mismatch for '{package_name}': "
                    f"expected {expected_version_code}, observed {observed_vc}"
                )

        # Verify versionName (fails closed if expected is set but observed is missing or different)
        if expected_version_name is not None:
            observed_vn = post_meta.get("version_name")
            if observed_vn is None or observed_vn != expected_version_name:
                return False, (
                    f"Post-install versionName mismatch for '{package_name}': "
                    f"expected '{expected_version_name}', observed '{observed_vn}'"
                )

        # Verify signing certificate SHA-256 (fails closed if expected is set but observed is missing or different)
        if expected_signing_cert is not None:
            observed_cert = post_meta.get("signing_cert_sha256")
            if observed_cert is None or observed_cert.lower() != expected_signing_cert.lower():
                return False, (
                    f"Post-install signing certificate SHA-256 mismatch for '{package_name}': "
                    f"expected '{expected_signing_cert}', observed '{observed_cert}'"
                )

        return True, "Package successfully installed and verified"
