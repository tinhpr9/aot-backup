"""Single Source of Truth (SSOT) for version and schema information."""
import json
from pathlib import Path
from typing import Any, Dict

_CACHED_VERSION_INFO: Dict[str, Any] | None = None

def _find_version_file() -> Path:
    # 1. Check direct ancestor dirs for version.json (repo root)
    current = Path(__file__).resolve().parent
    for _ in range(4):
        candidate = current / "version.json"
        if candidate.is_file():
            return candidate
        current = current.parent
    # Fallback to module-adjacent version.json
    return Path(__file__).resolve().parent / "version.json"

def get_version_info() -> Dict[str, Any]:
    """Retrieve the parsed version metadata dictionary from version.json."""
    global _CACHED_VERSION_INFO
    if _CACHED_VERSION_INFO is None:
        version_file = _find_version_file()
        if not version_file.is_file():
            raise FileNotFoundError(f"Canonical version.json not found at {version_file}")
        with open(version_file, "r", encoding="utf-8") as f:
            _CACHED_VERSION_INFO = json.load(f)
    return _CACHED_VERSION_INFO

def get_version() -> str:
    """Return canonical semantic version string."""
    return str(get_version_info()["version"])

def get_schema_version() -> int:
    """Return canonical schema version integer."""
    return int(get_version_info()["schema_version"])

def get_snapshot_path_format() -> str:
    """Return the canonical snapshot path-format identifier."""
    value = get_version_info().get("snapshot_path_format")
    if not isinstance(value, str) or not value:
        raise ValueError("Canonical snapshot_path_format is missing or invalid in version.json")
    return value
