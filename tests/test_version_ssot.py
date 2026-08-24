"""Tests verifying single source of truth for versioning."""
import json
from pathlib import Path
import pytest
from aot_backup.version import get_version, get_schema_version, get_version_info

REPO_ROOT = Path(__file__).resolve().parent.parent

def test_version_ssot_loads_from_version_json():
    """Version metadata must match version.json exactly."""
    version_file = REPO_ROOT / "version.json"
    assert version_file.exists(), "version.json must exist at repo root"
    
    with open(version_file, "r", encoding="utf-8") as f:
        data = json.load(f)
        
    assert get_version() == data["version"]
    assert get_schema_version() == data["schema_version"]
    assert get_version_info()["name"] == data["name"]

def test_no_hardcoded_version_drift():
    """Verify that Python source files do not contain hardcoded version literals that drift."""
    src_dir = REPO_ROOT / "src" / "aot_backup"
    for py_file in src_dir.glob("*.py"):
        if py_file.name == "version.py":
            continue
        content = py_file.read_text(encoding="utf-8")
        assert "0.1.0" not in content, f"Hardcoded version found in {py_file.name}, must use version.py SSOT"
