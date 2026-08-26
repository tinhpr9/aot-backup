"""Tests for CLI entrypoint, argument parsing, and top-level commands."""
import json
from aot_backup.cli import run_cli
from aot_backup.errors import ReasonCode

def test_cli_version_command_success():
    """Version command returns exit code 0 and valid JSON envelope."""
    code, output = run_cli(["version", "--json"])
    assert code == 0
    data = json.loads(output)
    assert data["schema_version"] == 1
    assert data["operation"] == "version"
    assert data["state"] == "SUCCEEDED"
    assert data["reason"] == "SUCCESS"
    assert "version" in data["details"]
    assert data["details"]["version"] == "0.1.0"

def test_cli_unknown_command_fails_closed():
    """Unknown command must return non-zero exit code and error envelope."""
    code, output = run_cli(["destroy_everything", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["schema_version"] == 1
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_INPUT"

def test_cli_backup_dry_run_scaffolding(tmp_path):
    """Backup dry-run with valid profile returns valid contract envelope."""
    profile_path = tmp_path / "valid_profile.json"
    profile_data = {
        "profile_version": 1,
        "packages": [f"com.example.app{i}" for i in range(1, 30)]
    }
    profile_path.write_text(json.dumps(profile_data), encoding="utf-8")
    
    code, output = run_cli(["backup", "--operation-id", "op-b1", "--profile", str(profile_path), "--dry-run", "--json"])
    assert code == 0
    data = json.loads(output)
    assert data["schema_version"] == 1
    assert data["operation"] == "backup"
    assert data["operation_id"] == "op-b1"
    assert data["state"] == "SUCCEEDED"
    assert data["reason"] == "SUCCESS"
    assert data["details"]["app_count"] == 29

def test_cli_restore_dry_run_scaffolding():
    """Restore command with dry-run returns valid contract envelope."""
    code, output = run_cli(["restore", "--operation-id", "op-r1", "--snapshot-id", "snap-123", "--dry-run", "--json"])
    assert code == 0
    data = json.loads(output)
    assert data["schema_version"] == 1
    assert data["operation"] == "restore"
    assert data["operation_id"] == "op-r1"
    assert data["state"] == "SUCCEEDED"
    assert data["snapshot_id"] == "snap-123"

def test_cli_restore_non_dry_run_fails_closed():
    """Restore non-dry-run fails closed."""
    code, output = run_cli(["restore", "--operation-id", "op-r1", "--snapshot-id", "snap-123", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] in {"FAILED", "REJECTED"}
    assert data["reason"] in {ReasonCode.RESTORE_FAILED.value, "RESTORE_FAILED", "INVALID_INPUT"}

def test_cli_verify_dry_run():
    """Verify command with --dry-run returns SUCCEEDED."""
    code, output = run_cli(["verify", "--snapshot-id", "snap-123", "--dry-run", "--json"])
    assert code == 0
    data = json.loads(output)
    assert data["operation"] == "verify"
    assert data["snapshot_id"] == "snap-123"
    assert data["state"] == "SUCCEEDED"

def test_cli_verify_non_dry_run_fails_closed():
    """Verify non-dry-run fails closed."""
    code, output = run_cli(["verify", "--snapshot-id", "snap-123", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["operation"] == "verify"
    assert data["state"] in {"FAILED", "REJECTED"}
    assert data["reason"] in {ReasonCode.VERIFY_FAILED.value, "VERIFY_FAILED", "INVALID_INPUT"}

def test_cli_status_scaffolding():
    """Status command queries operation status."""
    code, output = run_cli(["status", "--operation-id", "op-unknown-999", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["operation"] == "status"
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_INPUT"

def test_cli_backup_missing_profile():
    """Backup without profile argument returns REJECTED."""
    code, output = run_cli(["backup", "--operation-id", "op-b1", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_INPUT"

def test_cli_backup_invalid_profile_path():
    """Backup with non-existent profile file returns REJECTED."""
    code, output = run_cli(["backup", "--operation-id", "op-b1", "--profile", "/nonexistent/path.json", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_PROFILE"

def test_cli_backup_invalid_profile_json(tmp_path):
    """Backup with invalid JSON in profile returns REJECTED."""
    p = tmp_path / "bad.json"
    p.write_text("invalid json", encoding="utf-8")
    code, output = run_cli(["backup", "--operation-id", "op-b1", "--profile", str(p), "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_PROFILE"

def test_cli_backup_invalid_operation_id():
    """Backup with invalid operation ID returns REJECTED."""
    code, output = run_cli(["backup", "--operation-id", "bad id with space", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_INPUT"

def test_cli_restore_invalid_operation_id():
    """Restore with invalid operation ID returns REJECTED."""
    code, output = run_cli(["restore", "--operation-id", "bad;id", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_INPUT"

def test_cli_status_invalid_operation_id():
    """Status with invalid operation ID returns REJECTED."""
    code, output = run_cli(["status", "--operation-id", "bad id", "--json"])
    assert code != 0
    data = json.loads(output)
    assert data["state"] == "REJECTED"
    assert data["reason"] == "INVALID_INPUT"
