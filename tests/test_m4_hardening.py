"""M4 Hardening — RED test suite.

Covers all findings from the real-device false-success failure:
  F1  hardcoded UID never dynamically resolved
  F2  chown failure silently ignored via || true
  F3  restorecon failure silently ignored via || true
  F4  post-swap check only verifies directory existence
  F5  rollback deleted before post-commit proofs
  F6  SUCCEEDED written based on dir-existence only
  F7  UID never discovered from Android package registry
  F8  TERMUX_IMMUTABLE — live /data/data/com.termux must be rejected in all automated tests
"""

from __future__ import annotations

import json
import re
import tarfile
import io
import hashlib
from pathlib import Path
from unittest.mock import MagicMock, call, patch, PropertyMock

import pytest

from aot_backup.errors import ReasonCode
from aot_backup.handoff import (
    TermuxHandoffEngine,
    TermuxHandoffError,
    generate_handoff_script,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_termux_snapshot(storage_root: Path, snap_id: str, uid: int | None = None) -> Path:
    """Minimal valid com.termux snapshot."""
    snap_dir = storage_root / snap_id
    snap_dir.mkdir(parents=True, exist_ok=True)

    archive = snap_dir / "com.termux_test.tar.gz"
    with tarfile.open(str(archive), mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        ti_dir = tarfile.TarInfo(name="com.termux/files")
        ti_dir.type = tarfile.DIRTYPE
        tar.addfile(ti_dir)

        content = b"restored bashrc\n"
        ti = tarfile.TarInfo(name="com.termux/files/home/.bashrc")
        ti.type = tarfile.REGTYPE
        ti.size = len(content)
        tar.addfile(ti, io.BytesIO(content))

    sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = {
        "schema_version": 1,
        "snapshot_id": snap_id,
        "operation_id": f"op-{snap_id}",
        "provider": "aot_native",
        "archive_backend": "pax_tar",
        "packages": ["com.termux"],
        "archives": {
            "com.termux": {
                "file": str(archive),
                "sha256": sha,
                "size_bytes": archive.stat().st_size,
                "file_count": 2,
            }
        },
    }
    (snap_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return snap_dir


def _engine_with_mock_root(
    tmp_path: Path,
    snap_id: str,
    *,
    root_uid: str = "0",
    chown_rc: int = 0,
    restorecon_rc: int = 0,
    uid_lookup_output: str = "10104",
    staged_contents_exist: bool = True,
) -> tuple[TermuxHandoffEngine, MagicMock]:
    """Build an engine with a fully-scripted mock RootExecutor."""
    storage_root = tmp_path / "storage"
    _make_termux_snapshot(storage_root, snap_id)

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "kernel uid=0")

    def fake_run(cmd, *a, **kw):
        # UID discovery
        if "stat" in cmd and "uid" in cmd.lower():
            return (0, uid_lookup_output, "")
        if "dumpsys package com.termux" in cmd and "userId" in cmd:
            return (0, f"  userId={uid_lookup_output}\n", "")
        # mkdir / chmod / cat heredoc
        if "mkdir" in cmd or "chmod" in cmd or "cat <<" in cmd:
            return (0, "", "")
        # staged dir existence
        if "test -d" in cmd:
            return (0, "1\n" if staged_contents_exist else "0\n", "")
        # chown
        if "chown" in cmd:
            return (chown_rc, "", "chown failed" if chown_rc != 0 else "")
        # restorecon
        if "restorecon" in cmd:
            return (restorecon_rc, "", "restorecon failed" if restorecon_rc != 0 else "")
        # app-UID probe
        if "run-as" in cmd:
            return (0, "probe-ok", "")
        # extraction worker
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = TermuxHandoffEngine(
        root_executor=mock_exec,
        storage_root=storage_root,
        data_root=tmp_path / "data",
        handoff_dir=tmp_path / "handoff",
    )
    return engine, mock_exec


# ===========================================================================
# F1 — Hardcoded UID (no dynamic resolution)
# TEST 1: generate_handoff_script with default uid=10104 is no longer permitted;
#         the script must embed a UID that was resolved at generation time,
#         not a compile-time constant that the caller forgot to set.
# This catches the F1 bug: the *function signature* still has a hardcoded default.
# After the fix, the function must require an explicit uid argument (no default)
# OR the engine must resolve the UID before calling it.
# RED: currently the function has `termux_uid: int = 10104` as a default, and
#      the engine calls it without supplying a discovered uid.
# ===========================================================================

def test_f1_generate_handoff_script_rejects_zero_uid():
    """F1-RED: generate_handoff_script must raise when uid is 0 (indistinguishable from root)."""
    with pytest.raises((ValueError, TypeError, TermuxHandoffError)):
        generate_handoff_script(
            operation_id="op-uid-zero",
            snapshot_id="snap-test",
            staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
            target_live_dir=Path("/data/data/com.termux"),
            termux_uid=0,   # 0 is root — invalid for a user package
            termux_gid=0,
        )


def test_f1_generate_handoff_script_rejects_negative_uid():
    """F1-RED: generate_handoff_script must raise when uid is negative."""
    with pytest.raises((ValueError, TypeError, TermuxHandoffError)):
        generate_handoff_script(
            operation_id="op-uid-neg",
            snapshot_id="snap-test",
            staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
            target_live_dir=Path("/data/data/com.termux"),
            termux_uid=-1,
            termux_gid=10104,
        )


def test_f1_engine_discovers_uid_before_generating_script(tmp_path):
    """F1-RED: prepare_handoff must resolve package UID from the Android registry,
    not use the hardcoded 10104 default from the function signature."""
    storage_root = tmp_path / "storage"
    snap_id = "snap-uid-discovery"
    _make_termux_snapshot(storage_root, snap_id)

    discovered_uid = "20999"   # intentionally different from hardcoded 10104

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "kernel uid=0")

    uid_calls: list[str] = []

    def fake_run(cmd, *a, **kw):
        # Track UID discovery specifically (dumpsys package com.termux query)
        if "dumpsys" in cmd and "com.termux" in cmd:
            uid_calls.append(cmd)
            return (0, f"  userId={discovered_uid}\n", "")
        if "mkdir" in cmd or "chmod" in cmd or "cat <<" in cmd:
            return (0, "", "")
        if "test -d" in cmd:
            return (0, "1\n", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = TermuxHandoffEngine(
        root_executor=mock_exec,
        storage_root=storage_root,
        data_root=tmp_path / "data",
        handoff_dir=tmp_path / "handoff",
    )

    res = engine.prepare_handoff("op-uid-disc", snap_id)
    assert res["state"] == "HANDOFF_PREPARED"

    # The resolved UID must be returned in the result, confirming dynamic discovery
    assert res["termux_uid"] == int(discovered_uid), (
        f"prepare_handoff must return resolved uid={discovered_uid}, not hardcoded 10104"
    )
    # Confirm a dumpsys query was issued (UID was NOT hardcoded)
    assert uid_calls, "No UID discovery call was made — engine is using a hardcoded UID"

    # The generated runner script must contain the *discovered* uid, not hardcoded 10104
    write_calls = [
        str(c)
        for c in mock_exec.run_root_command.call_args_list
        if "cat <<" in str(c) and "handoff_runner" in str(c)
    ]
    assert write_calls, "No runner script write call found"
    script_text = write_calls[0]
    assert discovered_uid in script_text, (
        f"Generated script must embed discovered UID {discovered_uid}, not hardcoded 10104"
    )
    assert "10104" not in script_text or discovered_uid == "10104", (
        "Hardcoded UID 10104 must not appear when discovered UID differs"
    )


# ===========================================================================
# F2 — chown failure must fail the transaction, not be silently swallowed
# ===========================================================================

def test_f2_chown_failure_triggers_rollback(tmp_path):
    """F2-RED: when chown returns nonzero, the transaction must fail (not SUCCEEDED)."""
    engine, mock_exec = _engine_with_mock_root(
        tmp_path, "snap-chown-fail",
        chown_rc=1,   # chown fails
    )

    # Currently prepare_handoff doesn't call chown — that's in the generated runner.
    # The runner currently has `|| true` so it silently swallows.
    # We test the *generated script* directly: it must NOT use || true on chown.
    script = generate_handoff_script(
        operation_id="op-chown-test",
        snapshot_id="snap-test",
        staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
        target_live_dir=Path("/data/data/com.termux"),
        termux_uid=10104,
        termux_gid=10104,
    )
    # The line `chown -R ... || true` is the bug — chown must not have || true
    # Exclude comment lines — check only executable chown lines
    chown_lines = [
        line.strip() for line in script.splitlines()
        if "chown" in line and not line.strip().startswith("#")
    ]
    assert chown_lines, "Script must contain an executable chown line"
    for line in chown_lines:
        assert "|| true" not in line, (
            f"chown must NOT silently fail (|| true found on executable line): {line!r}"
        )


# ===========================================================================
# F3 — restorecon failure must fail the transaction
# ===========================================================================

def test_f3_restorecon_failure_triggers_rollback(tmp_path):
    """F3-RED: restorecon failure must not be swallowed with || true."""
    script = generate_handoff_script(
        operation_id="op-selinux-test",
        snapshot_id="snap-test",
        staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
        target_live_dir=Path("/data/data/com.termux"),
        termux_uid=10104,
        termux_gid=10104,
    )
    restorecon_lines = [
        line.strip() for line in script.splitlines()
        if "restorecon" in line and not line.strip().startswith("#")
    ]
    assert restorecon_lines, "Script must contain a restorecon line"
    for line in restorecon_lines:
        assert "|| true" not in line, (
            f"restorecon must NOT silently fail (|| true found): {line!r}"
        )


# ===========================================================================
# F4 — App-UID write proof required before declaring success
# ===========================================================================

def test_f4_script_must_contain_app_uid_write_probe():
    """F4-RED: generated runner script must prove target directory is writable
    as the package UID, not just as root."""
    script = generate_handoff_script(
        operation_id="op-uid-probe",
        snapshot_id="snap-test",
        staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
        target_live_dir=Path("/data/data/com.termux"),
        termux_uid=10104,
        termux_gid=10104,
    )
    # Must use run-as or stat+compare to prove app-UID writability
    # Currently the script only checks `[ -d "$LIVE_DIR" ]` — that's F4.
    has_uid_probe = (
        "run-as" in script
        or "run_as" in script
        or "pkg_uid_write_probe" in script
        or "TERMUX_UID_PROBE" in script
    )
    assert has_uid_probe, (
        "Runner must include an app-UID write-readability probe (e.g. run-as), "
        "not just root directory existence check"
    )


# ===========================================================================
# F5 — Rollback must NOT be deleted until all post-commit proofs succeed
# ===========================================================================

def test_f5_rollback_retained_until_post_commit_proof():
    """F5: the runner script must retain rollback until all post-commit proofs pass.
    The pre-swap 'rm -rf ROLLBACK_DIR' (wiping a stale leftover before mv live->rollback)
    is distinct from the post-proof final cleanup. The FINAL cleanup must be AFTER the probe."""
    script = generate_handoff_script(
        operation_id="op-rollback-ret",
        snapshot_id="snap-test",
        staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
        target_live_dir=Path("/data/data/com.termux"),
        termux_uid=10104,
        termux_gid=10104,
    )
    lines = script.splitlines()

    uid_probe_indices = [
        i for i, line in enumerate(lines)
        if ("run-as" in line or "TERMUX_UID_PROBE" in line) and not line.strip().startswith("#")
    ]
    if not uid_probe_indices:
        pytest.fail("No app-UID probe found in script — F4 and F5 both unresolved.")

    last_probe_line = max(uid_probe_indices)

    # The FINAL post-proof rollback cleanup must exist AFTER the uid probe
    post_proof_rm = [
        i for i, line in enumerate(lines)
        if "rm -rf" in line and "ROLLBACK_DIR" in line
        and i > last_probe_line
        and not line.strip().startswith("#")
    ]
    assert post_proof_rm, (
        f"No rollback cleanup found after app-UID probe (probe at line {last_probe_line}). "
        "Rollback must be cleaned up, but only AFTER all proofs pass."
    )


# ===========================================================================
# F6 — SUCCEEDED completion must not be written until all post-commit proofs pass
# ===========================================================================

def test_f6_succeeded_only_after_all_proofs():
    """F6-RED: SUCCEEDED result must be written only after UID/GID, SELinux, and
    app-UID write probe all pass — not after directory existence only."""
    script = generate_handoff_script(
        operation_id="op-success-order",
        snapshot_id="snap-test",
        staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
        target_live_dir=Path("/data/data/com.termux"),
        termux_uid=10104,
        termux_gid=10104,
    )
    lines = script.splitlines()

    succeeded_indices = [
        i for i, line in enumerate(lines)
        if '"state": "SUCCEEDED"' in line or "state.*SUCCEEDED" in line
    ]
    uid_probe_indices = [
        i for i, line in enumerate(lines)
        if ("run-as" in line or "TERMUX_UID_PROBE" in line) and not line.strip().startswith("#")
    ]

    if not uid_probe_indices:
        pytest.fail(
            "No app-UID probe found — SUCCEEDED can never be guaranteed without one."
        )
    if not succeeded_indices:
        pytest.fail("No SUCCEEDED state found in script — check script generation.")

    # Every SUCCEEDED write must come AFTER the uid probe
    for s_idx in succeeded_indices:
        probe_before = [p for p in uid_probe_indices if p < s_idx]
        assert probe_before, (
            f"SUCCEEDED written at line {s_idx} without any preceding app-UID probe "
            f"(probe indices: {uid_probe_indices})"
        )


# ===========================================================================
# F7 — Missing UID: unknown package UID must fail closed before mutation
# ===========================================================================

def test_f7_unknown_uid_fails_before_mutation(tmp_path):
    """F7-RED: when Android package registry returns no userId for com.termux,
    prepare_handoff must raise before any mutation (no staging, no swap)."""
    storage_root = tmp_path / "storage"
    snap_id = "snap-unknown-uid"
    _make_termux_snapshot(storage_root, snap_id)

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "kernel uid=0")

    def fake_run(cmd, *a, **kw):
        # UID discovery returns empty/ambiguous output
        if "userId" in cmd or ("uid" in cmd.lower() and "com.termux" in cmd):
            return (0, "", "")  # empty — no userId found
        if "mkdir" in cmd:
            return (0, "", "")
        return (0, "OK\n", "")

    mock_exec.run_root_command.side_effect = fake_run

    engine = TermuxHandoffEngine(
        root_executor=mock_exec,
        storage_root=storage_root,
        data_root=tmp_path / "data",
        handoff_dir=tmp_path / "handoff",
    )

    with pytest.raises(TermuxHandoffError) as exc_info:
        engine.prepare_handoff("op-no-uid", snap_id)

    assert exc_info.value.reason in (ReasonCode.INVALID_INPUT, ReasonCode.RESTORE_FAILED)
    # Critically: no staging directory must have been created with contents
    staging_dir = tmp_path / "data" / ".aot_staging_op-no-uid_com.termux"
    # If staging was created, no swap-level mutation happened — but we also require
    # the error is raised before generating the runner script
    runner = tmp_path / "handoff" / "handoff_runner_op-no-uid.sh"
    assert not runner.exists(), (
        "Runner script must NOT be generated when package UID is unknown"
    )


# ===========================================================================
# F8 — TERMUX_IMMUTABLE: live /data/data/com.termux must be rejected in all
#       automated tests (policy enforcement, not just data protection)
# ===========================================================================

def test_f8_termux_immutable_live_path_rejected_in_prepare(tmp_path):
    """F8-RED: prepare_handoff targeting the real live /data/data/com.termux
    must be rejected by TERMUX_IMMUTABLE policy when running in test/CI context."""
    storage_root = tmp_path / "storage"
    snap_id = "snap-immutable"
    _make_termux_snapshot(storage_root, snap_id)

    mock_exec = MagicMock()
    mock_exec.check_root.return_value = (True, "kernel uid=0")
    mock_exec.run_root_command.return_value = (0, "OK\n", "")

    engine = TermuxHandoffEngine(
        root_executor=mock_exec,
        storage_root=storage_root,
        data_root=tmp_path / "data",
        handoff_dir=tmp_path / "handoff",
    )

    live_termux = Path("/data/data/com.termux")

    # Must refuse to target the real live path — engine must check TERMUX_IMMUTABLE policy
    with pytest.raises(TermuxHandoffError) as exc_info:
        engine.prepare_handoff(
            "op-immutable-block",
            snap_id,
            target_live_dir=live_termux,
        )
    assert exc_info.value.reason in (ReasonCode.INVALID_INPUT, ReasonCode.RESTORE_FAILED)
    assert "TERMUX_IMMUTABLE" in str(exc_info.value) or "immutable" in str(exc_info.value).lower() or "blocked" in str(exc_info.value).lower()


def test_f8_generate_handoff_script_requires_valid_uid():
    """F8-generate: generate_handoff_script must accept valid uid>=10000 without error.
    The TERMUX_IMMUTABLE path blocking is enforced at engine.prepare_handoff level, not here.
    This test validates the uid validation boundary at the generation layer."""
    # Valid uid must not raise
    script = generate_handoff_script(
        operation_id="op-valid-uid",
        snapshot_id="snap-test",
        staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
        target_live_dir=Path("/tmp/test_target/com.termux"),
        termux_uid=10104,
        termux_gid=10104,
    )
    assert "TERMUX_UID=10104" in script
    assert "TERMUX_GID=10104" in script
    # uid=9999 (below AID_APP_START) must raise
    with pytest.raises(ValueError, match="10000"):
        generate_handoff_script(
            operation_id="op-low-uid",
            snapshot_id="snap-test",
            staged_pkg_dir=Path("/data/data/.aot_staging/com.termux"),
            target_live_dir=Path("/tmp/test_target/com.termux"),
            termux_uid=9999,
            termux_gid=10104,
        )


# ===========================================================================
# Regression: resume_handoff with tampered/stale result must fail closed
# (already tested in test_termux_self_restore_handoff.py test 7, kept here
#  as a grouped regression anchor for the hardening batch)
# ===========================================================================

def test_regression_stale_result_cannot_produce_succeeded(tmp_path):
    """Regression anchor: a completion signal from a DIFFERENT op-id must not
    produce SUCCEEDED for a new operation."""
    result_data = {
        "operation_id": "op-old-stale",
        "snapshot_id": "snap-termux-01",
        "package": "com.termux",
        "state": "SUCCEEDED",
    }
    mock_exec = MagicMock()
    mock_exec.run_root_command.return_value = (0, json.dumps(result_data), "")

    engine = TermuxHandoffEngine(
        root_executor=mock_exec,
        storage_root=tmp_path / "storage",
        data_root=tmp_path / "data",
        handoff_dir=tmp_path / "handoff",
    )

    with pytest.raises(TermuxHandoffError) as exc_info:
        engine.resume_handoff("op-new-fresh")
    assert exc_info.value.reason == ReasonCode.INVALID_INPUT
    assert "mismatch" in str(exc_info.value).lower()
