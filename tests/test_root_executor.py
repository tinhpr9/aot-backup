"""TDD and adversarial tests for Android kernel root detection and su hardening."""
from unittest.mock import MagicMock, patch

import pytest

from aot_backup.providers.neo import (
    RootExecutor,
    RootUnavailableError,
    get_current_process_kernel_uid,
    verify_su_kernel_uid,
)


def test_get_current_process_kernel_uid_parses_status():
    """TEST 1: get_current_process_kernel_uid extracts effective kernel UID correctly."""
    mock_content = "Name:\tsh\nUid:\t10104\t10104\t10104\t10104\nGid:\t10104\t10104\t10104\t10104\n"
    from unittest.mock import mock_open
    with patch("builtins.open", mock_open(read_data=mock_content)):
        uid = get_current_process_kernel_uid()
        assert uid == 10104


def test_verify_su_kernel_uid_accepts_uid_zero():
    """TEST 2: verify_su_kernel_uid accepts candidate only if process runs as kernel UID 0."""
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
            stderr="",
        )
        assert verify_su_kernel_uid("/system/bin/su") is True


def test_verify_su_kernel_uid_rejects_non_zero_kernel_uid():
    """TEST 3: verify_su_kernel_uid rejects candidates running under non-zero kernel UID (e.g. PRoot su)."""
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Uid:\t10104\t10104\t10104\t10104\nGid:\t10104\t10104\t10104\t10104\n",
            stderr="",
        )
        assert verify_su_kernel_uid("/usr/bin/su") is False


def test_check_root_fails_when_userspace_euid_0_but_kernel_uid_nonzero():
    """TEST 4: check_root fails closed when process has PRoot euid=0 but kernel UID != 0 and no Android su."""
    RootExecutor._cached_su_bin = None
    with patch("aot_backup.providers.neo.get_current_process_kernel_uid", return_value=10104), \
         patch("aot_backup.providers.neo.verify_su_kernel_uid", return_value=False), \
         patch("shutil.which", return_value=None):
        has_root, msg = RootExecutor.check_root()
        assert has_root is False
        assert "Android kernel root unavailable" in msg
        assert "10104" in msg
    RootExecutor._cached_su_bin = None


def test_find_su_binary_discovers_and_caches_verified_android_su():
    """TEST 5: find_su_binary accepts verified Android su and caches it."""
    RootExecutor._cached_su_bin = None

    def fake_which(cmd):
        if cmd == "/system/xbin/su":
            return "/system/xbin/su"
        return None

    with patch("shutil.which", side_effect=fake_which), \
         patch("aot_backup.providers.neo.verify_su_kernel_uid", return_value=True):
        su_bin = RootExecutor.find_su_binary(force_recheck=True)
        assert su_bin == "/system/xbin/su"
        assert RootExecutor._cached_su_bin == "/system/xbin/su"
    RootExecutor._cached_su_bin = None


def test_run_root_command_under_proot_uses_verified_su():
    """TEST 6: run_root_command under PRoot non-zero kernel UID executes command via su -c."""
    RootExecutor._cached_su_bin = "/system/bin/su"

    with patch("aot_backup.providers.neo.get_current_process_kernel_uid", return_value=10104), \
         patch("aot_backup.providers.neo.verify_su_kernel_uid", return_value=True), \
         patch("shutil.which", return_value="/system/bin/su"), \
         patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="Success\n", stderr="")

        code, stdout, stderr = RootExecutor.run_root_command("pm uninstall com.example")
        assert code == 0
        assert stdout == "Success\n"
        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]
        assert args[0] == "/system/bin/su"
        assert args[1] == "-c"
        assert "pm uninstall com.example" in args[2]
    RootExecutor._cached_su_bin = None


def test_run_root_command_under_kernel_uid_0_uses_direct_sh():
    """TEST 7: run_root_command under real kernel UID 0 uses direct sh -c."""
    with patch("aot_backup.providers.neo.get_current_process_kernel_uid", return_value=0), \
         patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="Success direct\n", stderr="")

        code, stdout, stderr = RootExecutor.run_root_command("ls /data")
        assert code == 0
        assert stdout == "Success direct\n"
        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]
        assert args == ["sh", "-c", "ls /data"]


def test_run_root_command_raises_root_unavailable_when_no_su():
    """TEST 8: run_root_command raises RootUnavailableError when kernel UID != 0 and no Android su."""
    RootExecutor._cached_su_bin = None

    with patch("aot_backup.providers.neo.get_current_process_kernel_uid", return_value=10104), \
         patch("aot_backup.providers.neo.verify_su_kernel_uid", return_value=False), \
         patch("shutil.which", return_value=None):
        with pytest.raises(RootUnavailableError) as exc_info:
            RootExecutor.run_root_command("pm uninstall com.example")
        assert "Android kernel root unavailable" in str(exc_info.value)
    RootExecutor._cached_su_bin = None


def test_cached_su_invalidated_when_subsequent_verification_fails():
    """TEST 9: Cached su binary is invalidated if verify_su_kernel_uid subsequently returns False."""
    RootExecutor._cached_su_bin = "/system/bin/su"

    with patch("shutil.which", return_value="/system/bin/su"), \
         patch("aot_backup.providers.neo.verify_su_kernel_uid", return_value=False):
        su_bin = RootExecutor.find_su_binary()
        assert su_bin is None
        assert RootExecutor._cached_su_bin is None
