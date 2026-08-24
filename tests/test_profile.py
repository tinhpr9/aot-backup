"""Tests for package profile validation, constraints, and canonicalization."""
import json
import pytest
from aot_backup.profile import (
    validate_profile_dict,
    validate_package_name,
    canonicalize_profile,
    SAFE_MAX_PACKAGES,
)
from aot_backup.errors import InvalidProfileError

VALID_29_PACKAGES = [
    f"com.example.app{i}" for i in range(1, 30)
]

def test_valid_package_name_syntax():
    """Valid Android package syntax should pass."""
    valid_names = [
        "com.example.app",
        "org.mozilla.firefox",
        "com.google.android.gms",
        "a.b.c",
        "com.test_123.app_name",
    ]
    for pkg in valid_names:
        assert validate_package_name(pkg) is True

def test_invalid_package_name_syntax():
    """Invalid Android package names must be rejected."""
    invalid_names = [
        "",
        "com",
        ".com.example",
        "com.example.",
        "1com.example.app",
        "com.example.app-name",  # hyphen not allowed in Android package name
        "com/example/app",
        "../../../etc/passwd",
        "com.example; rm -rf /",
        "com.example`whoami`",
        " com.example.app",
        "com.example.app ",
    ]
    for pkg in invalid_names:
        assert validate_package_name(pkg) is False

def test_exactly_29_valid_packages_accepted():
    """A profile with exactly 29 valid package names must be accepted."""
    assert len(VALID_29_PACKAGES) == 29
    profile = {
        "profile_version": 1,
        "packages": VALID_29_PACKAGES
    }
    result = validate_profile_dict(profile)
    assert result["profile_version"] == 1
    assert len(result["packages"]) == 29

def test_empty_profile_rejected():
    """Empty package list must be rejected fail-closed."""
    profile = {
        "profile_version": 1,
        "packages": []
    }
    with pytest.raises(InvalidProfileError, match="must contain at least 1 package"):
        validate_profile_dict(profile)

def test_duplicate_packages_rejected():
    """Duplicate package names must be rejected."""
    pkgs = ["com.example.app1", "com.example.app2", "com.example.app1"]
    profile = {
        "profile_version": 1,
        "packages": pkgs
    }
    with pytest.raises(InvalidProfileError, match="duplicate"):
        validate_profile_dict(profile)

def test_over_limit_packages_rejected():
    """Package count exceeding SAFE_MAX_PACKAGES must be rejected."""
    assert SAFE_MAX_PACKAGES >= 29
    too_many = [f"com.example.app{i}" for i in range(SAFE_MAX_PACKAGES + 1)]
    profile = {
        "profile_version": 1,
        "packages": too_many
    }
    with pytest.raises(InvalidProfileError, match="exceeds maximum"):
        validate_profile_dict(profile)

def test_malformed_profile_rejected():
    """Non-dict, missing fields, or invalid types must be rejected."""
    bad_profiles = [
        None,
        "not a dict",
        [],
        {"profile_version": "one", "packages": ["com.example.app"]},
        {"profile_version": 1, "packages": "com.example.app"},
        {"profile_version": 2, "packages": ["com.example.app"]},  # unsupported version
        {"packages": ["com.example.app"]},  # missing version
        {"profile_version": 1, "packages": [123, 456]},  # non-string packages
        {"profile_version": 1, "packages": ["com.example.app"], "extra_field": "disallowed"},
    ]
    for bad in bad_profiles:
        with pytest.raises(InvalidProfileError):
            validate_profile_dict(bad)

def test_canonicalize_profile_sorting():
    """Canonicalization must sort package names deterministically and validate."""
    unsorted = ["com.z.app", "com.a.app", "com.m.app"]
    profile = {
        "profile_version": 1,
        "packages": unsorted
    }
    canonical = canonicalize_profile(profile)
    assert canonical["packages"] == ["com.a.app", "com.m.app", "com.z.app"]
