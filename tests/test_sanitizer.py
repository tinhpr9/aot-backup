"""Tests for secret scrubbing and diagnostic detail sanitization."""
import pytest
from aot_backup.sanitizer import sanitize_diagnostic_dict, sanitize_string

def test_sanitize_string_masks_sensitive_patterns():
    """String sanitizer must scrub bearer tokens, passwords, and private keys."""
    raw_strings = [
        ("Bearer gho_1234567890abcdef1234567890abcdef", "Bearer ***REDACTED***"),
        ("password=supersecretpassword123", "password=***REDACTED***"),
        ("api_key: sk-1234567890abcdef1234567890abcdef", "api_key: ***REDACTED***"),
        ("client_secret=secretvalue12345", "client_secret=***REDACTED***"),
        ("Authorization: token abcdef123456", "Authorization: ***REDACTED***"),
    ]
    for raw, expected_contain in raw_strings:
        sanitized = sanitize_string(raw)
        assert "***REDACTED***" in sanitized
        assert "supersecretpassword123" not in sanitized
        assert "gho_1234567890abcdef1234567890abcdef" not in sanitized

def test_sanitize_dict_recursively_scrubs_keys_and_values():
    """Dict sanitizer must redact sensitive keys and sanitize string values."""
    sensitive_dict = {
        "device_id": "device-01",
        "access_token": "secret_token_123",
        "api_key": "sk-999999",
        "nested": {
            "password": "mypassword",
            "log": "Authentication failed with token gho_secrettoken",
            "normal_field": "ok_value"
        },
        "safe_list": [
            "normal_item",
            "Bearer gho_list_secret"
        ]
    }
    cleaned = sanitize_diagnostic_dict(sensitive_dict)
    
    assert cleaned["device_id"] == "device-01"
    assert cleaned["access_token"] == "***REDACTED***"
    assert cleaned["api_key"] == "***REDACTED***"
    assert cleaned["nested"]["password"] == "***REDACTED***"
    assert "gho_secrettoken" not in cleaned["nested"]["log"]
    assert "***REDACTED***" in cleaned["nested"]["log"]
    assert cleaned["nested"]["normal_field"] == "ok_value"
    assert cleaned["safe_list"][0] == "normal_item"
    assert "***REDACTED***" in cleaned["safe_list"][1]
    assert "gho_list_secret" not in cleaned["safe_list"][1]
