"""Diagnostic and secret sanitizer for preventing credential leakage."""
import re
from typing import Any, Dict, List, Set, Union

_SENSITIVE_KEY_PATTERNS = {
    "password", "secret", "token", "api_key", "apikey", "auth", "authorization",
    "private_key", "access_token", "refresh_token", "drive_token", "rclone_config_pass"
}

_SENSITIVE_VALUE_REGEXES = [
    re.compile(r"(Bearer\s+)([^\s,;&'\"]+)", re.IGNORECASE),
    re.compile(r"(gho_[A-Za-z0-9_]+)", re.IGNORECASE),
    re.compile(r"(sk-[A-Za-z0-9_\-]+)", re.IGNORECASE),
    re.compile(r"(\"?[\w\-]*(?:password|pass|secret|api_key|apikey|token|access_token|refresh_token)[\w\-]*\"?\s*[:=]\s*\"?)([^\"'\s,;}]+)(\"?)", re.IGNORECASE),
    re.compile(r"(Authorization:\s*token\s+)([^\s,;&'\"]+)", re.IGNORECASE),
]

REDACTED_TEXT = "***REDACTED***"

def sanitize_string(text: str) -> str:
    """Scrub known secret patterns from a string."""
    if not isinstance(text, str):
        return text
    sanitized = text
    # 1. Bearer
    sanitized = re.sub(r"(Bearer\s+)[^\s,;&'\"]+", r"\1" + REDACTED_TEXT, sanitized, flags=re.IGNORECASE)
    # 2. GitHub token
    sanitized = re.sub(r"gho_[A-Za-z0-9_]+", REDACTED_TEXT, sanitized, flags=re.IGNORECASE)
    # 3. Secret key / API key
    sanitized = re.sub(r"sk-[A-Za-z0-9_\-]+", REDACTED_TEXT, sanitized, flags=re.IGNORECASE)
    # 4. Key=Value or "key": "value" pairs
    sanitized = re.sub(
        r"(\"?[\w\-]*(?:password|pass|secret|api_key|apikey|token|access_token|refresh_token)[\w\-]*\"?\s*[:=]\s*\"?)([^\"'\s,;}]+)(\"?)",
        r"\1" + REDACTED_TEXT + r"\3",
        sanitized,
        flags=re.IGNORECASE
    )
    # 5. Authorization: token ...
    sanitized = re.sub(r"(Authorization:\s*token\s+)[^\s,;&'\"]+", r"\1" + REDACTED_TEXT, sanitized, flags=re.IGNORECASE)
    return sanitized

def _is_sensitive_key(key: str) -> bool:
    key_lower = str(key).lower()
    return any(s in key_lower for s in _SENSITIVE_KEY_PATTERNS)

def sanitize_diagnostic_dict(obj: Any) -> Any:
    """Recursively scrub secrets from dictionaries, lists, and primitives."""
    if isinstance(obj, dict):
        result: Dict[str, Any] = {}
        for k, v in obj.items():
            if _is_sensitive_key(str(k)):
                result[k] = REDACTED_TEXT
            else:
                result[k] = sanitize_diagnostic_dict(v)
        return result
    elif isinstance(obj, list):
        return [sanitize_diagnostic_dict(item) for item in obj]
    elif isinstance(obj, str):
        return sanitize_string(obj)
    return obj
