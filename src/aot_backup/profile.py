"""Package profile schema, validation, and canonicalization."""
import re
from typing import Any, Dict, List
from aot_backup.errors import InvalidProfileError

# Android package name regex: segment starts with letter, followed by alphanumeric/underscore. Minimum 2 segments.
_PACKAGE_NAME_REGEX = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")

# Safe bounded package limit (must be >= 29)
SAFE_MAX_PACKAGES = 100

def validate_package_name(pkg: str) -> bool:
    """Validate Android package name syntax."""
    if not isinstance(pkg, str) or not pkg or len(pkg) > 128:
        return False
    return bool(_PACKAGE_NAME_REGEX.match(pkg))

def validate_profile_dict(data: Any) -> Dict[str, Any]:
    """Validate profile dictionary structure, types, package syntax, and constraints."""
    if not isinstance(data, dict):
        raise InvalidProfileError("Profile payload must be a JSON object")
    
    # Check allowed fields only
    allowed_keys = {"profile_version", "packages", "description"}
    for k in data.keys():
        if k not in allowed_keys:
            raise InvalidProfileError(f"Disallowed field in profile: {k}")
            
    # Check profile_version
    version = data.get("profile_version")
    if version != 1:
        raise InvalidProfileError(f"Unsupported profile_version: {version}, expected 1")
        
    packages = data.get("packages")
    if not isinstance(packages, list):
        raise InvalidProfileError("Profile 'packages' field must be a list")
        
    if len(packages) < 1:
        raise InvalidProfileError("Profile must contain at least 1 package")
        
    if len(packages) > SAFE_MAX_PACKAGES:
        raise InvalidProfileError(f"Package count ({len(packages)}) exceeds maximum allowed ({SAFE_MAX_PACKAGES})")
        
    seen: set[str] = set()
    for pkg in packages:
        if not isinstance(pkg, str):
            raise InvalidProfileError(f"Package entry must be a string, got {type(pkg).__name__}")
        if not validate_package_name(pkg):
            raise InvalidProfileError(f"Invalid Android package syntax: '{pkg}'")
        if pkg in seen:
            raise InvalidProfileError(f"Found duplicate package in profile: '{pkg}'")
        seen.add(pkg)
        
    return data

def canonicalize_profile(data: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and return a canonically formatted profile with sorted packages."""
    validated = validate_profile_dict(data)
    sorted_packages = sorted(list(validated["packages"]))
    result: Dict[str, Any] = {
        "profile_version": validated["profile_version"],
        "packages": sorted_packages
    }
    if "description" in validated:
        result["description"] = validated["description"]
    return result
