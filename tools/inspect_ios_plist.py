#!/usr/bin/env python3
"""Read-only diagnostic for exported iOS configuration plist files.

This tool does not install profiles, alter backups, supervise devices, enroll MDM,
or change removal protections. It reports what is present in plist exports so a
technician can compare known-good and test-device artifacts.
"""
from __future__ import annotations

import argparse
import plistlib
from pathlib import Path
from typing import Any

INTERESTING_KEYS = {
    "IsSupervised",
    "IsMDMUnremovable",
    "CloudConfigurationDetails",
    "CloudConfigurationSetAsideDetails",
    "ConfigurationURL",
    "ConfigurationWebURL",
    "IsMandatory",
    "PayloadType",
    "PayloadIdentifier",
    "PayloadUUID",
    "PayloadRemovalDisallowed",
    "ServerURL",
    "CheckInURL",
    "Topic",
}


def walk(value: Any, path: str = "$"):
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            if key in INTERESTING_KEYS:
                yield child_path, key, child
            yield from walk(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk(child, f"{path}[{index}]")


def safe_value(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return f"<{type(value).__name__}: {len(value)} item(s)>"
    text = repr(value)
    # Avoid printing potentially sensitive enrollment URLs or tokens in full.
    if isinstance(value, str) and any(word in value.lower() for word in ("token", "secret", "password")):
        return "<redacted>"
    return text


def inspect(path: Path) -> int:
    try:
        with path.open("rb") as stream:
            data = plistlib.load(stream)
    except Exception as exc:
        print(f"ERROR: {path}: {exc}")
        return 2

    print(f"\nFILE: {path}")
    print(f"ROOT TYPE: {type(data).__name__}")
    found = list(walk(data))
    if not found:
        print("No recognized supervision/enrollment/profile keys found.")
    else:
        for location, key, value in found:
            print(f"{location} [{key}] = {safe_value(value)}")
    print("NOTE: Presence of a key in an exported plist does not prove the device enforces it.")
    print("NOTE: This report cannot establish whether Remove Management is blocked.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, help="Exported .plist files to inspect")
    args = parser.parse_args()
    result = 0
    for path in args.files:
        result = max(result, inspect(path))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
