"""KosherGuard MDM-only package format.

The package stores policy/enrollment metadata only. It never contains an iPhone
backup, personal data, device identity, SCEP challenge, or enrollment secret.
At apply time the installer obtains a fresh enrollment profile from KosherGuard.
This wrapper cannot grant Apple's ADE authorization or make manual enrollment
non-removable; the device must report that status independently.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import zipfile
from pathlib import Path

FORMAT = "kosherguard-mdm-package"
VERSION = 1
MANIFEST_NAME = "manifest.json"
REQUIRED = {
    "format": FORMAT,
    "version": VERSION,
    "profile_identifier": "com.mdm.enroll",
    "mdm_server": "https://mdm.kosherguard.xyz/mdm",
    "checkin_server": "https://mdm.kosherguard.xyz/checkin",
    "scep_server": "https://mdm.kosherguard.xyz/scep",
    "personal_device_data": False,
    "contains_enrollment_secret": False,
    "requires_fresh_server_profile": True,
}


def manifest_bytes() -> bytes:
    return (json.dumps(REQUIRED, sort_keys=True, indent=2) + "\n").encode("utf-8")


def create_package(destination: str | Path) -> Path:
    """Create a reusable MDM-only package; no phone connection or backup is used."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = manifest_bytes()
    manifest = json.loads(payload)
    manifest["manifest_sha256"] = hashlib.sha256(payload).hexdigest()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(MANIFEST_NAME, json.dumps(manifest, sort_keys=True, indent=2) + "\n")
    return target


def inspect_package(source: str | Path) -> dict:
    """Validate package structure and return its manifest without applying it."""
    with zipfile.ZipFile(source, "r") as archive:
        if archive.namelist() != [MANIFEST_NAME]:
            raise ValueError("Unexpected package contents; only the MDM manifest is allowed.")
        manifest = json.loads(archive.read(MANIFEST_NAME))
    digest = manifest.pop("manifest_sha256", None)
    canonical = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if not isinstance(digest, str) or not hmac.compare_digest(
        digest, hashlib.sha256(canonical).hexdigest()
    ):
        raise ValueError("MDM package manifest integrity check failed.")
    if manifest != REQUIRED:
        raise ValueError("MDM package does not match the current KosherGuard enrollment definition.")
    return manifest
