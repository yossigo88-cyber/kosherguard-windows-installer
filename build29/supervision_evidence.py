#!/usr/bin/env python3
"""Conservative validator for exported iOS supervision/enrollment evidence.

This reads a JSON export; it never communicates with or changes an iPhone.
A PASS validates the supplied fields only, not the authenticity of the export.
"""
from __future__ import annotations
import json
import sys
from pathlib import Path


def inspect_evidence(data: object) -> dict:
    if not isinstance(data, dict):
        return {"status": "INVALID", "errors": ["top-level JSON must be an object"]}
    errors = []
    warnings = []
    source = data.get("source")
    if not isinstance(source, str) or not source.strip():
        errors.append("source must identify where the evidence came from")
    supervised = data.get("is_supervised")
    removable = data.get("is_mdm_removable")
    enrolled = data.get("mdm_enrolled")
    if not isinstance(supervised, bool):
        errors.append("is_supervised must be an explicit boolean")
    if not isinstance(removable, bool):
        errors.append("is_mdm_removable must be an explicit boolean")
    if not isinstance(enrolled, bool):
        errors.append("mdm_enrolled must be an explicit boolean")
    if isinstance(supervised, bool) and isinstance(removable, bool) and isinstance(enrolled, bool):
        if removable is False and (supervised is not True or enrolled is not True):
            errors.append("non-removable MDM evidence requires both supervised=true and mdm_enrolled=true")
        if removable is True:
            warnings.append("evidence says MDM is removable; this does not meet the Build 29 target")
        if enrolled is False:
            warnings.append("device is not currently MDM-enrolled")
        if supervised is False:
            warnings.append("device is not supervised")
    evidence = data.get("evidence", [])
    if not isinstance(evidence, list) or not all(isinstance(x, str) for x in evidence):
        errors.append("evidence must be an array of strings")
    if not errors and not evidence:
        warnings.append("no supporting evidence references supplied")
    passed = not errors and supervised is True and removable is False and enrolled is True
    status = "PASS" if passed else ("INVALID" if errors else "NOT_PROVEN")
    return {
        "status": status,
        "source": source,
        "is_supervised": supervised if isinstance(supervised, bool) else None,
        "is_mdm_removable": removable if isinstance(removable, bool) else None,
        "mdm_enrolled": enrolled if isinstance(enrolled, bool) else None,
        "errors": errors,
        "warnings": warnings,
        "limitations": [
            "The JSON is caller-supplied; this script does not authenticate its origin.",
            "A PASS does not prove iOS will reject removal or that ADE assignment is active.",
            "A backup restore does not itself prove that MDM enrollment is non-removable."
        ]
    }


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("Usage: python supervision_evidence.py evidence.json", file=sys.stderr)
        return 2
    try:
        data = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "INVALID", "errors": [str(exc)]}, indent=2))
        return 2
    result = inspect_evidence(data)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
