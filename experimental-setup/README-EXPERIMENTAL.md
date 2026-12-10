# KosherGuard experimental supervised setup trial

This is SOURCE, not a compiled EXE and not a verified working iPhone installer.

## Scope

One already-paired, already-supervised iPhone 8 (iPhone10,1 or iPhone10,4), iOS 16.7.16 only. The source implements an explicit trial path through selective capture, independent MBDB staging, audited system-file restore request, and one observed manual reboot. Missing existing certificate/organization/mandatory/source state is rejected, not fabricated.

The experimental path is distinct from the strict offline preparer. User consent and the reviewed server snippet do not set `entrypoint_contract_verified=True`. The program does not contact the enrollment endpoint to collect a profile or enrollment secret.

## Major unproven claims

No real Windows build, installed dependency test, real-phone restore, data-retention test, successful setup handoff, non-ABM enrollment, server check-in, or non-removable management has been established in this source package. Unit tests use synthetic device identity, certificate/keybag fixtures and fake native I/O; they do not prove those claims. The complete native library is not installed in the source-development environment; restore tests include clearly attributed pinned method-body excerpts with service doubles.

A returned restore protocol success or observed reboot is NOT proof that MDM installed. Do not use this on a primary phone. System-file restoration can fail or cause data loss despite no explicit erase command. Preserving settings and not requesting removal is not a no-data-loss guarantee.

## Build on Windows

Use Python 3.12, a normal non-administrator account and the provided Build-Windows.cmd. The script creates a new project-local build environment, downloads direct pinned dependencies (transitive dependencies are not hash-locked), runs offline tests, builds a directory-form EXE package, and runs only its static --self-check. It does not connect to USB or start a trial. It does not bypass PowerShell policy, install device drivers or modify the firewall.

An online Windows workflow may perform the same source tests and packaging in a temporary Windows build environment. It must be explicitly manually started and must not deploy, publish a release, use repository secrets, or start a device trial. The whole EXE output folder is required, not only the EXE.

## Trial controls after a successful Windows build

Launching the application performs no native/device action. The trial button is separate from the optional read-only check. Before an experiment, the owner must explicitly permit deriving only staged Status.IsFullBackup=False, approve selective capture, acknowledge a separately checked complete recovery backup and its unverified usability, then separately approve one experimental system-file restore.

The selective capture is NOT a recovery backup. It may transfer extra device data before pruning. The original capture is retained unchanged. Staged Info/Manifest bytes are preserved exactly; no old version fields or keybag are manufactured. Windows must already have working phone USB support and the phone must already be paired; this program does not create trust/pairing.

## No automatic repetition

Local data is kept under the Windows user's LOCALAPPDATA/KosherGuard-Experimental-Setup directory. Separate persistent per-device hashed guard folders retain capture and restore attempt markers. These are not under each new attempt's temporary directory. A failed capture or cancelled pre-restore trial conservatively requires manual review before capture again. Any uncertain post-restore-marker failure is DO NOT REPEAT. There is no reset-marker or retry button, and the application never deletes those markers.

The audited transport requires exactly one matching restore request and returned terminal protocol completion; silent no-op returns cannot count as success. Restore requests automatic reboot=False, current-settings preservation=True, remove-unrestored-items=False, skip app reinstall=True and explicit experimental system-files=True. The pinned dependency may remove a stale RestoreApplications.plist even with skip-apps; that ancillary mutation is not a safety guarantee. The reboot observer is armed before one explicit restart.

## Reports

Only bounded state/reason fields are exported, without device serial/UDID, certificates, organization identifiers, arbitrary exception strings or enrollment secrets. Reports never claim proven enrollment/data retention/removal. Save is explicit and refuses to overwrite existing files. Original capture data remains local and may contain private device metadata; do not post it publicly.

The read-only check report includes a bounded `stage` field (`platform`, `dependency`, `usb_discovery`, `connect`, `state_query` or `complete`) naming the step a blocked check reached, plus two added bounded reason flags: `usb_service_unavailable` (the Windows USB/Apple device service or usbmux connection failed) and `device_identity_invalid`. A blocked trial similarly reports one of `DEVICE_PREFLIGHT_USB_REJECTED`, `DEVICE_PREFLIGHT_CONNECT_REJECTED` or `DEVICE_PREFLIGHT_STATE_REJECTED`. These identify the failing stage only; they add no device data to any report.

## Source check performed

142 offline tests passed in the source-development environment before creation of this package. This is not a Windows or device-test result. See TEST-RESULTS.txt for the actual run.
