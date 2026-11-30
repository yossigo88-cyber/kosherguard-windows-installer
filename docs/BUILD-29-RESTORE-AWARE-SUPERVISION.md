# Build 29 — restore-aware supervision investigation

## What this build does

Build 29 currently adds a **read-only plist inspection utility** at
`tools/inspect_ios_plist.py`. It helps compare exported configuration and
backup plist artifacts from a test iPhone with known-good artifacts.

It does not install profiles, alter device backups, enroll the device, change
supervision state, or make management non-removable.

## Why this is the first test step

A plist export can contain supervision- or enrollment-related fields without
those fields being authoritative or enforced by iOS. A report of a key such as
`IsMDMUnremovable` is not proof that the phone will block Remove Management.
The actual behavior must be tested on the device, and the device's enforced
management state must be distinguished from values in exported files.

## Run

On Windows with Python 3 installed:

```powershell
py -3 tools/inspect_ios_plist.py .\exports\CloudConfigurationDetails.plist .\exports\CloudConfigurationSetAsideDetails.plist
```

Use the actual paths to plist exports you have. The tool only reads the files
and prints recognized keys. Treat reports as sensitive: enrollment artifacts
can contain device identifiers and server details.

## Device test protocol

1. Use only a device you own or are explicitly authorized to administer.
2. Make an encrypted backup and verify that you can restore the device before
   experimenting with management settings.
3. Record the iOS version, supervision status shown by the device/admin tools,
   installed management profile details, and the exact Remove Management
   behavior before the test.
4. Compare exported artifacts with the same device before and after the
   supported enrollment/configuration procedure.
5. Test removal only with the device owner's informed consent and a recovery
   path. Record the exact on-screen result; do not infer success from a plist
   flag or a profile viewer label.

## Important boundary

This investigation does not implement hidden persistence, exploit-based
enrollment, backup tampering, or a mechanism designed to defeat the device
owner's ability to recover or regain control. Any production non-removable
management must use an Apple-supported, transparent administration model
with appropriate authorization. A successful Build 29 diagnostic run is not
a non-removable-management result.
