# KosherGuard Build 30 — Build 15 MDM lock diagnostics

This is a Windows test build on a branch rooted at the exact Build 15 commit. It preserves the original Build 15 source archive and carries forward the later USB/MDM setup engine from the Build 24 line. It keeps the normal KosherGuard MDM enrollment path and adds clearer experiments and failure reporting around removal resistance.

## What this build tests

- The locked MDM enrollment profile with `PayloadRemovalDisallowed`.
- The profile-removal-password experiment.
- The one-profile timing experiment while Setup Assistant is still incomplete.
- MDM profile-shape tests (locked MDM alone, locked MDM plus restrictions, payload-level flags, interactive installation, and install-over-existing).
- A readback test for `IsMDMUnremovable` and `ConfigurationSource`.
- Interactive keyless profile tests and a separate restrictions-profile control.

The app records the exact install outcome, ProfileList before/after, cloud-configuration values, and relevant iOS profile-management log lines. It labels a profile as installed separately from proving that it cannot be removed.

## Important distinction

Build 15's development notes record that iOS rejected a locked MDM profile with the response: **“A profile containing an MDM payload must be removable.”** Build 12 therefore installed the MDM payload as removable and tested a separate restrictions profile. Build 30 does not hide that result or claim that setting a plist key guarantees a lock.

The Tech Lockdown/GenTech investigation suggests that their stronger behavior may depend on the device's enrollment source and server assignment, not just a different MDM profile key. The test reports `ConfigurationSource` so we can compare that hypothesis against the actual iPhone state. The exact GenTech implementation remains unconfirmed.

## How to test

1. Use only your own spare iPhone or a device whose owner has explicitly authorized this test.
2. Back up anything important before any setup flow that explicitly says it will erase the phone.
3. Connect the phone by USB, unlock it, and tap Trust if prompted.
4. For an already-supervised phone, open **MDM install-shape tests**. Those tests do not erase the phone, but most temporarily remove the current KosherGuard MDM profile before testing a new shape. Use **RESTORE** afterward to reinstall the standard enrollment profile.
5. Copy the complete report after each test. Do not call a profile non-removable just because ProfileList shows it.
6. To verify a successful install, inspect Settings → General → VPN & Device Management. If Remove Management is shown, inspect only the first prompt and cancel. Do not confirm removal.

The separate MobileBackup2 no-erase supervision/replacement experiment is intentionally excluded from this build.

## Build validation

GitHub Actions builds the unsigned Windows executable and runs the mocked unit tests plus the packaged Tkinter/import self-test. These checks do not touch a physical iPhone and do not prove that iOS accepts the enrollment profile. Real-device validation is still required.

## Recovery

The **RESTORE** test puts the normal KosherGuard MDM enrollment profile back. If that step fails, keep the phone connected, save the full local log, and use the normal owner recovery process. Do not repeat an erase or attempt a second setup based on an ambiguous screen.


## Build 32 — MDM-only package utility

Build 32 adds **MDM-only package export and integrity validation** in the Windows app. The `.kgpkg` archive contains only a manifest describing the KosherGuard enrollment endpoints and profile identifier. It does not contain a phone backup, personal data, a device identity, a live SCEP challenge, or an enrollment secret. A fresh profile must still be obtained from the KosherGuard server when an enrollment is performed.

This package is a transport/metadata container, **not an Apple enrollment authorization**. It cannot assign a device to Automated Device Enrollment (ADE), change the device's enrollment source, or make manually installed MDM non-removable. Build 32 therefore does not claim non-removability based on package creation or successful integrity validation. Confirm the actual enrollment source and device-reported management state separately.

The package tools do not connect to or change an iPhone. The existing phone setup flows remain separate and may have their own erase/installation effects; read each confirmation screen before proceeding.

CI runs the Python unit tests, packages the Windows EXE, checks its PE header, and runs the app's existing preview self-test. These checks do not prove the EXE works on a physical PC or that an iPhone has non-removable MDM.
