# Build 29 — restore-aware supervision investigation

**Status: source-level implementation and CI test package; not an iPhone installer and not proof of non-removability.**

## Why the restore path is now part of the investigation

The user's earlier examination of Tech Lockdown Supervised Mode Manager reported all of the following:

- Windows install directory: `%LOCALAPPDATA%\Supervised Mode Manager`, with `supervised.exe` and `uninstalled.exe`.
- Extracted strings reportedly included supervision API endpoints, Apple backup/restore components, and the identifier `IsMDMUnremovable`.
- A previous analysis noted USB device communication, `usbmuxd`, lockdown, MobileBackup2, AFC, a bundled “Tech Lockdown Enrollment Supervisor” certificate, and backend calls described as supervision lookup/complete.
- The MDM profile itself had `com.apple.mdm`, `AccessRights=8191`, Tech Lockdown check-in/server URLs, and `CheckOutWhenRemoved=true`; it did not contain `PayloadRemovalDisallowed=true`. iMazing reported User Removable=Yes even though Settings > Remove Management did not remove it.
- The user's phone displayed “Supervised by Tech Lockdown.”

These observations make a **two-stage architecture** a plausible lead: a Windows helper establishes or repairs device supervision through an Apple device/restore workflow, then the MDM service enrolls/manages the device and can report whether its enrollment is non-removable. The exact sequence and source of authority remain unverified. Strings in an executable are leads, not proof of a call path or successful behavior.

## Competing hypotheses to test

1. **ADE / activation-time configuration.** The device is assigned to an organization's Automated Device Enrollment service; after erase/activation, Apple returns a supervised enrollment profile whose `is_mdm_removable` is false. This is the documented supported mechanism for non-removable MDM enrollment.
2. **Apple Configurator supervision preparation.** A supported preparation flow supervises an eligible device; enrollment/removability depends on the MDM enrollment method and device assignment. This alone does not establish a permanent non-removable third-party MDM enrollment for a personal device.
3. **Backup/restore-assisted bootstrap.** The Windows utility uses MobileBackup2 or related device services to restore configuration/activation-related state, then calls a vendor backend to look up/complete supervision. This is plausible given the reported strings but must not be assumed to work or to be supported.
4. **Server-side enforcement / re-enrollment.** The management service may detect unenrollment, update a device record, or guide/retrigger enrollment. A no-op Remove Management button is not by itself evidence that iOS rejected removal or that the MDM payload was cryptographically locked.

## Build 29 implementation boundary

Build 29 adds a local evidence validator. It can check exported device/backup evidence for supervision and non-removability indicators and produce an explicit verdict. It does **not**:
- modify an Apple backup to forge supervision or MDM state;
- write undocumented activation records or alter protected system state;
- bypass Apple's activation, ADE assignment, or enrollment authorization;
- claim that a plist flag in a manually installed profile can make it non-removable;
- erase, restore, enroll, unenroll, or issue commands to a connected iPhone.

The actual Windows installer source is stored in historical ZIP snapshots in the repository. Before changing its device-operation path, the selected snapshot must be extracted, reviewed, and tests run against that exact source. The prior workflow's `Get-ChildItem '*installer-source.zip' | Select-Object -First 1` is ambiguous because it does not explicitly identify a source snapshot; Build 29's build workflow must select a pinned archive.

## Run

```sh
python -m unittest discover -s build29/tests -v
python build29/supervision_evidence.py path/to/evidence.json
```

Example evidence format:

```json
{
  "source": "device-info-export",
  "is_supervised": true,
  "is_mdm_removable": false,
  "mdm_enrolled": true,
  "evidence": ["supervision state read from a device-management export"]
}
```

A PASS means only that the supplied evidence fields are internally consistent. It is not proof that iOS will reject user removal, that ADE assignment exists, or that a restore will re-enroll the device.

## iPhone test acceptance gate

A genuine test requires an approved spare iPhone, verified backup, explicit erase/restore authorization, eligible Apple enrollment assignment and credentials, a reachable KosherGuard MDM service, and post-activation inspection. Record the pre-restore state, exact restore method, activation/ADE assignment, MDM enrollment, supervision state, `is_mdm_removable` result, Settings behavior, and post-reboot check-in. Do not test on a daily-use phone or promise a successful lock before this end-to-end test.
