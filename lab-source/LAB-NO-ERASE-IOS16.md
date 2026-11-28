# Experimental LAB: No-Erase iPhone Supervision (iOS 16.7.16)

> **Status:** Experimental branch (`lab/no-erase-supervision-ios16`) built on top of **Build 24** (`8924aca`, tag `test-build-24`).  
> **Hardware validation:** **NOT YET TESTED ON A PHYSICAL iPHONE.** Zero physical iPhone operations were executed. Do not claim either Case 1 or Case 2 works on physical hardware until tested on a real iPhone 8 (iOS 16.7.16).

---

## 1. Build 24 Source & Isolation

- **Build 24 commit:** `8924aca2b8939195ffff119f744fb9cbc88f8a7e` (`test-build-24`)
- **Build 24 source archive:** `1-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-0-installer-source.zip`
- **Build 24 untouched files:** `setup_engine.py`, `usb_engine.py`, `updater.py`, `requirements.txt`, and `tests/test_flow.py` are **byte-identical** to Build 24. Existing MDM implementation and normal setup flows are unchanged.
- **Separate Experimental LAB module:** All no-erase supervision logic lives in `lab-source/no_erase_lab.py` with its own crash-safe state file (`lab-no-erase-state.json`, separate from Build 24's `setup-state.json`) and a clearly separated button in `app.py`: **`LAB (Experimental): No-Erase Supervision (iOS 16.7.16)`**.
- **No erase or silent profile-removal calls:** `no_erase_lab.py` contains zero `erase_device`, `erase_and_reconnect`, or `remove_profile` calls (enforced by static AST test).

---

## 2. Two Separate Technical Cases (iPhone 8, iOS 16.7.16)

### Case 1: Supervising an UNSUPERVISED iPhone (iOS 16.7.16) Without Erasing
- **Method:** Clean-room partial `MobileBackup2` (`Manifest.mbdb` v2.4 / `mbdb\x05\x00`) restore writing:
  1. `SysSharedContainerDomain-systemgroup.com.apple.configurationprofiles` → `Library/ConfigurationProfiles/CloudConfigurationDetails.plist` (`IsSupervised=True`, `OrganizationName='KosherGuard'`, `SupervisorHostCertificates=[this PC's DER cert]`, `AllowPairing=True`, `CloudConfigurationUIComplete=True`, `ConfigurationWasApplied=True`, `PostSetupProfileWasInstalled=True`, `SkipSetup=[...]`).
  2. `ManagedPreferencesDomain` → `mobile/com.apple.purplebuddy.plist` (`SetupDone=True`, `SetupFinishedAllSteps=True`, optional toggle defaulting ON).
  3. `Status.plist` (`Version='2.4'`, `IsFullBackup=False`, `BackupState='new'`, `SnapshotState='finished'`), `Manifest.plist` (`IsEncrypted=False`, `SystemDomainsVersion='20.0'`, `Version='9.1'`, **real unencrypted `BackupKeyBag` extracted and TLV-validated from that same iPhone's verified safety backup** — live mode strictly requires `seed_meta['keybag_source'] == 'device_safety_backup'` and refuses `minimal_tlv_fallback`; synthetic KeyBags are restricted to offline tests and dry-run only), and `Info.plist` (`{}` — intentionally no `Applications` key).
- **Restore flags:** `RestoreSystemFiles=True`, `RestoreShouldReboot=False` (followed by explicit `DiagnosticsService.restart()`), `RestoreDontCopyBackup=True`, `RestorePreserveSettings=True`, `RemoveItemsNotRestored=False`, `skip_apps=True`.
- **Strict iPhone 8 hardware model + exact iOS 16.7.16 gate (vs `pax-apple`):** `pax-apple` explicitly refuses iOS < 17 because it only targets iOS 17–27. This Experimental LAB targets **ONLY an actual iPhone 8 (`ProductType` strictly `iPhone10,1` Global or `iPhone10,4` GSM) running exact iOS `16.7.16`**. Live mode **hard-refuses EVERY other device model** (including iPhone 8 Plus `iPhone10,2`/`iPhone10,5`, iPhone X `iPhone10,3`/`iPhone10,6`, other iPhones, iPads, display-only strings without a hardware `ProductType`, and missing/mismatched identifiers) and **hard-refuses EVERY other iOS version** (including iOS 15.x, other iOS 16.x releases such as `16.7.15`/`16.7.17`, iOS 17–26, iOS 27+, and unreadable versions) — re-verified against live USB `dev.find()` before backup and again before restore, even if `preflight_override` is tampered.
- **Required preconditions (enforced in preflight & live mode):**
  - Exact iPhone 8 hardware identifier (`ProductType` strictly `iPhone10,1` or `iPhone10,4`; every other model or display-only name is refused).
  - Exact iOS version `16.7.16` (every other iOS version is refused in live mode).
  - Real unencrypted `BackupKeyBag` extracted & validated from that same phone's verified safety backup (`keybag_source == 'device_safety_backup'`; `minimal_tlv_fallback` is refused in live mode).
  - Find My iPhone OFF (`com.apple.fmip` `IsAssociated == False`; manual confirmation required if unreadable).
  - Local backup encryption OFF (`com.apple.mobile.backup` `WillEncrypt == False`).
  - Battery >= 50% (or >= 20% while charging).
  - Sufficient PC disk space (`used + 2 GB`) for a mandatory full verified safety backup (`verify_backup`).
  - Explicit consent checkbox + typed phrase `LAB CASE 1`.

### Case 2: REPLACING Tech Lockdown's Existing Supervision Without Erasing
- **Why Case 2 is technically distinct from Case 1:** The phone already has an active `CloudConfigurationDetails.plist` (e.g., `OrganizationName='Tech Lockdown'` + Tech Lockdown's `SupervisorHostCertificates`) and typically already has Tech Lockdown `.mobileconfig` / restriction / MDM profiles installed.
- **Additional Case 2 preflight blockers & warnings:**
  1. **ADE / DEP (`ConfigurationSource == 1`):** HARD BLOCK — partial backup overwrite is not supported on Apple Business Manager / DEP devices.
  2. **Pairing lock (`AllowPairing == False` or profile `allowHostPairing == False`):** HARD BLOCK — because MobileBackup2 restore resets host pairing, re-pairing after reboot could be blocked.
  3. **Forced encrypted backup (`forceEncryptedBackup == True` or `WillEncrypt == True`):** HARD BLOCK — an unencrypted partial seed cannot be restored while encrypted backup is enforced; the forcing profile must be removed first.
  4. **Strict Case 2 cloud configuration & certificate validation (fail closed):** If `get_cloud_configuration()` or `get_profile_list()` fails or returns unusable/missing/malformed data, Case 2 **HARD BLOCKS** before backup or restore. Specifically, `validate_cloud_configuration(..., require_supervised=True)` requires:
     - `IsSupervised` is strictly boolean `True` (rejects `False`, `1`, `'true'`, `None`).
     - `OrganizationName` is present, a string, and non-empty after `.strip()`.
     - `SupervisorHostCertificates` is present, a non-empty `list`, and every entry is valid parseable DER X.509 certificate data producing a non-empty SHA-256 fingerprint.
     - Original `OrganizationName` and `previous_cert_fingerprints` are extracted and persisted to `lab-no-erase-state.json` **before** any backup or restore write (and re-validated in live mode even against a tampered `preflight_override`).
     - A failed `get_profile_list()` scan is **never** interpreted as zero installed profiles (`count=None`, `valid=False`).
  5. **Existing non-KosherGuard MDM payload (`com.apple.mdm`):** **HARD BLOCK** — if any non-KosherGuard MDM payload is still installed, live restore is refused with a clear message explaining that the old MDM must be removed through its existing management provider (e.g., Tech Lockdown) first. LAB **never** silently removes profiles. (Non-MDM non-KosherGuard profiles remain listed with a warning that overwriting `CloudConfigurationDetails.plist` will not remove them.)
  6. **Separate confirmation gate:** Requires consent checkbox + typed phrase `LAB CASE 2`.
- **Stricter Case 2 post-restore verification (all 4 required for `verified_replaced`):**
  1. `IsSupervised == True`
  2. `OrganizationName == 'KosherGuard'` (replacing previous org)
  3. This PC's KosherGuard cert present in `SupervisorHostCertificates` **AND** original pre-restore `OrganizationName` + `previous_cert_fingerprints` were actually recorded and every recorded original cert fingerprint is gone (post-restore verification **never** claims old certificates were removed or returns `verified_replaced` when no original cert fingerprints were recorded)
  4. Live cryptographic escalation proof (`MobileConfigService.escalate(kosherguard_key)` succeeds)
  - Plus a full post-restore `ProfileList` scan reporting any remaining non-KosherGuard profiles.
- **Hardware risk note:** Whether iOS 16.7.16 accepts overwriting an already-supervised `CloudConfigurationDetails.plist` and immediately honors the new `SupervisorHostCertificates` on `escalate()` is **UNVERIFIED until tested on a physical iPhone 8 (iOS 16.7.16)**. If iOS ignores or partially applies it, the tool reports `not_applied` or `partial_or_unconfirmed` honestly with full before/after diagnostics.

---

## 3. Licensing Review (`pax-apple` & `pymobiledevice3`)

*(Engineering licensing summary — not formal legal advice.)*

1. **`pax-apple` (`GPL-3.0`):** Reviewed for public Apple protocol concepts only. **Zero code was copied or adapted** from `pax-apple`. `no_erase_lab.py` is 100% clean-room original Python.
2. **`pymobiledevice3` (`GPL-3.0-or-later`) & transitive `pyiosbackup` (`GPL-3.0-or-later`):**
   - Build 24 **already imports and bundles `pymobiledevice3==11.40.0`** into `KosherGuard-Setup.exe` via PyInstaller (`--collect-all pymobiledevice3`).
   - Bundling a GPL-3.0-or-later library into a distributed Windows `.exe` makes the combined executable subject to **GPL-3.0 copyleft** if distributed to users (requiring corresponding source disclosure of the installer under GPL-3.0+ and inclusion of the GPL-3.0 license notice).
   - KosherGuard's separate cloud MDM server, Cloudflare Workers DNS filter, and web dashboard do **not** link or bundle `pymobiledevice3` and remain unaffected.
3. **Practical options for future distribution:**
   - **Option A (keep open-source thin USB client):** License the Windows USB installer under GPL-3.0-or-later (keeping server-side logic proprietary — Build 24 already fetches profiles from the server at runtime).
   - **Option B (closed-source Windows installer later):** Replace `pymobiledevice3` with dynamically linked `LGPL-2.1+` `libimobiledevice` (`idevicebackup2`, `ideviceinfo`, `idevicepair`, `idevicediagnostics`) or a permissively licensed USB client. Because `no_erase_lab.py` is 100% clean-room, switching USB backends later carries zero third-party GPL copyright inside your own source files.

---

## 4. Safety Checks, Verification & Recovery

- **Dry-Run Mode:** Runs full read-only preflight + builds & self-verifies the synthetic `Manifest.mbdb` seed on disk (using a synthetic KeyBag strictly for dry-run / offline tests) with **zero device writes**.
- **Mandatory Verified Safety Backup + Real KeyBag Gate:** Live mode requires a full verified unencrypted local backup (`verify_backup` checks `Status.plist`, `Manifest.plist`, `Manifest.db`, and every single file on disk) **and** requires extracting and TLV-validating the real `BackupKeyBag` from that same phone's safety backup (`seed_meta['keybag_source'] == 'device_safety_backup'`) before any partial restore is attempted.
- **Seed Self-Verification:** Before sending the partial seed, `verify_seed_backup()` round-trip parses `Manifest.mbdb`, verifies SHA-1 hashes & file sizes, verifies `Status.plist` (`Version=2.4`, `IsFullBackup=False`, `SnapshotState=finished`), `Info.plist` (no `Applications`), `Manifest.plist` KeyBag TLV, and verifies `CloudConfigurationDetails.plist` contains THIS PC's KosherGuard certificate.
- **Recovery Tools (`Recovery & Safety Backup Tools` screen):**
  - Displays last saved LAB phase, case, UDID, and safety backup folder.
  - One-click read-only `Verify Safety Backup Now`.
  - Phase-aware recovery instructions (including "Press Home to Upgrade", Trust prompt handling, and **NEVER tap "Erase and Start Over"**).
  - Guarded `Restore Safety Backup` requiring exact typed phrase `RESTORE SAFETY BACKUP`.
