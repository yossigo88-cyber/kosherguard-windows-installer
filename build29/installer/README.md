# KosherGuard Build 29 — ADE preflight checker

**Read-only Windows diagnostic; not an MDM enrollment installer.** It connects to one trusted iPhone over USB and reads supervision/cloud-configuration state and installed profile metadata. It does not install/remove profiles, change cloud configuration, supervise, erase, restore, activate, enroll, or contact the KosherGuard MDM server.

## Why it cannot force non-removable MDM

Apple documents non-removable MDM as an Automated Device Enrollment (ADE) capability. The organization assigns the device to its ADE service; the enrollment profile delivered during activation configures the MDM payload as non-removable. A manually installed profile, \`PayloadRemovalDisallowed\`, a Windows supervision identity, or a backup restore cannot independently turn manual enrollment into ADE.

Build 29 reports \`IsSupervised\` and \`IsMDMUnremovable\` when readable. A true indicator is not proof that the current enrollment came from ADE or that Settings will reject removal. Final validation requires ADE assignment, activation/enrollment, and on-device testing.

If \`IsMDMUnremovable\` is false or absent, this app will not try to write the flag or install a removable fallback. The supported next step is organization-assigned ADE through Apple Business Manager or Apple School Manager, with an ADE enrollment profile configured as non-removable.

## Run and test

\`\`\`powershell
py -m pip install -r requirements.txt
py app.py
py app.py --self-test self-test.json
\`\`\`

The self-test checks pure status-classification logic only. CI does not test a physical iPhone.

## Build

\`\`\`powershell
py -m PyInstaller --noconfirm --clean --onefile --windowed --name KosherGuard-Build29-Check --collect-all pymobiledevice3 app.py
\`\`\`

The executable is unsigned; Windows may show a reputation warning. Apple Devices supplies the USB driver.

## Safety boundary

No hidden persistence, activation bypass, backup rewriting, protected cloud-configuration writes, erase, restore, profile installation, or profile removal is implemented. This diagnostic cannot make a device non-removable.
