# kosherguard-windows-installer

KosherGuard iPhone desktop installer. Build 29 includes a Windows test-profile generator and read-only iOS plist diagnostics.

## Quick start

On Windows, download this branch and double-click Start-Build29.bat. Enter the HTTPS DNS-over-HTTPS endpoint for your KosherGuard filtering service. The wizard writes an iPhone-installable mobileconfig to the output folder.

Transfer that file to iPhone 8, open it, and install it from Settings → Profile Downloaded / General → VPN & Device Management.

## Important

Build 29 installs a standard removable DNS settings profile. It is not MDM enrollment, does not supervise iPhone, and does not make management non-removable. See docs/BUILD-29-IPHONE-TEST-INSTALLER.md and docs/BUILD-29-RESTORE-AWARE-SUPERVISION.md.

The read-only plist inspector is at tools/inspect_ios_plist.py.
