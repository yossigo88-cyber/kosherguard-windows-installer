# Build 29 — Windows iPhone test installer

## What it installs

Start-Build29.bat launches a PowerShell wizard. Enter the HTTPS DNS-over-HTTPS endpoint operated by your filtering service. The wizard creates:
- output/KosherGuard-Build29-iPhone-Test.mobileconfig
- output/TEST-INFO.txt

The profile uses Apple's standard com.apple.dnsSettings.managed payload with DNSProtocol set to HTTPS.

## Install on iPhone 8

1. Run Start-Build29.bat on Windows.
2. Enter the exact HTTPS DNS endpoint for your KosherGuard DNS service.
3. Transfer the generated mobileconfig to iPhone using iCloud Drive, Files, or email.
4. Open the file on iPhone. In Settings, tap Profile Downloaded (or find it under General → VPN & Device Management).
5. Review the profile and endpoint, then install.
6. Test browsing and confirm your DNS service receives requests and applies the expected policy.
7. Record the iOS version and whether the profile appears under VPN & Device Management.

## What this build does not do

- It is not an MDM enrollment profile.
- It does not supervise iPhone or alter Apple supervision state.
- It does not make the profile non-removable. PayloadRemovalDisallowed is explicitly false.
- It does not modify backups, device identity, or Apple setup state.

This is a first hardware test: it verifies that the generated DNS profile installs and the filtering endpoint works. A separate, properly authorized Apple-supported management deployment is needed to test supervised restrictions and MDM removal behavior. Do not test without a verified backup and recovery plan.
