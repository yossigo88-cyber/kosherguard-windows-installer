# KosherGuard Build 29 - Windows profile generator
# Creates a standard, removable iOS DNS-over-HTTPS configuration profile.
# It does NOT enroll MDM, supervise the iPhone, or prevent profile removal.
$ErrorActionPreference = "Stop"
function Read-DohEndpoint {
    while ($true) {
        $value = Read-Host "Enter your DNS-over-HTTPS endpoint (https://...)"
        try {
            $uri = [System.Uri]::new($value)
            if ($uri.Scheme -eq "https" -and -not [string]::IsNullOrWhiteSpace($uri.Host)) { return $uri.AbsoluteUri }
        } catch {}
        Write-Host "Enter a valid HTTPS URL, e.g. https://dns.example.com/dns-query" -ForegroundColor Yellow
    }
}
Write-Host ""
Write-Host "KosherGuard - Build 29 iPhone 8 Test Installer" -ForegroundColor Cyan
Write-Host "Creates a standard removable iOS DNS settings profile."
Write-Host "Does NOT create non-removable management or enroll MDM."
Write-Host ""
Write-Host "Use only a device you own or are authorized to administer."
Write-Host "Make sure you know how to remove the test profile before continuing."
$endpoint = Read-DohEndpoint
$displayName = "KosherGuard Build 29 DNS Test"
$identifier = "com.kosherguard.build29.dns"
$profileUuid = [guid]::NewGuid().ToString().ToUpperInvariant()
$payloadUuid = [guid]::NewGuid().ToString().ToUpperInvariant()
$escapedEndpoint = [System.Security.SecurityElement]::Escape($endpoint)
$escapedName = [System.Security.SecurityElement]::Escape($displayName)
$escapedIdentifier = [System.Security.SecurityElement]::Escape($identifier)
$xml = @"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key><array><dict>
    <key>DNSSettings</key><dict>
      <key>DNSProtocol</key><string>HTTPS</string>
      <key>ServerURL</key><string>$escapedEndpoint</string>
    </dict>
    <key>PayloadDescription</key><string>Build 29 test DNS-over-HTTPS configuration.</string>
    <key>PayloadDisplayName</key><string>$escapedName</string>
    <key>PayloadIdentifier</key><string>$escapedIdentifier.dns</string>
    <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
    <key>PayloadUUID</key><string>$payloadUuid</string>
    <key>PayloadVersion</key><integer>1</integer>
  </dict></array>
  <key>PayloadDisplayName</key><string>$escapedName</string>
  <key>PayloadIdentifier</key><string>$escapedIdentifier</string>
  <key>PayloadOrganization</key><string>KosherGuard Test</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>$profileUuid</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict></plist>
"@
$outDir = Join-Path $PSScriptRoot "..\output"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$outFile = Join-Path $outDir "KosherGuard-Build29-iPhone-Test.mobileconfig"
[System.IO.File]::WriteAllText($outFile, $xml, [System.Text.UTF8Encoding]::new($false))
$notes = @"
KosherGuard Build 29 test profile
DNS-over-HTTPS endpoint: $endpoint
Profile identifier: $identifier
Profile UUID: $profileUuid

This is a standard removable DNS settings profile.
It is not an MDM enrollment profile and does not supervise the device.
It does not block profile removal or prove non-removable management.
"@
[System.IO.File]::WriteAllText((Join-Path $outDir "TEST-INFO.txt"), $notes, [System.Text.UTF8Encoding]::new($false))
Write-Host ""
Write-Host "Created: $outFile" -ForegroundColor Green
Write-Host "Transfer the .mobileconfig file to iPhone 8 using Files/iCloud Drive or email."
Write-Host "Open it on iPhone, then Settings > Profile Downloaded; review and install."
Write-Host "Test DNS filtering, then inspect Settings > General > VPN & Device Management."
Write-Host "This build intentionally permits profile removal."
Start-Process explorer.exe $outDir
