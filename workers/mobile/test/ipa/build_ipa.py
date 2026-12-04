#!/usr/bin/env python3
"""Builds governedcode-test.ipa, a deliberately insecure iOS package for the
worker-mobile fixtures: Info.plist with App Transport Security exceptions,
a custom URL scheme and an old MinimumOSVersion; a development provisioning
profile (get-task-allow); and a Mach-O executable (Go, darwin/arm64).

    GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -o GovernedCodeTest main.go
    python3 build_ipa.py GovernedCodeTest governedcode-test.ipa
"""
import plistlib
import sys
import zipfile

exe, out = sys.argv[1], sys.argv[2]
app = "Payload/GovernedCodeTest.app/"
info = {
    "CFBundleIdentifier": "org.governedcode.testapp", "CFBundleName": "GovernedCodeTest", "CFBundleExecutable": "GovernedCodeTest",
    "CFBundleShortVersionString": "1.0", "CFBundleVersion": "1", "MinimumOSVersion": "12.0",
    "CFBundleURLTypes": [{"CFBundleURLName": "org.governedcode.testapp", "CFBundleURLSchemes": ["governedcodetest"]}],
    "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSExceptionDomains": {"legacy.governedcode-test.invalid": {"NSExceptionAllowsInsecureHTTPLoads": True,
                                                              "NSExceptionMinimumTLSVersion": "TLSv1.0",
                                                              "NSIncludesSubdomains": True}},
    },
}
profile = {"Name": "Governed Code Test Development", "TeamIdentifier": ["GOVERNEDCODETEST"],
           "Entitlements": {"application-identifier": "GOVERNEDCODETEST.org.governedcode.testapp", "get-task-allow": True,
                            "aps-environment": "development", "keychain-access-groups": ["GOVERNEDCODETEST.*"]}}
# A real profile is CMS-signed DER around the plist; the checks read the
# embedded XML, so a minimal wrapper is enough here.
mobileprovision = b"\x30\x80GOVERNEDCODE-TEST-CMS" + plistlib.dumps(profile) + b"\x00\x00"
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr(app + "Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    z.writestr(app + "embedded.mobileprovision", mobileprovision)
    z.write(exe, app + "GovernedCodeTest")
