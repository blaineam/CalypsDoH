package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

var safeFilenameRe = regexp.MustCompile(`[^a-zA-Z0-9_\-]`)
var safeHostRe = regexp.MustCompile(`[^a-zA-Z0-9.\-:]`)

func sanitizeHost(host string) string {
	return safeHostRe.ReplaceAllString(host, "")
}

func sanitizeFilename(name string) string {
	return safeFilenameRe.ReplaceAllString(name, "_")
}

func parseIP4(s string) net.IP {
	ip := net.ParseIP(s)
	if ip == nil {
		return net.IPv4zero
	}
	return ip.To4()
}

func parseIP6(s string) net.IP {
	ip := net.ParseIP(s)
	if ip == nil {
		return net.IPv6zero
	}
	return ip
}

// batchEscape percent-encodes everything except RFC 3986 unreserved characters, then
// doubles each '%' so cmd.exe keeps it literal inside a .bat file. url.PathEscape alone
// leaves '&', '$', '=' and friends, which would let a crafted identity or device name
// inject commands into the generated Windows installer.
func batchEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%%%02X", c)
		}
	}
	return b.String()
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func GenerateAppleProfile(w http.ResponseWriter, host, identity, deviceName, safeName string, cfg *Config) {
	serverURL := fmt.Sprintf("https://%s%s%s%s%s",
		xmlEscape(host),
		xmlEscape(cfg.DLPrefix),
		xmlEscape(url.PathEscape(identity)),
		xmlEscape(cfg.DLDelimiter),
		xmlEscape(url.PathEscape(deviceName)),
	)

	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="barker-apple-%s.mobileconfig"`, safeName))
	w.Header().Set("Cache-Control", "must-revalidate")

	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>PayloadContent</key>
<array>
    <dict>
        <key>DNSSettings</key>
        <dict>
            <key>DNSProtocol</key>
            <string>HTTPS</string>
            <key>ServerURL</key>
            <string>%s</string>
        </dict>
        <key>PayloadDescription</key>
        <string>Configures device to use Barker Encrypted DNS over HTTPS</string>
        <key>PayloadDisplayName</key>
        <string>Barker DNS over HTTPS</string>
        <key>PayloadIdentifier</key>
        <string>com.apple.dnsSettings.managed.e17cf1fa-0f0f-48a9-a68b-395804ed1850</string>
        <key>PayloadType</key>
        <string>com.apple.dnsSettings.managed</string>
        <key>PayloadUUID</key>
        <string>%s</string>
        <key>PayloadVersion</key>
        <integer>1</integer>
        <key>ProhibitDisablement</key>
        <false/>
    </dict>
</array>
<key>PayloadDescription</key>
<string>Adds the Barker DNS to Big Sur and iOS 14 based systems</string>
<key>PayloadDisplayName</key>
<string>Barker DNS over HTTPS</string>
<key>PayloadIdentifier</key>
<string>com.barker.apple-dns</string>
<key>PayloadRemovalDisallowed</key>
<false/>
<key>PayloadType</key>
<string>Configuration</string>
<key>PayloadUUID</key>
<string>%s</string>
<key>PayloadVersion</key>
<integer>1</integer>
</dict>
</plist>`, serverURL, uuid.New().String(), uuid.New().String())
}

var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
var safeURLRe = regexp.MustCompile(`^https://[A-Za-z0-9._~:/\-]+$`)

func GenerateWindowsInstaller(w http.ResponseWriter, host, identity, deviceName, safeName string, cfg *Config) {
	// The installer runs the downloaded programs as administrator, so it refuses to be
	// generated unless the operator has pinned both binaries by SHA-256.
	if !sha256HexRe.MatchString(cfg.NssmSHA256) || !sha256HexRe.MatchString(cfg.DNSProxySHA256) || !safeURLRe.MatchString(cfg.InstallerBaseURL) {
		http.Error(w, "Windows installer unavailable: set NSSM_SHA256 and DNSPROXY_SHA256 (64 hex chars) on the server", http.StatusServiceUnavailable)
		return
	}
	dohAddr := fmt.Sprintf("https://%s%s%s%s%s",
		host,
		cfg.DLPrefix,
		batchEscape(identity),
		cfg.DLDelimiter,
		batchEscape(deviceName),
	)

	w.Header().Set("Content-Type", "application/bat")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="barker-windows-%s.bat"`, safeName))
	w.Header().Set("Cache-Control", "must-revalidate")

	fmt.Fprintf(w, `@echo off
SET scriptpath=%%~dp0
call :isAdmin

if %%errorlevel%% == 0 (
    goto :run
) else (
    echo Requesting administrative privileges...
    goto :UACPrompt
)

exit /b

:isAdmin
    fsutil dirty query %%systemdrive%% >nul
exit /b

:run
    set DoHClientAddress=%s

    rem Both programs run as administrator, so each is downloaded to a temp name and only
    rem moved into place when its SHA-256 matches the value pinned by the server.
    net stop Barker >nul 2>&1
    call :fetch nssm.exe %s || exit /b 1
    call :fetch dnsproxy.exe %s || exit /b 1
    C:\nssm.exe remove Barker
    C:\nssm.exe install Barker "C:\dnsproxy.exe" "-l 0.0.0.0 -p 53 -u %%DoHClientAddress%% -b 1.1.1.1:53"
    net start Barker

    rem The following for loops get a given interface's InterfaceIndex and GUID. We use the InterfaceIndex to set DNS, and the GUID to set DoH in the registry.
    rem We only care about network interfaces that have a GUID.
    for /f %%%%X in ('wmic nic where "GUID!=NULL" Get InterfaceIndex /value') do (
        rem We have to use a second for loop to remove the extra carrige returns from wmic output.
        rem InterfaceIndex is stored at %%%%I.
        for /f "tokens=1* delims==" %%%%H in ("%%%%X") do (
            for /f %%%%X in ('wmic nic where "InterfaceIndex=%%%%I" Get GUID /value') do (
                rem GUID is stored at %%%%G.
                for /f "tokens=1* delims==" %%%%F in ("%%%%X") do (
                    rem Clears existing DNS servers.
                    netsh interface ipv4 set dnsservers %%%%I dhcp 1>NUL
                    netsh interface ipv6 set dnsservers %%%%I dhcp 1>NUL
                    rem Use Local Service for DNS Server
                    netsh interface ipv4 set dnsservers %%%%I static 127.0.0.1 primary no 1>NUL
                    netsh interface ipv6 set dnsservers %%%%I static :: primary no 1>NUL
                )
            )
        )
    )

    ipconfig /flushdns 1>NUL
exit /b

:fetch
    set "target=C:\%%~1"
    set "tmpfile=C:\%%~1.download"
    del "%%tmpfile%%" 2>nul
    curl.exe --fail --silent --show-error --output "%%tmpfile%%" --url %s/%%~1
    if errorlevel 1 (
        echo Download of %%~1 failed.
        del "%%tmpfile%%" 2>nul
        exit /b 1
    )
    set "actual="
    for /f "skip=1 tokens=* delims=" %%%%H in ('certutil -hashfile "%%tmpfile%%" SHA256') do if not defined actual set "actual=%%%%H"
    set "actual=%%actual: =%%"
    if /i not "%%actual%%"=="%%~2" (
        echo SHA-256 mismatch for %%~1, refusing to install.
        del "%%tmpfile%%" 2>nul
        exit /b 1
    )
    move /y "%%tmpfile%%" "%%target%%" >nul
exit /b 0

:UACPrompt
    echo Set UAC = CreateObject^("Shell.Application"^) > "%%temp%%\getadmin.vbs"
    echo UAC.ShellExecute "cmd.exe", "/c %%~s0 %%~1", "", "runas", 1 >> "%%temp%%\getadmin.vbs"

    "%%temp%%\getadmin.vbs"
    del "%%temp%%\getadmin.vbs"
    exit /B`, dohAddr, cfg.NssmSHA256, cfg.DNSProxySHA256, cfg.InstallerBaseURL)
}
