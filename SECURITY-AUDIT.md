# Security Audit

- **Last audit:** 2026-12-09 (AI-assisted, Claude, iterative loop)
- **Audited commit:** 1edc9b7297f56cf59fdc45a2560c2bf99e8bfbe8
- **Result:** owner action pending
- **Method:** see AUDIT-PROMPT.md template (checklist + fix-until-clean loop)

## Findings fixed
| # | Severity | Area | Summary | Fix commit |
|---|----------|------|---------|------------|
| 1 | Medium | Injection | The generated Windows installer (.bat, run as administrator) embedded the identity and device name after `url.PathEscape`, which leaves `&`, `$`, `=` and `%` intact. A crafted download link could inject commands into the batch file. Both values are now strictly percent-encoded with `%` doubled for cmd.exe. | 1edc9b7 |
| 2 | Low | Injection | The Apple profile XML did not escape the device name (only the identity); both are now path-escaped then XML-escaped. | 1edc9b7 |
| 3 | Low | AuthN | Identity (bearer token) comparison was not constant time; now uses crypto/subtle. | 1edc9b7 |
| 4 | Low | DoS | Identity/device names were unbounded and used for per-identity log file names; now clamped to 128 bytes. | 1edc9b7 |
| 5 | Info | Hardening | systemd user unit gained NoNewPrivileges and PrivateTmp. | 1edc9b7 |

Regression tests added for 1 and 3/4. go vet, go test and govulncheck are clean.

## Accepted risks (do not re-raise)
- Log encryption is CryptoJS/OpenSSL-compatible AES-256-CBC with MD5 EVP_BytesToKey and no authentication, kept for compatibility with existing PHP-era logs (aes.go). Use a long random `ENCRYPTION_PASSPHRASE_FOR_LOGS`.
- With `ALLOWED_IDENTITIES` empty the resolver accepts any identity, by design; operators exposing it publicly should set it.
- Blocklists are fetched over HTTPS from the configured URLs without signature checks (size capped at 50 MB, cache fallback).

## Owner action required
- The Windows installer downloads `nssm.exe` and `dnsproxy.exe` from barker.wemiller.com over HTTPS and runs them as administrator with no hash or signature check (downloader.go, GenerateWindowsInstaller). Decide on pinned SHA-256 values (or vendor the binaries) and the audit can add verification with `certutil -hashfile`.
- No rate limiting on the DoH endpoint; put it behind a reverse proxy or firewall if exposed publicly.

## History
| Date | Commit | Passes | Result |
|------|--------|--------|--------|
| 2026-12-09 | 1edc9b7 | 2 | owner action pending |
