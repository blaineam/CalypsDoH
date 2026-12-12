# Security Audit

- **Last audit:** 2026-12-12 (AI-assisted, Claude, iterative loop)
- **Audited commit:** 538aa8c38cb5c8b6e7f1a339c95910bad69fbb0b
- **Result:** clean, no open findings
- **Method:** see AUDIT-PROMPT.md template (checklist + fix-until-clean loop)

## Findings fixed
| # | Severity | Area | Summary | Fix commit |
|---|----------|------|---------|------------|
| 1 | Medium | Injection | The generated Windows installer (.bat, run as administrator) embedded the identity and device name after `url.PathEscape`, which leaves `&`, `$`, `=` and `%` intact. A crafted download link could inject commands into the batch file. Both values are now strictly percent-encoded with `%` doubled for cmd.exe. | 1edc9b7 |
| 2 | Low | Injection | The Apple profile XML did not escape the device name (only the identity); both are now path-escaped then XML-escaped. | 1edc9b7 |
| 3 | Low | AuthN | Identity (bearer token) comparison was not constant time; now uses crypto/subtle. | 1edc9b7 |
| 4 | Low | DoS | Identity/device names were unbounded and used for per-identity log file names; now clamped to 128 bytes. | 1edc9b7 |
| 5 | Info | Hardening | systemd user unit gained NoNewPrivileges and PrivateTmp. | 1edc9b7 |
| 6 | Medium | Supply chain | The Windows installer ran `nssm.exe` and `dnsproxy.exe` as administrator with no integrity check. It now downloads to a temp name, verifies SHA-256 with `certutil`, and only then installs; the endpoint refuses to generate the installer (503) unless `NSSM_SHA256` and `DNSPROXY_SHA256` are set on the server. | 538aa8c |
| 7 | Low | DoS | No rate limiting on the DoH endpoint. Added a per-client token bucket (`RATE_LIMIT_RPS` 20, `RATE_LIMIT_BURST` 60, IPv6 grouped by /64, `X-Forwarded-For` only trusted with `TRUST_PROXY=true`); answers 429 with Retry-After. | 538aa8c |

Regression tests added for 1 and 3/4. go vet, go test and govulncheck are clean.

## Accepted risks (do not re-raise)
- Log encryption is CryptoJS/OpenSSL-compatible AES-256-CBC with MD5 EVP_BytesToKey and no authentication, kept for compatibility with existing PHP-era logs (aes.go). Use a long random `ENCRYPTION_PASSPHRASE_FOR_LOGS`.
- With `ALLOWED_IDENTITIES` empty the resolver accepts any identity, by design; operators exposing it publicly should set it.
- Blocklists are fetched over HTTPS from the configured URLs without signature checks (size capped at 50 MB, cache fallback).

## Owner action required
- Set `NSSM_SHA256` and `DNSPROXY_SHA256` (`shasum -a 256` of the hosted binaries) on the deployed server; until then the Windows installer endpoint answers 503 by design. If it runs behind a reverse proxy, also set `TRUST_PROXY=true`.

## History
| Date | Commit | Passes | Result |
|------|--------|--------|--------|
| 2026-12-09 | 1edc9b7 | 2 | owner action pending |
| 2026-12-12 | 538aa8c | 1 | clean, owner deploy step only |
