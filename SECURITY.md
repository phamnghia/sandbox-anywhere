# Security Policy

Sandbox Anywhere runs AI-agent-supplied shell commands on real Linux and macOS machines. We take security reports seriously.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, submit a private report via **GitHub Private Vulnerability Reporting**:

- https://github.com/phamnghia/sandbox-anywhere/security/advisories/new

Please include:
- A clear description of the vulnerability and its impact (e.g., sandbox escape, symlink traversal, SSRF bypass, secret redaction bypass, auth bypass).
- Minimal steps to reproduce (OS, arch, isolation driver from `sbaw doctor`, exact CLI flags or API calls).
- Any suggested fix or proof-of-concept (with sensitive credentials removed).

We will acknowledge reports as soon as possible and work with you to verify, fix, and coordinate disclosure.

## Scope

In scope:
- OS isolation escapes in `BubblewrapDriver` (Linux) and `SeatbeltDriver` (macOS)
- Filesystem mount boundary bypasses (path traversal, symlink escapes, `:ro` write bypasses)
- SSRF or domain allowlist bypasses in `LocalNetworkProxy`
- Authentication or tenant-isolation issues in `Relay`, `DirectShareServer`, and `/mcp/:sandboxId`
- Command policy (`--deny-cmd` / `--allow-cmd`) or `SecretRedactor` bypasses

Out of scope:
- Issues only reproducible when explicitly running with `--unsafe-no-sandbox`
- Exposing `--direct --host 0.0.0.0` without TLS on an untrusted network (explicit opt-in warning is emitted)
