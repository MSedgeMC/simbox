# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch and newest release.

## Reporting a Vulnerability

If you discover a security issue in `simbox` (such as command injection, path traversal, privilege escalation, unsafe archive extraction, or checksum verification bypass), please **do not** open a public issue.

Instead, report it privately via GitHub Security Advisories:
- Go to **Security → Advisories → Report a vulnerability** on `anshpay/simbox`.

Please include:
- A clear description of the issue and potential impact
- Minimal reproduction steps or proof of concept
- Host environment details (Linux distro, kernel, Python version)

## Security & Provenance Design

- `simbox` executes external engines (`x86sim`, `reims-ctl`, QEMU) strictly out-of-process without `shell=True`.
- Managed engine installs (`simbox engine install`) verify SHA-256 checksums and support pinning exact releases via `--tag`.
- Never commit Apple credentials, tokens, SSH private keys, or proprietary Apple software into any repository or bug report.
