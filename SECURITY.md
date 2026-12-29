# Security Policy

## Supported Versions

Valet is currently in `0.1.x` development. Security fixes are applied to the latest `master` branch.

## Isolation Guarantees & Privilege Model

- **`valetd` never runs as root and never requires `CAP_SETUID`:** It runs as a dedicated unprivileged service user (`valet` / `_valet`) with no setuid binaries and no privilege-dropping.
- **Isolated mode is proxy-only:** `exec` is unconditionally disabled in isolated mode (`valetd` refuses `POST /_valet/exec/{alias}` regardless of `strict` settings) so secrets never enter a child process environment.

## Reporting a Vulnerability

If you discover a security vulnerability in Valet, please report it responsibly **without** opening a public GitHub issue:

- **Email:** `security@valet.local` (replace with your maintainer contact before public release)
- Include steps to reproduce, affected deployment mode (`dev`, `isolated: separate user`, or `isolated: container sidecar`), and impact assessment.

We will acknowledge receipt within 48 hours and coordinate a fix and disclosure timeline.
