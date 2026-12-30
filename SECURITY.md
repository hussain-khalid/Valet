# Security Policy

## Supported Versions

Valet is currently in `0.1.x` development. Security fixes are applied to the latest `master` branch.

## Isolation Guarantees & Privilege Model

- **`valetd` never runs as root and never requires `CAP_SETUID`:** It runs as a dedicated unprivileged service user (`valet` / `_valet`) with no setuid binaries and no privilege-dropping.
- **Isolated mode is proxy-only:** `exec` is unconditionally disabled in isolated mode (`valetd` refuses `POST /_valet/exec/{alias}` regardless of `strict` settings) so secrets never enter a child process environment.
- **Memory locking:** `valetd` calls `mlockall(MCL_CURRENT | MCL_FUTURE)` to keep secret pages resident in RAM. The systemd unit sets `LimitMEMLOCK=infinity` as an ordinary unprivileged user with no added capabilities. Outside systemd, ensure the process memlock limit is sufficient; otherwise `valetd` logs a warning and secret pages may be swappable.

## Secret Minimum Length

- Secrets must be at least **8 bytes** when encoded as UTF-8. Attempts to store shorter secrets fail with a clear validation error.
- `valetd` also refuses to start or retrieve/use legacy stored secrets shorter than 8 UTF-8 bytes; replace or remove them before use.
- Exact-match scrubbing covers base64 encodings at every byte alignment, including the partial adjacent characters that still carry secret bits.

## Rejected HTTP Request Path Patterns

`valetd` rejects ambiguous or traversal-style request targets with `400 Bad Request` before policy evaluation (note: these rules apply to the URL **path**, not the query string, so query parameters may contain URLs, `@`, or `%2F`):
- Request targets that do not start with `/` (e.g., `http://evil.com/...`, `https://evil.com/...`)
- Dot segments (`.`, `..`) and encoded dot segments (`%2e`, `%2E`, `.%2e`, etc.)
- Double slashes (`//`) anywhere in the path
- Scheme markers (`://`) in the path
- Encoded slashes (`%2f`, `%2F`) and double-encoded percent signs (`%25`, e.g., `%252e`)
- Backslashes (`\`, `%5c`, `%5C`)
- `@` and `%40` in the path

## Reporting a Vulnerability

If you discover a security vulnerability in Valet, please report it responsibly **without** opening a public GitHub issue:

- **Email:** `security@valet.local` (replace with your maintainer contact before public release)
- Include steps to reproduce, affected deployment mode (`dev`, `isolated: separate user`, or `isolated: container sidecar`), and impact assessment.

We will acknowledge receipt within 48 hours and coordinate a fix and disclosure timeline.
