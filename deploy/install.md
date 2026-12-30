# Host Service Installation (Separate-User Isolated Mode)

This guide sets up `valetd` as a dedicated unprivileged OS user (`valet` on Linux, `_valet` on macOS) so the coding agent user cannot read the vault, daemon memory, config, or audit log.

## 1. Install on Linux (systemd)

Prerequisites on Ubuntu 24.04 / Debian: `python3`, `python3-venv`, `python3-pip`, and systemd. The installer creates a private virtualenv under `/opt/valet/venv` and installs the pinned dependencies from `deploy/requirements.txt`.

Preview all actions first:

```bash
./deploy/install.sh --dry-run --agent-user <agent-os-user>
```

Run as root, passing the OS user that will run coding agents:

```bash
sudo ./deploy/install.sh --agent-user <agent-os-user>
```

The installer is safe to rerun and **never overwrites an existing vault, passphrase file, daemon config, or policy file**. It performs these steps:

1. Creates the `valet` service user and `valet-agent` group if missing, and adds `<agent-os-user>` to `valet-agent` (or set `VALET_AGENT_USER` instead of `--agent-user`).
2. Installs `/etc/tmpfiles.d/valet.conf` containing:
   ```
   d /run/valet 2750 valet valet-agent -
   ```
   and runs `systemd-tmpfiles --create` so `/run/valet` exists now and is recreated on every boot with owner `valet:valet-agent`, mode `2750` (setgid).
3. Installs `valet` and `valetd` into `/opt/valet/venv` with wrappers at `/usr/local/bin/valet` and `/usr/local/bin/valetd`.
4. Generates a random vault passphrase at `/etc/valet/vault_passphrase` (`0400`, owned by `valet:valet`) if missing. The systemd service unlocks the encrypted vault headlessly through `vault_passphrase_file: /etc/valet/vault_passphrase` in `/etc/valet/daemon.yaml`; there is no TTY prompt or keyring dependency at boot.
5. Installs the default root-owned `/etc/valet/daemon.yaml` and `/etc/valet/policy.yaml` if they do not already exist. The default daemon config is isolated mode, uses `/run/valet/valet.sock`, allows peers in the `valet-agent` group, and points at the passphrase file. The default policy is strict and includes `anthropic`, `openai`, `github`, and `stripe` aliases.
6. Installs `/etc/systemd/system/valetd.service` and `/etc/systemd/system/valetd.socket`, reloads systemd, enables both units, and starts/restarts the service.

If you have an existing vault, restore its matching passphrase to `/etc/valet/vault_passphrase` (owned `valet:valet`, mode `0400`) before running the installer; the installer will refuse to generate a new passphrase for an existing vault.

### systemd socket handoff

`valetd.socket` owns `/run/valet/valet.sock` and passes the listening descriptor to `valetd.service` using `LISTEN_FDS`. `valetd` detects and validates that systemd-passed socket and serves on it directly instead of unlinking and re-binding the path. If run without systemd socket activation, `valetd` falls back to binding `/run/valet/valet.sock` itself inside `/run/valet`.

### The service passphrase

The host service runs as `valet` without an interactive terminal. It gets the encrypted-vault passphrase from `/etc/valet/vault_passphrase` via:

```yaml
vault_passphrase_file: /etc/valet/vault_passphrase
```

The file must be owned by `valet` and mode `0400` or `0600`; `valetd` refuses group/world-readable passphrase files and symlinks. The file is readable by `valet` (needed for service and admin commands), not by agent users. Keep a secure backup: it cannot be recovered from the vault.

## 2. Administer Secrets (Human-Only)

Use the installed `valet` binary as the `valet` service user with the same data directory the service uses:

```bash
sudo -u valet XDG_DATA_HOME=/var/lib/valet /usr/local/bin/valet admin add stripe
```

The CLI reads `vault_passphrase_file` from `/etc/valet/daemon.yaml`, so only the new secret is prompted via hidden terminal input. Never paste secrets into agent chat or environment variables. Agents added to `valet-agent` must start a new login session/process to inherit the new group membership.

Check the service and socket:

```bash
systemctl status valetd.socket valetd.service
```

After a reboot, `systemd-tmpfiles` recreates `/run/valet`, `valetd.socket` recreates `/run/valet/valet.sock` (`0660`, `valet:valet-agent`), and `valetd.service` starts with the socket passed in.

## 3. Recommended Host Kernel Setting (Linux)

Restrict `ptrace` to prevent same-user or sibling-process memory inspection:

```bash
sudo sysctl -w kernel.yama.ptrace_scope=1
```

Persist it in `/etc/sysctl.d/99-valet.conf`:

```ini
kernel.yama.ptrace_scope = 1
```

## 4. macOS (launchd)

```bash
./deploy/install.sh --dry-run
sudo ./deploy/install.sh
sudo cp deploy/launchd/com.valet.valetd.plist /Library/LaunchDaemons/
sudo launchctl load -w /Library/LaunchDaemons/com.valet.valetd.plist
```

Place your root-owned config and policy in `/etc/valet/daemon.yaml` and `/etc/valet/policy.yaml` (`0644`, owned by `root`). For a headless launchd setup, configure a passphrase file owned by `_valet` with mode `0400` or `0600`.

## 5. Uninstall

### Linux (systemd)

```bash
sudo systemctl disable --now valetd.service valetd.socket
sudo rm -f /etc/systemd/system/valetd.service /etc/systemd/system/valetd.socket
sudo rm -f /etc/tmpfiles.d/valet.conf
sudo systemctl daemon-reload
sudo rm -rf /etc/valet /var/lib/valet /run/valet /opt/valet
sudo rm -f /usr/local/bin/valet /usr/local/bin/valetd
sudo userdel valet && sudo groupdel valet-agent
```

### macOS (launchd)

```bash
sudo launchctl unload -w /Library/LaunchDaemons/com.valet.valetd.plist
sudo rm -f /Library/LaunchDaemons/com.valet.valetd.plist
sudo rm -rf /etc/valet /var/lib/valet /run/valet
```
