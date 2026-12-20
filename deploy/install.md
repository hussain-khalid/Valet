# Host Service Installation (Separate-User Isolated Mode)

This guide sets up `valetd` as a dedicated unprivileged OS user (`valet` on Linux, `_valet` on macOS) so the coding agent user cannot read the vault, daemon memory, config, or audit log.

## 1. Prepare User & Directories

Preview what will be created:

```bash
./deploy/install.sh --dry-run
```

Run as root:

```bash
sudo ./deploy/install.sh
```

Place your root-owned config and policy in `/etc/valet/daemon.yaml` and `/etc/valet/policy.yaml` (`0644`, owned by `root`).

## 2. Recommended Host Kernel Setting (Linux)

Restrict `ptrace` to prevent same-user or sibling-process memory inspection:

```bash
sudo sysctl -w kernel.yama.ptrace_scope=1
```

Persist it in `/etc/sysctl.d/99-valet.conf`:

```ini
kernel.yama.ptrace_scope = 1
```

## 3. Install & Start the Service

### Linux (systemd)

```bash
sudo cp deploy/systemd/valetd.service deploy/systemd/valetd.socket /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now valetd.socket valetd.service
```

Add the agent's OS user to `valet-agent` so it can connect to `/run/valet/valet.sock` (`0660`), while remaining unable to read `/var/lib/valet` (`0700`).

### macOS (launchd)

```bash
sudo cp deploy/launchd/com.valet.valetd.plist /Library/LaunchDaemons/
sudo launchctl load -w /Library/LaunchDaemons/com.valet.valetd.plist
```

## 4. Administer Secrets (Human-Only)

```bash
sudo -u valet valet admin add stripe
```

## 5. Uninstall

### Linux (systemd)

```bash
sudo systemctl disable --now valetd.service valetd.socket
sudo rm -f /etc/systemd/system/valetd.service /etc/systemd/system/valetd.socket
sudo systemctl daemon-reload
sudo rm -rf /etc/valet /var/lib/valet /run/valet
sudo userdel valet && sudo groupdel valet-agent
```

### macOS (launchd)

```bash
sudo launchctl unload -w /Library/LaunchDaemons/com.valet.valetd.plist
sudo rm -f /Library/LaunchDaemons/com.valet.valetd.plist
sudo rm -rf /etc/valet /var/lib/valet /run/valet
```
