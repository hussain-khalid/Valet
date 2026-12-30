#!/bin/sh
set -eu

rm -f /run/valet/session.token

# Wait for the demo upstream TLS cert to be written to /certs/upstream.crt
i=0
while [ ! -s /certs/upstream.crt ]; do
  i=$((i + 1))
  if [ "$i" -gt 50 ]; then
    echo "Timed out waiting for /certs/upstream.crt" >&2
    exit 1
  fi
  sleep 0.1
done

# Generate a fresh demo passphrase and fake key inside valet's private volume
python3 - <<'PY'
import os
import secrets
from pathlib import Path

from valet.vault import EncryptedFileBackend, Vault

data_dir = Path("/var/lib/valet")
pass_file = data_dir / "demo.passphrase"
if not pass_file.exists():
    passphrase = secrets.token_hex(24)
    fd = os.open(pass_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(passphrase + "\n")
    os.chmod(pass_file, 0o400)

fake_key = "sk_test_DEMO_" + secrets.token_hex(16)
vault = Vault(
    backend=EncryptedFileBackend(
        vault_path=data_dir / "valet" / "vault.enc",
        passphrase_file=pass_file,
    )
)
vault.store("demo", fake_key)
print("Seeded demo vault with generated fake key under alias 'demo'.")
PY

exec valetd --config /etc/valet/daemon.yaml --host 0.0.0.0 --port 8443
