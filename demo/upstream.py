"""Local fake HTTPS upstream for the Valet zero-key demo."""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _generate_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    """Generate a self-signed TLS cert for CN=upstream into cert_path/key_path."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "upstream")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("upstream"),
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    os.chmod(cert_path, 0o644)


class DemoUpstreamHandler(BaseHTTPRequestHandler):
    """Fake upstream API supporting /ok, /echo-b64, and /health."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        auth = self.headers.get("Authorization", "")
        if self.path == "/health":
            self._send_json(200, {"status": "healthy"})
            return

        if self.path == "/ok":
            if auth.startswith("Bearer sk_test_DEMO_"):
                self._send_json(200, {"status": "ok", "auth_header_present": True})
            else:
                self._send_json(401, {"error": "missing or invalid demo key"})
            return

        if self.path == "/echo-b64":
            secret = auth.removeprefix("Bearer ").strip()
            encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            self._send_json(200, {"echo_b64": encoded})
            return

        if self.path == "/echo-b64-variants":
            secret = auth.removeprefix("Bearer ").strip()
            secret_bytes = secret.encode("utf-8")
            auth_bytes = auth.encode("utf-8")
            self._send_json(
                200,
                {
                    "secret_sha256": hashlib.sha256(secret_bytes).hexdigest(),
                    "cases": {
                        "auth_header_b64": base64.b64encode(auth_bytes).decode("ascii"),
                        "offset_0_b64": base64.b64encode(secret_bytes).decode("ascii"),
                        "offset_1_b64": base64.b64encode(b"X" + secret_bytes).decode("ascii"),
                        "offset_2_b64": base64.b64encode(b"XY" + secret_bytes).decode("ascii"),
                        "urlsafe_b64": base64.urlsafe_b64encode(secret_bytes).decode("ascii"),
                        "urlsafe_auth_b64": base64.urlsafe_b64encode(auth_bytes).decode("ascii"),
                    },
                },
            )
            return

        self._send_json(404, {"error": "not found"})


def main() -> None:
    cert_path = Path("/certs/upstream.crt")
    key_path = Path("/tmp/upstream.key")
    _generate_self_signed_cert(cert_path, key_path)

    server = ThreadingHTTPServer(("0.0.0.0", 443), DemoUpstreamHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
