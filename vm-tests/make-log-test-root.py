"""PUBLIC TEST KEYS and standard private-log TrustedRoots for VM tests.

Generates:
- Primary post-quantum Rekor v2 `serve-identity` test log (ML-DSA-44 via OpenSSL 3.5+):
  `identity-log.pem`, `identity-log-root.json`, `wrong-identity-log-root.json`,
  and minimal `oidc-config.json`.
- Classical Rekor v2 `serve` test log (Ed25519 + wrong Ed25519 root) for
  Sigstore Bundle v0.3 coexistence and `sigstore-go` interop:
  `log.pem`, `log-root.json`, `wrong-log-root.json`.
"""
import base64
import hashlib
import json
import pathlib
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)


def generate_mldsa44_log(priv_path: pathlib.Path, origin: str):
    raw_priv = priv_path.with_suffix(".both.pem")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ML-DSA-44", "-out", str(raw_priv)],
        check=True,
    )
    # Go 1.27 crypto/x509 requires RFC 9881 seed-only PKCS#8 ML-DSA private keys.
    subprocess.run(
        [
            "openssl",
            "pkey",
            "-in",
            str(raw_priv),
            "-provparam",
            "ml-dsa.output_formats=seed-only",
            "-out",
            str(priv_path),
        ],
        check=True,
    )
    raw_priv.unlink()
    spki_der = subprocess.run(
        ["openssl", "pkey", "-in", str(priv_path), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    assert len(spki_der) == 1334, f"unexpected ML-DSA-44 SPKI DER length: {len(spki_der)}"
    raw_pub = spki_der[-1312:]
    log_id = hashlib.sha256(origin.encode() + b"\n\x06" + raw_pub).digest()
    return {
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "tlogs": [
            {
                "baseUrl": f"http://{origin}",
                "hashAlgorithm": "SHA2_256",
                "logId": {"keyId": base64.b64encode(log_id).decode()},
                "publicKey": {
                    "keyDetails": "ML_DSA_44",
                    "rawBytes": base64.b64encode(spki_der).decode(),
                    "validFor": {"start": "2020-01-01T00:00:00Z"},
                },
            }
        ],
    }


# Post-quantum Rekor v2 `serve-identity` log (ML-DSA-44)
(out / "identity-log-root.json").write_text(
    json.dumps(generate_mldsa44_log(out / "identity-log.pem", "rekor-identity"))
)
(out / "wrong-identity-log-root.json").write_text(
    json.dumps(generate_mldsa44_log(out / "wrong-identity-log.pem", "rekor-identity"))
)
(out / "oidc-config.json").write_text(json.dumps({"OIDCIssuers": {}}))

# Classical Rekor v2 `serve` test logs (Ed25519)
for name, seed in [("log", 9), ("wrong-log", 10)]:
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    pub = key.public_key()
    der = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    log_id = hashlib.sha256(b"rekor\n\x01" + raw).digest()
    if name == "log":
        (out / "log.pem").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    (out / f"{name}-root.json").write_text(
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
                "tlogs": [
                    {
                        "baseUrl": "http://rekor",
                        "hashAlgorithm": "SHA2_256",
                        "logId": {"keyId": base64.b64encode(log_id).decode()},
                        "publicKey": {
                            "keyDetails": "PKIX_ED25519",
                            "rawBytes": base64.b64encode(der).decode(),
                            "validFor": {"start": "2020-01-01T00:00:00Z"},
                        },
                    }
                ],
            }
        )
    )
