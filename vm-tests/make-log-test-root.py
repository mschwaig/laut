"""Deterministic PUBLIC TEST KEYS and standard private-log TrustedRoots.

Uses ECDSA P-384 for the primary private Rekor v2 test log (exercising P-384
checkpoints end-to-end) and Ed25519 for the wrong-log root.
"""
import base64
import hashlib
import json
import pathlib
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)

# Primary private test log: ECDSA P-384 (SHA-384)
p384_key = ec.derive_private_key(0x09090909090909090909090909090909, ec.SECP384R1())
p384_der = p384_key.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
)
p384_log_id = hashlib.sha256(p384_der).digest()
(out / "log.pem").write_bytes(
    p384_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
)
(out / "log-root.json").write_text(
    json.dumps(
        {
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [
                {
                    "baseUrl": "http://rekor",
                    "hashAlgorithm": "SHA2_256",
                    "logId": {"keyId": base64.b64encode(p384_log_id).decode()},
                    "publicKey": {
                        "keyDetails": "PKIX_ECDSA_P384_SHA_384",
                        "rawBytes": base64.b64encode(p384_der).decode(),
                        "validFor": {"start": "2020-01-01T00:00:00Z"},
                    },
                }
            ],
        }
    )
)

# Wrong log root (Ed25519) for negative verification test
wrong_key = Ed25519PrivateKey.from_private_bytes(bytes([10]) * 32)
wrong_pub = wrong_key.public_key()
wrong_der = wrong_pub.public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
)
wrong_raw = wrong_pub.public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
wrong_id = hashlib.sha256(b"rekor\n\x01" + wrong_raw).digest()
(out / "wrong-log-root.json").write_text(
    json.dumps(
        {
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [
                {
                    "baseUrl": "http://rekor",
                    "hashAlgorithm": "SHA2_256",
                    "logId": {"keyId": base64.b64encode(wrong_id).decode()},
                    "publicKey": {
                        "keyDetails": "PKIX_ED25519",
                        "rawBytes": base64.b64encode(wrong_der).decode(),
                        "validFor": {"start": "2020-01-01T00:00:00Z"},
                    },
                }
            ],
        }
    )
)
