"""Generate independent vectors with OpenSSL 3.6. Only test keys are used."""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def openssl(*args):
    return subprocess.check_output(["openssl", *args])


def vector(name, key, *opts):
    spki = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")
    builder = "urn:laut:builder:sha256:" + hashlib.sha256(spki).hexdigest()
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"name": "out", "digest": {
            "nix-ca-store-path": "/nix/store/" + "0" * 32 + "-example",
            "nix-nar-sha256": "0" * 64,
        }}],
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/mschwaig/laut/slsa/build-types/ca/v1",
                "externalParameters": {
                    "resolvedInput": {"digest": {"nix-ca-rdrv": "0" * 32}},
                    "criticalFeatures": [],
                },
            },
            "runDetails": {
                "builder": {"id": builder},
                "metadata": {"invocationId": "1" * 32},
            },
        },
    }
    # These fixtures use only ASCII strings, arrays and objects, so this is JCS.
    payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    pae = f"DSSEv1 28 application/vnd.in-toto+json {len(payload)} ".encode() + payload
    digest = hashlib.sha256(hashlib.sha256(pae).digest()).digest()
    with tempfile.NamedTemporaryFile() as msg:
        msg.write(b"sigstore.dev/v1\0" + digest)
        msg.flush()
        sig = openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg.name, *opts)
    data = {"statement": statement, "signature": base64.b64encode(sig).decode()}
    (HERE / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n")


with tempfile.NamedTemporaryFile() as key:
    # RFC 8410 PKCS#8 with the same fixed test seed as the Rust test.
    key.write(bytes.fromhex("302e020100300506032b657004220420") + bytes([42]) * 32)
    key.flush()
    vector("ed25519", key.name)
vector("ml-dsa-65", HERE.parents[2] / "testkeys/builderA_key.private", "-pkeyopt", "deterministic:1")
