"""Adversarial mutations of private-test bundles (both Sigstore v2.0 and v0.3).

Usage: mutate-bundles.py <trace-scheme-dir> <mode>
Pass the scheme leaf, e.g. /var/lib/cache/traces/nix-ca-rdrv,
not the traces namespace root.
"""
import base64
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
mode = sys.argv[2]


def mutate_v2(bundle, mode):
    vm = bundle["verificationMaterial"]
    if mode == "strip":
        # Attempting to downgrade a logged v2.0 bundle to a direct publicKey
        # bundle must fail even without --require-log (domain separation!).
        sig = vm["transparencyLogProof"]["signature"]
        bundle["verificationMaterial"] = {"publicKey": {"signature": sig}}
        return
    if mode == "payload":
        payload = json.loads(base64.b64decode(bundle["payload"]["payload"]))
        payload["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"]["nix-ca-rdrv"] = "0" * 32
        bundle["payload"]["payload"] = base64.b64encode(json.dumps(payload).encode()).decode()
        return
    if mode == "signature":
        tlp = vm["transparencyLogProof"]
        raw = bytearray(base64.b64decode(tlp["signature"]["signature"]))
        raw[0] ^= 0xFF
        tlp["signature"]["signature"] = base64.b64encode(bytes(raw)).decode()
        return

    tlp = vm["transparencyLogProof"]
    proof_text = base64.b64decode(tlp["proof"]).decode("utf-8")
    header_block, checkpoint = proof_text.split("\n\n", 1)
    header_lines = header_block.split("\n")
    if mode == "checkpoint":
        checkpoint = checkpoint.replace("rekor-identity", "wrong-identity", 1)
    elif mode == "proof":
        header_lines.append(base64.b64encode(bytes(32)).decode())
    elif mode == "index":
        header_lines = [
            "index 9223372036854775807" if line.startswith("index ") else line
            for line in header_lines
        ]
    else:
        raise ValueError(mode)
    mutated = "\n".join(header_lines) + "\n\n" + checkpoint
    tlp["proof"] = base64.b64encode(mutated.encode("utf-8")).decode()


def mutate_v03(bundle, mode):
    envelope = bundle["dsseEnvelope"]
    entries = bundle["verificationMaterial"].get("tlogEntries", [])
    if mode == "strip":
        bundle["verificationMaterial"].pop("tlogEntries", None)
    elif mode == "payload":
        payload = json.loads(base64.b64decode(envelope["payload"]))
        payload["predicate"]["buildDefinition"]["externalParameters"]["resolvedInput"]["digest"]["nix-ca-rdrv"] = "0" * 32
        envelope["payload"] = base64.b64encode(json.dumps(payload).encode()).decode()
    elif mode == "signature":
        envelope["signatures"][0]["sig"] = base64.b64encode(bytes(64)).decode()
    else:
        for entry in entries:
            if mode == "checkpoint":
                entry["inclusionProof"]["checkpoint"]["envelope"] = entry["inclusionProof"]["checkpoint"]["envelope"].replace("rekor", "wrong")
            elif mode == "proof":
                entry["inclusionProof"]["hashes"].append(base64.b64encode(bytes(32)).decode())
            elif mode == "index":
                entry["logIndex"] = "9223372036854775807"
            elif mode in ("binding", "verifier"):
                body = json.loads(base64.b64decode(entry["canonicalizedBody"]))
                metadata = body["spec"]["hashedRekordV002"]
                if mode == "binding":
                    metadata["data"]["digest"] = base64.b64encode(bytes(64)).decode()
                else:
                    metadata["signature"]["verifier"]["publicKey"]["rawBytes"] = base64.b64encode(bytes(44)).decode()
                entry["canonicalizedBody"] = base64.b64encode(json.dumps(body).encode()).decode()
            else:
                raise ValueError(mode)


for path in directory.iterdir():
    if not path.is_file():
        continue
    bundles = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    for bundle in bundles:
        if bundle.get("mediaType") == "application/vnd.dev.sigstore.bundle.v2.0+json":
            mutate_v2(bundle, mode)
        else:
            mutate_v03(bundle, mode)
    path.write_text("".join(json.dumps(b, separators=(",", ":")) + "\n" for b in bundles))
