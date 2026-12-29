# Build trace cache format (v1)

A cache groups [signed build statements](slsa-provenance-v1.md) by input
identity. Each collection also lists the NAR files available from that cache.

## Lookup keys

`laut sign-and-upload` publishes the same IA envelope under two keys:
`laut/nix-ia-drv-fully-masked/<masked hash>` and
`laut/nix-ca-rdrv/<hash part of the resolved derivation path>`. CA uses
only the latter. The local trace DB records the keys in one transaction;
remote uploads are separate requests. Finding a statement under either key
doesn't establish that it answers your question.

## Collection format

Each key holds one `application/json` document, in the order shown here
so streaming clients can read the download index first:

```json
{
  "version": 1,
  "nars": {
    "<uncompressed NAR SHA-256 in lowercase hex>": [
      {"url":"nar/example.nar.zst", "compression":"zstd", "fileHash":"sha256:...", "fileSize":12345}
    ]
  },
  "provenance": [
    {"payloadType":"application/vnd.in-toto+json", "payload":"...", "signatures":[{"keyid":"...", "sig":"..."}]}
  ]
}
```

`provenance` contains the same DSSE envelopes as `laut sign` and the local
trace DB. Only these envelopes supply evidence. The unsigned `nars` index
lists cache-specific representations in preference order. `fileHash` and
`fileSize` describe the downloaded file and are optional. After `nix copy`,
`laut sign-and-upload` reads matching `.narinfo` entries from the destination
cache. It uses the registered NAR hash even for IA, never the synthetic hash.
The index can be empty when only statements are available.

Uploads preserve other envelopes and representations, updating existing URLs
in place and appending new ones. An unattested collection can have an `outputs`
map only while `provenance` is empty. Verification ignores that map.
