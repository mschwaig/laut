# Build evidence fixtures

`nix-ca-rdrv/<input-hash>` contains two plain DSSE envelopes per line-delimited
collection. The 157 collections exercise the same code as a cache rooted at
`laut/nix-ca-rdrv/`.

The 314 statements come from the migrated build corpus at `98ad0ce`.
Only `predicate.runDetails.builder.id` changed to identify the ML-DSA-65
fixture keys in `testkeys/`. OpenSSL 3.5.9 signed the DSSE v1 PAE bytes
with `openssl pkeyutl -sign -rawin -inkey KEY -in PAE`. The Rust integration
tests therefore verify signatures produced by an independent implementation.

`consolidate.py` is an unauthenticated inspection tool. See the
[Nix build types](../../../docs/slsa-provenance-v1.md) and the
[signing and cache format](../../../docs/signing.md).
