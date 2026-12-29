# Build evidence fixtures

`nix-ca-rdrv/<input-hash>` contains a v1 JSON collection with an empty `nars`
index and two plain DSSE envelopes in `provenance`. The 157 collections
exercise the same code as a cache rooted at `laut/nix-ca-rdrv/`.

The 314 statements exercise the same dependency graph as `98ad0ce`.
The original path hashes alone cannot supply the full store fingerprints,
registered references or NAR sizes. As in `8b7dac3`, `bootstrap-tools` keeps
its actual self-referencing output. For each other output the fixture uses a
regular, non-executable file containing its former absolute path (no newline),
with no registered references. Its recursive content address is its NAR
SHA-256. These are test objects, not the original binaries. The new paths
are substituted into the resolved ATerms before sorting the sources and
computing the text fingerprints. The expected `hello` path refers to that
fixture file.

OpenSSL 3.6.4 signed the DSSE v1 PAE bytes using the fixture keys in `testkeys/`
and `openssl pkeyutl -sign -rawin -inkey KEY -in PAE`. The Rust integration
tests verify signatures produced by an independent implementation.

`consolidate.py` is an unauthenticated inspection tool. See the
[provenance profile](../../../docs/slsa-provenance-v1.md) for the wire format.
