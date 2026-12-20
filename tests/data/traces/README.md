# Build evidence fixtures

`nix-ca-rdrv/<input-hash>` contains two plain DSSE envelopes per line-delimited
collection. The 157 collections exercise the same code as a cache rooted at
`laut/nix-ca-rdrv/`.

The 314 statements exercise the derivation graph from the earlier corpus
at `5ce5009`. `bootstrap-tools` retains its real self-referencing output,
using the registered CA and references from `nix path-info --json`. The
other outputs are synthetic test data: the old compressed paths don't
supply the original fingerprint inputs. For each such output, use a regular
non-executable file containing its previous absolute store path (no newline),
hash its NAR with SHA-256 and use that address with no references and the
original store name. Substitute these paths in the resolved ATerms, re-sort
`inputSrcs`, and recompute the text fingerprints and cache keys.

The fixture keys in `testkeys/` signed the updated DSSE v1 PAE bytes with
OpenSSL 3.6.4 (`openssl pkeyutl -sign -rawin -inkey KEY -in PAE`). The Rust
integration tests therefore verify signatures from an independent implementation.

`consolidate.py` is an unauthenticated inspection tool. See the
[Nix build types](../../../docs/slsa-provenance-v1.md) and the
[signing and cache format](../../../docs/signing.md).
