# Build Evidence Fixtures

`nix-ca-rdrv/<input-hash>` contains Sigstore v0.3 bundles as JSON Lines,
matching the runtime cache layout `traces/nix-ca-rdrv/<input-hash>`.

The 314 claims across 157 collections were originally migrated from the JWS
fixtures at `4ee196c` (authenticating each claim under the checked-in
`builderA` and `builderB` test keys before re-signing as SLSA Provenance v1
DSSE bundles), and subsequently migrated to:

- Versioned `buildType` URIs:
  `https://github.com/mschwaig/laut/slsa/build-types/ca/v1`
- Namespaced resolved-input digest scheme:
  `externalParameters.resolvedInput.digest["nix-ca-rdrv"]`

Every migrated bundle was authenticated against its original signature and
re-verified with `Bundle::verify` after re-signing. Output hashes, castore
entries, debug preimages, invocation IDs, and builder versions were preserved.

The legacy JWS `signatures/` directory and unused `lookup_by_*` dumps were
removed. Integration tests use these local fixtures and never query public
infrastructure.

The profile is documented in `docs/slsa-provenance-v1.md`.
