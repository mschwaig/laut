# `snix-castore-entry-tvl-cl12216`

For each resolved object, `laut` serializes the output as a Snix castore `Entry`
protobuf with an empty root name and no length prefix, then encodes the
bytes in standard base64 with padding. The entry appears in the CA subject's
`digest` or in the IA subject's `annotations.resolvedOutput.digest`, where
it describes the rewritten output.

The suffix identifies the directory size calculation introduced in
[TVL CL 12216](https://cl.tvl.fyi/c/depot/+/12216): each descendant counts
twice. Directory sizes affect the serialized entries and the digests of
ancestor directories. [Snix CL 31566](https://cl.snix.dev/c/snix/+/31566)
explains how this calculation changed.

Reference implementation: [Snix `95cd1ba75`](https://github.com/mschwaig/snix/tree/95cd1ba7515d409edaf0dfb249f6cdf327f4c209/snix/castore).
