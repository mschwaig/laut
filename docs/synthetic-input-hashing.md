# Synthetic resolved-input identity

This is the **request** identified by `resolvedInput`, not the identity of any
output it produces. The input is a stored IA derivation and a resolution of
every selected `(input derivation, output name)` to a final path. Use the
[output assignment](synthetic-output-hashing.md) for ordinary dependencies
and retain fixed-output identities. Resolving an output to a different path
changes the request, even if its path never occurs in an environment variable.

## Construction

For conventional static `Derive` ATerms with one resolution per input:

1. Keep the derivation name (without its final `.drv`) and output names.
   Replace each output tuple by `(name,"","r:sha256","")`. Clear the input
   derivation map. The original input sources and all selected final input
   paths form the new source set. Use set semantics, including for two inputs
   resolved to the same path.
2. In the remaining recipe, substitute each selected **absolute** IA output
   path by its resolved path. Substitute each own absolute output path by
   `/` followed by the 52 Nix-base32 digits of the uncompressed SHA-256 of
   `nix-output:` followed by its output name. No NUL or newline is appended.
   The output's own eventual content must not be needed to name its request.
3. Serialize as `Derive(outputs,[],sources,system,builder,args,env)` in
   canonical ATerm syntax, without formatting whitespace. Preserve argument
   order. Sort outputs and environment pairs by key, and the source set by
   absolute path bytes. Use double-quoted strings, escaping `\`, `"`, LF, CR
   and tab as `\\`, `\"`, `\n`, `\r` and `\t`. Hash the exact serialized bytes.
4. For these bytes `A` and the sorted source set `S`, the fingerprint is

   ```text
   "text" || concat(":" || s for s in S) || ":sha256:" ||
   lowercase_hex(SHA256(A)) || ":/nix/store:" || name || ".drv"
   ```

   Sign the full SHA-256 of this fingerprint as `nix-store-fingerprint-sha256`.
   Fold and encode it as in the [output path construction](synthetic-output-hashing.md#pass-1-assign-the-path)
   to get the 32-character hash part used for lookup.

## Domain and argument

The argument applies to UTF-8 ATerms with unambiguous, non-overlapping
substitutions, unchanged map keys, no source needing readdressing after set
construction, and no introduced matches (including across replacement edges).
Identity substitutions are inert. Under these assumptions each replacement
affects only its original spans. The replacements commute, and path strings
and placeholders contain no ATerm escapes. Consequently byte substitution
after serialization, as in `compute_resolved_input_hash_ia`, gives the same
bytes as substitution before serialization. The ordered sets and maps remove
insertion order. The final fingerprint is then determined by those bytes,
the resolved reference set and the name.

This argument is conditional. In particular, serializing before substituting
an original source that is also an ordinary output could leave duplicate or
misordered sources. A replacement that is another substitution's key can make
sequential `HashMap` iteration order observable. These are separate review
cases; neither follows from agreement on output hashes. Nix's conversion of
realized store paths does not compute this request and cannot test this step.

## Independent example

For `self.drv`, use one selected dependency resolved to
`/nix/store/ffffffffffffffffffffffffffffffff-input-out`, no original sources,
and one output `out`. The independently specified ATerm is a single line:

```text
Derive([("out","","r:sha256","")],[],["/nix/store/ffffffffffffffffffffffffffffffff-input-out"],"x86_64-linux","/bin/sh",[],[("dep","/nix/store/ffffffffffffffffffffffffffffffff-input-out"),("out","/1rz4g4znpzjwh1xymhjpm42vipw92pr73vdgl6xs1hycac8kf2n9")])
```

Its SHA-256 is `041a19046d968fe166e3e5de80e75ccc04d187af8e84c6412418806c78b15876`.
The fingerprint includes the dependency once and gives
`/nix/store/s0nvh6mgl5784bbsfvxc8wy0csgp6km4-self.drv`. The regression
`ia_converts_to_floating_ca_with_placeholders` checks both the literal bytes
and that path; its expectations do not call Nix or the producer's hash helper.
