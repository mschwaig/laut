# No embedded store paths or self-references: the synthetic IA identities
# should match native CA results for both steps of this particular graph.
{ ca ? true }:
let
  mk = name: script: derivation ({
    inherit name;
    system = builtins.currentSystem;
    builder = "/bin/sh";
    args = [ "-c" script ];
  } // (if ca then { __contentAddressed = true; } else { }));
in rec {
  a = mk "laut-local-a" "echo a > $out";
  b = mk "laut-local-b" "read x < ${a}; echo \"$x b\" > $out";
}
