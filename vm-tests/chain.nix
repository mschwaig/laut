# greeting only reads its input. linked retains its path for diagnostics.
{ ca ? true }:
let
  mk = name: script: derivation ({
    inherit name;
    system = builtins.currentSystem;
    builder = "/bin/sh";
    args = [ "-c" script ];
  } // (if ca then { __contentAddressed = true; } else { }));
in rec {
  recipient = mk "recipient" "echo world > $out";
  greeting = mk "greeting" ''
    read name < ${recipient}
    echo "Hello, $name!" > $out
  '';
  linked = mk "linked" "echo ${greeting} ${recipient} ${greeting} > $out";
}
