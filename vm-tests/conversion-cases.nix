{ pkgs, case }:
let
  leaf = pkgs.runCommand "filename-leaf" {} "echo data > $out";
  external = script: ''
    dep=${leaf}
    hash=''${dep:11:32}
    ${script}
  '';
  # Choose a derivation (not a build) whose first hash character matches
  # the last character of the converted leaf hash. Only that one is built.
  crossing = seed: pkgs.runCommand "crossing" { inherit seed; } (external ''
    printf '%s%s' "$hash" "''${out:12:31}" > "$out"
  '');
  cases = {
    filename = "mkdir $out; touch $out/$(basename ${leaf})";
    self-filename = "mkdir $out; touch $out/$(basename $out)";
    self-directory = ''
      mkdir -p "$out/$(basename "$out")"
      printf '%s' "$out" > "$out/$(basename "$out")/data"
    '';
    full-file = external ''printf '%s' "$dep" > "$out"'';
    full-link = external ''ln -s "$dep" "$out"'';
    bare-file = external ''printf '%s' "$hash" > "$out"'';
    bare-link = external ''ln -s "$hash" "$out"'';
  };
in if case == "crossing" then
  pkgs.lib.findFirst (drv: builtins.substring 11 1 drv.outPath == "z")
    (throw "no crossing fixture for this nixpkgs pin") (builtins.genList crossing 256)
else pkgs.runCommand (if case == "filename" then "filename-root" else case) {} cases.${case}
