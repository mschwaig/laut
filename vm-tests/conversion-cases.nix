{ pkgs, case }:
let
  leaf = pkgs.runCommand "filename-leaf" {} "echo data > $out";
  external = script: ''
    dep=${leaf}
    hash=''${dep:11:32}
    ${script}
  '';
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
in pkgs.runCommand (if case == "filename" then "filename-root" else case) {} cases.${case}
