{ pkgs, seed }:
let
  # Changing only an unused input perturbs the IA paths without changing
  # the bytes except through ordinary references. Share one dependency.
  leaf = pkgs.runCommand "rewrite-leaf" { inherit seed; } ''
    printf 'leaf' > "$out"
  '';
  sibling = pkgs.runCommand "rewrite-pair" { outputs = [ "out" "lib" ]; } ''
    mkdir "$lib" "$out"
    printf '%s' '${leaf}' > "$lib/data"
    ln -s "$lib/data" "$out/link"
    printf '%s' "$out" > "$out/self"
  '';
in pkgs.runCommand "rewrite-root" { } ''
  mkdir "$out"
  ln -s "$out/file" "$out/self"
  ln -s '${sibling}/link' "$out/external"
  {
    head -c 65519 /dev/zero
    printf '%s%s%s%s' "$out" '${leaf}' '${sibling.lib}' "$out"
    printf '%s' "''${out:11:16}" # not a complete reference
  } > "$out/file"
  chmod +x "$out/file"
''
