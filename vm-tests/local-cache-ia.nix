{ system, pkgs, pkgsIA, nixpkgs-under-test, laut, nixPackage, ... }:
let
  testLib = import (pkgs.path + "/nixos/lib/testing-python.nix") { inherit system; };
  cached = pkgsIA.iana-etc;
  # The VM's initial store registration does not preserve signatures. Supply
  # the original cache.nixos.org narinfo offline for `nix store copy-sigs`.
  cache = pkgs.runCommand "iana-etc-cache" {} ''
    mkdir -p $out
    echo 'StoreDir: /nix/store' > $out/nix-cache-info
    cp ${./zv16l3v2x7vmifs6biqav2m86b1njmj5.narinfo} $out/zv16l3v2x7vmifs6biqav2m86b1njmj5.narinfo
  '';
in
testLib.runTest {
  name = "laut-local-cache-ia";
  nodes.machine = {
    imports = [ ../nixos ];
    services.laut.sign = { enable = true; package = laut; };
    services.laut.verify = {
      enable = true;
      package = laut;
      trustModel = {
        threshold = 1;
        of = [
          { generated = true; }
          { key_legacy = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="; }
        ];
      };
    };
    nix.package = nixPackage;
    nix.settings.experimental-features = [ "nix-command" ];
    nix.settings.substituters = [];
    environment.systemPackages = [ pkgs.sqlite ];
    virtualisation.additionalPaths = [ cached cache ];
    environment.etc."first-protocol.nix".text = ''
      let pkgs = import ${nixpkgs-under-test} { config = {}; };
      in derivation {
        system = builtins.currentSystem;
        name = "first-protocol";
        builder = "/bin/sh";
        args = [ "-ec" "read line < ''${pkgs.iana-etc}/etc/protocols; echo \"$line\" > \"$out\"" ];
      }
    '';
    users.users.alice.isNormalUser = true;
  };
  testScript = ''
    machine.wait_for_file("/var/lib/laut/local.key.public")
    drv = machine.succeed("nix-instantiate /etc/first-protocol.nix").strip()
    machine.succeed(f"nix-store -r {drv}")
    db = "/var/lib/laut/traces.sqlite"
    # Both indexes must point at the same single locally signed execution.
    assert machine.succeed(f"sqlite3 {db} 'SELECT count(*), count(DISTINCT signature) FROM traces'").strip() == "2|1"
    machine.succeed("nix store copy-sigs --substituter file://${cache} ${cached}")
    verify = f"su - alice -c 'laut verify {drv}' 2>&1"
    result = machine.succeed(verify)
    assert "across 2 build-step position(s)" in result, result
    assert "ed25519:" in result, result
    # The daemon trusts cache.nixos.org, but laut must check the configured
    # key material itself, even when the name matches.
    machine.succeed("sed 's|6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=|diZIhvLSthXHFH+qz5dY/Fegz/u7Z+8aMekjrabc+fI=|' /etc/laut/verify.json > /tmp/wrong.json")
    status, result = machine.execute(f"laut verify --config /tmp/wrong.json {drv} 2>&1")
    assert status == 118, result
    machine.succeed(f"sqlite3 {db} 'DELETE FROM traces'")
    status, result = machine.execute(verify)
    assert status == 118, result
  '';
}
