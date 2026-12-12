# Tests local signing with default settings. The host enables only
# services.laut.sign and services.laut.verify, signs its own CA builds into
# its trace DB, and verifies them against its own key.
{
  system,
  pkgs,
  laut,
  nixPackage,
  ...
}:
let
  testLib = import (pkgs.path + "/nixos/lib/testing-python.nix") { inherit system; };
in
testLib.runTest {
  name = "laut-local-ca";

  nodes.machine = {
    imports = [ ../nixos ];

    services.laut.sign = {
      enable = true;
      package = laut;
    };
    services.laut.verify = {
      enable = true;
      package = laut;
    };

    # laut verify must work for unprivileged users.
    users.users.alice.isNormalUser = true;

    # To inspect and tamper with the trace DB.
    environment.systemPackages = [ pkgs.sqlite ];

    nix = {
      package = nixPackage;
      settings.experimental-features = [ "nix-command" "ca-derivations" ];
    };

    # Two CA derivations. b reads a's output, so verifying b has to resolve a.
    # The builders use only shell builtins, so they need nothing beyond the
    # sandbox's /bin/sh.
    environment.etc."laut-chain.nix".text = ''
      let
        mk = name: script: derivation {
          inherit name;
          system = builtins.currentSystem;
          builder = "/bin/sh";
          args = [ "-c" script ];
          __contentAddressed = true;
          outputHashMode = "recursive";
          outputHashAlgo = "sha256";
        };
      in rec {
        a = mk "laut-local-a" "echo a > $out";
        b = mk "laut-local-b" "read x < ''${a}; echo \"$x b\" > $out";
      }
    '';
  };

  testScript = ''
    db = "/var/lib/laut/traces.sqlite"
    chain = "/etc/laut-chain.nix"

    def sql(query):
        return machine.succeed(f"sqlite3 {db} \"{query}\"").strip()

    machine.wait_for_file("/var/lib/laut/local.key.public")
    assert machine.succeed("stat -c %a /var/lib/laut/local.key").strip() == "600"

    # a has no input derivations, so building it records exactly one trace.
    machine.succeed(f"nix-build {chain} -A a --no-out-link")
    rows = sql("SELECT input_hash, signature FROM traces").splitlines()
    assert len(rows) == 1, rows
    a_hash, a_signature = rows[0].split("|")

    machine.succeed(f"nix-build {chain} -A b --no-out-link")
    b_drv = machine.succeed(f"nix-instantiate {chain} -A b").strip()
    machine.succeed(f"su - alice -c 'laut verify {b_drv}'")

    def flip_signature(bundle_json):
        import json
        bundle = json.loads(bundle_json)
        assert bundle["mediaType"] == "application/vnd.dev.sigstore.bundle.v2.0+json", bundle["mediaType"]
        sig_obj = bundle["verificationMaterial"]["publicKey"]["signature"]
        sig = sig_obj["signature"]
        sig_obj["signature"] = ("B" if sig[0] == "A" else "A") + sig[1:]
        return json.dumps(bundle, separators=(",", ":"))

    tampered = flip_signature(a_signature).replace("'", chr(39) * 2)
    sql(f"UPDATE traces SET signature = '{tampered}' WHERE input_hash = '{a_hash}'")

    # With a's signatures broken, b no longer resolves. laut must report that
    # as a failed verification (exit 118), not as an error (exit 1).
    status, out = machine.execute(f"su - alice -c 'laut verify {b_drv}' 2>&1")
    assert status == 118, f"expected exit 118, got {status}:\n{out}"
  '';
}
