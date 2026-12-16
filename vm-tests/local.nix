# Test local signing and verification against Nix's native CA identities.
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
  extraPythonPackages = ps: [ ps.cryptography ];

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

    # Build the same chain both ways. No embedded store paths, self-references
    # or mode-specific environment variables: Nix's native CA results are an
    # independent oracle for the synthetic IA identities on this graph.
    environment.etc."laut-chain.nix".text = ''
      { ca ? true }:
      let
        mk = name: script: derivation {
          inherit name;
          system = builtins.currentSystem;
          builder = "/bin/sh";
          args = [ "-c" script ];
          __contentAddressed = ca;
        };
      in rec {
        a = mk "laut-local-a" "echo a > $out";
        b = mk "laut-local-b" "read x < ''${a}; echo \"$x b\" > $out";
      }
    '';
  };

  testScript = ''
    import base64
    import json
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    db = "/var/lib/laut/traces.sqlite"
    chain = "/etc/laut-chain.nix"

    def sql(query):
        return machine.succeed(f"sqlite3 {db} \"{query}\"").strip()

    machine.wait_for_file("/var/lib/laut/local.key.public")
    assert machine.succeed("stat -c %a /var/lib/laut/local.key").strip() == "600"
    public = machine.succeed("cat /var/lib/laut/local.key.public").strip().split(":")[1]
    public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public))

    expected = {}
    for attr in ("a", "b"):
        path = machine.succeed(f"nix-build {chain} -A {attr} --no-out-link").strip()
        # For b this is the resolved derivation, not the evaluation-time drv.
        drv = machine.succeed(f"nix-store -q --deriver {path}").strip()
        nar_hash = machine.succeed(f"nix-store -q --hash {path}").strip()
        expected[attr] = (drv.split("/")[-1].split("-")[0], path, nar_hash)

    ca_tokens = set(sql("SELECT signature FROM traces").splitlines())
    assert len(ca_tokens) == 2
    ia = "--arg ca false"
    machine.succeed(f"nix-build {chain} -A b {ia} --no-out-link")
    rows = sql("SELECT input_hash, signature FROM traces").splitlines()
    assert len(rows) == 4, rows
    signatures = {}
    for row in rows:
        key, token = row.split("|")
        header, body, sig = token.split(".")
        public_key.verify(base64.urlsafe_b64decode(sig + "=="), f"{header}.{body}".encode())
        payload = json.loads(base64.urlsafe_b64decode(body + "=="))
        inputs = payload["in"]
        from_ia = token not in ca_tokens
        assert inputs.get("from_ia", False) is from_ia, inputs
        assert inputs["rdrv_aterm_ca"] == key, inputs
        claim = payload["out"]["nix"]["out"]
        identity = (key, claim["path"], claim["hash"])
        assert identity in expected.values(), (identity, expected)
        signatures[key, from_ia] = token

    for key, _, _ in expected.values():
        assert (key, False) in signatures and (key, True) in signatures, signatures.keys()

    b_drv = machine.succeed(f"nix-instantiate {chain} -A b").strip()
    ia_drv = machine.succeed(f"nix-instantiate {chain} -A b {ia}").strip()
    assert b_drv != ia_drv

    def verify(drv):
        result = machine.succeed(f"su - alice -c 'laut verify {drv}'")
        assert f"out={expected['b'][1]}" in result.split(), result

    verify(b_drv)
    verify(ia_drv)

    def flip_signature(jws):
        signing_input, sig = jws.rsplit(".", 1)
        return f"{signing_input}.{'B' if sig[0] == 'A' else 'A'}{sig[1:]}"

    a_signature = signatures[expected["a"][0], False]
    sql(f"UPDATE traces SET signature = '{flip_signature(a_signature)}' WHERE signature = '{a_signature}'")

    # A valid IA signature at the same key must not rescue the broken CA chain.
    verify(ia_drv)
    status, out = machine.execute(f"su - alice -c 'laut verify {b_drv}' 2>&1")
    assert status == 118, f"expected exit 118, got {status}:\n{out}"
  '';
}
