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

    environment.etc."laut-chain.nix".source = ./chain.nix;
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
    for attr in ("recipient", "greeting"):
        path = machine.succeed(f"nix-build {chain} -A {attr} --no-out-link").strip()
        # For greeting this is the resolved derivation, not the evaluation-time drv.
        drv = machine.succeed(f"nix-store -q --deriver {path}").strip()
        nar_hash = machine.succeed(f"nix-store -q --hash {path}").strip()
        expected[attr] = (drv.split("/")[-1].split("-")[0], path, nar_hash)

    ca_tokens = set(sql("SELECT signature FROM traces").splitlines())
    assert len(ca_tokens) == 2
    ia = "--arg ca false"
    machine.succeed(f"nix-build {chain} -A greeting {ia} --no-out-link")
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

    ca_greeting = machine.succeed(f"nix-instantiate {chain} -A greeting").strip()
    ia_greeting = machine.succeed(f"nix-instantiate {chain} -A greeting {ia}").strip()
    assert ca_greeting != ia_greeting

    def verify(drv):
        result = machine.succeed(f"su - alice -c 'laut verify {drv}'")
        assert f"out={expected['greeting'][1]}" in result.split(), result

    verify(ca_greeting)
    verify(ia_greeting)

    def flip_signature(jws):
        signing_input, sig = jws.rsplit(".", 1)
        return f"{signing_input}.{'B' if sig[0] == 'A' else 'A'}{sig[1:]}"

    ca_recipient = signatures[expected["recipient"][0], False]
    sql(f"UPDATE traces SET signature = '{flip_signature(ca_recipient)}' WHERE signature = '{ca_recipient}'")

    # A valid IA signature at the same key must not rescue the broken CA chain.
    verify(ia_greeting)
    status, out = machine.execute(f"su - alice -c 'laut verify {ca_greeting}' 2>&1")
    assert status == 118, f"expected exit 118, got {status}:\n{out}"
  '';
}
