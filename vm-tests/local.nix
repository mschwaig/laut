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
    environment.systemPackages = [ pkgs.sqlite pkgs.openssl.bin ];

    nix = {
      package = nixPackage;
      settings.experimental-features = [ "nix-command" "ca-derivations" ];
    };

    environment.etc."laut-chain.nix".source = ./chain.nix;
  };

  testScript = ''
    import base64
    import json
    import shlex

    db = "/var/lib/laut/traces.sqlite"
    chain = "/etc/laut-chain.nix"

    def sql(query):
        return machine.succeed(f"sqlite3 {db} {shlex.quote(query)}").strip()

    machine.wait_for_file("/var/lib/laut/local.key.public")
    assert machine.succeed("stat -c %a /var/lib/laut/local.key").strip() == "600"
    def verify_envelope(token):
        envelope = json.loads(token)
        assert "mediaType" not in envelope
        assert envelope["payloadType"] == "application/vnd.in-toto+json"
        payload_type = envelope["payloadType"].encode()
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature, = envelope["signatures"]
        # Independently reconstruct DSSE v1 PAE over the original payload bytes.
        pae = b" ".join([b"DSSEv1", str(len(payload_type)).encode(), payload_type,
                         str(len(payload)).encode(), payload])
        machine.succeed(
            f"echo {shlex.quote(signature['sig'])} | base64 -d > /tmp/sig",
            f"echo {base64.b64encode(pae).decode()} | base64 -d > /tmp/pae",
            "openssl pkeyutl -verify -rawin -pubin -inkey /var/lib/laut/local.key.public "
            "-in /tmp/pae -sigfile /tmp/sig",
        )
        return json.loads(payload)

    expected = {}
    for attr in ("recipient", "greeting"):
        path = machine.succeed(f"nix-build {chain} -A {attr} --no-out-link").strip()
        # For greeting this is the resolved derivation, not the evaluation-time drv.
        drv = machine.succeed(f"nix-store -q --deriver {path}").strip()
        nar_hash = machine.succeed(f"nix hash convert --to base16 $(nix-store -q --hash {path})").strip()
        expected[attr] = (drv.split("/")[-1].split("-")[0], path, nar_hash)

    ca_tokens = set(sql("SELECT signature FROM traces").splitlines())
    assert len(ca_tokens) == 2
    ia = "--arg ca false"
    machine.succeed(f"nix-build {chain} -A greeting {ia} --no-out-link")
    rows = sql("SELECT input_hash, signature FROM traces WHERE length(input_hash) = 32").splitlines()
    assert len(rows) == 4, rows
    signatures = {}
    resolutions = {}
    def project(fingerprint):
        buf = bytearray(20)
        for i, b in enumerate(bytes.fromhex(fingerprint)):
            buf[i % 20] ^= b
        n = int.from_bytes(buf, 'little')
        return "".join("0123456789abcdfghijklmnpqrsvwxyz"[(n >> i) & 31] for i in range(155, -1, -5))

    for row in rows:
        key, token = row.split("|")
        statement = verify_envelope(token)
        definition = statement["predicate"]["buildDefinition"]
        from_ia = token not in ca_tokens
        mode = "ia/v1" if from_ia else "ca/v1"
        assert definition["buildType"] == f"https://github.com/mschwaig/laut/slsa/build-types/{mode}"
        params = definition["externalParameters"]
        fp = "nix-store-fingerprint-sha256"
        subject, = statement["subject"]
        assert subject["name"] == "out"
        assert params["storeDir"] == "/nix/store"
        assert project(params["resolvedInput"]["digest"][fp]) == key
        assert params["resolvedInput"]["storePath"] == key + "-" + params["name"] + ".drv"
        info = subject["annotations"]["narinfo"]
        assert info["narSize"] > 0 and info["references"] == []
        assert ("ca" in info) == (not from_ia)
        if from_ia:
            scheme = "nix-ia-drv-fully-masked"
            masked = params["iaInput"]["digest"][scheme]
            assert sql(f"SELECT signature FROM traces WHERE input_hash = '{scheme}/{masked}'") == token
            subject = subject["annotations"]["resolvedOutput"]
        else:
            assert "iaInput" not in params
            assert "resolvedOutput" not in subject["annotations"]
            assert statement["predicate"]["runDetails"]["metadata"]["drvPath"] == params["resolvedInput"]["storePath"]
        digest = subject["digest"]
        assert subject["storePath"] == project(digest[fp]) + "-" + params["name"]
        path = params["storeDir"] + "/" + subject["storePath"]
        resolutions[key, from_ia] = (params["resolvedInput"], digest)
        identity = (key, path, digest["nix-nar-sha256"])
        assert identity in expected.values(), (identity, expected)
        signatures[key, from_ia] = token

    for key, _, _ in expected.values():
        assert (key, False) in signatures and (key, True) in signatures, signatures.keys()
        assert resolutions[key, False] == resolutions[key, True]

    ca_greeting = machine.succeed(f"nix-instantiate {chain} -A greeting").strip()
    ia_greeting = machine.succeed(f"nix-instantiate {chain} -A greeting {ia}").strip()
    assert ca_greeting != ia_greeting

    def verify(drv):
        result = machine.succeed(f"su - alice -c 'laut verify {drv}'")
        assert f"out={expected['greeting'][1]}" in result.split(), result

    verify(ca_greeting)
    verify(ia_greeting)
    direct = f"laut verify-ia-direct --public-key-file /var/lib/laut/local.key.public {ia_greeting}"
    machine.succeed(direct)

    # Only the two roots are supplied. Find both dependencies in the DB.
    for mode in ('ca', 'ia'):
        flag = ia if mode == 'ia' else ""
        machine.succeed(f"nix-build {chain} -A linked {flag} --no-out-link")
    for token in sql("SELECT signature FROM traces WHERE length(input_hash) = 32").splitlines():
        statement = json.loads(base64.b64decode(json.loads(token)['payload']))
        params = statement['predicate']['buildDefinition']['externalParameters']
        if params['name'] != 'linked':
            continue
        mode = 'ia' if 'iaInput' in params else 'ca'
        annotations = statement['subject'][0]['annotations']
        assert 'slots' not in annotations['localContent']
        refs = annotations['narinfo']['references']
        assert [r[33:] for r in refs] == ['greeting', 'recipient'], refs
        if mode == 'ia':
            assert annotations['resolvedOutput']['referenceHashes'] == [
                expected[name][1].split('/')[-1][:32] for name in ('greeting', 'recipient')
            ]
        machine.succeed(f"echo {shlex.quote(token)} > /tmp/{mode}.jsonl")
    report = machine.succeed(f"laut compare-outputs --db {db} /tmp/ca.jsonl /tmp/ia.jsonl")
    assert 'local=same  resolved=same  nar=different' in report, report
    assert report.count('local=same  resolved=same  nar=same') == 2, report
    assert 'incomplete' not in report, report
    linked = machine.succeed(f"nix-instantiate {chain} -A linked {ia}").strip()
    machine.succeed(f"laut verify-ia-direct --public-key-file /var/lib/laut/local.key.public {linked}")

    def flip_signature(envelope_json):
        envelope = json.loads(envelope_json)
        sig = envelope["signatures"][0]["sig"]
        envelope["signatures"][0]["sig"] = ("B" if sig[0] == "A" else "A") + sig[1:]
        return json.dumps(envelope, separators=(",", ":"))

    ca_recipient = signatures[expected["recipient"][0], False]
    sql(f"UPDATE traces SET signature = '{flip_signature(ca_recipient)}' WHERE signature = '{ca_recipient}'")

    # A valid IA signature at the same key must not rescue the broken CA chain.
    verify(ia_greeting)
    status, out = machine.execute(f"su - alice -c 'laut verify {ca_greeting}' 2>&1")
    assert status == 118, f"expected exit 118, got {status}:\n{out}"

    # Direct authorization of greeting remains usable without recipient's
    # history. Resolved verification must not downgrade to direct trust.
    ia_recipient = signatures[expected["recipient"][0], True]
    sql(f"DELETE FROM traces WHERE signature = '{ia_recipient}'")
    machine.succeed(direct)
    status, out = machine.execute(f"su - alice -c 'laut verify {ia_greeting}' 2>&1")
    assert status == 118, out
  '';
}
