# Cross-compatibility VM test for direct IA (`ia/v1`) post-quantum laut
# signatures (Sigstore Bundle v2.0 + ML-DSA-65) between the modified Nix
# implementation (`nixLaut`) and `laut`:
#
# 1. Nix signs a multi-output IA derivation chain (ML-DSA-65 v2.0 + legacy
#    Ed25519 .narinfo) and uploads to an HTTP binary cache:
#    - New Nix substitutes both outputs + runtime dep via
#      `laut/nix-ia-drv-modulo/<hash>` with ZERO `.narinfo` GET requests and
#      strictly ONE fetch per derivation.
#    - Old unmodified Nix still substitutes via `.narinfo` (backwards compat).
#    - `laut verify` verifies Nix's ML-DSA-65 v2.0 bundles under `KeyLegacy`
#      and rejects them under non-legacy `Key`.
#    - `laut sign --ia-direct` accepts OpenSSL's ML-DSA-65 PKCS#8 PEM key
#      produced by `nix key generate-secret --key-type ml-dsa-65`.
# 2. `laut generate-key` (default ML-DSA-65, seed-only RFC 9881 PKCS#8 PEM) +
#    `laut sign-and-upload --ia-direct` uploads to a cache with ZERO `.narinfo`
#    files:
#    - `nix key convert-secret-to-public` loads `laut`'s seed-only PKCS#8 PEM.
#    - New Nix substitutes both outputs + runtime dep directly from `laut`'s
#      Bundle v2.0 ML-DSA-65 traces with ZERO `.narinfo` files on the cache.
#    - Coexistence: appending a classical v0.3 JSONL line to the same cache
#      object does not disturb Nix's v2.0 verification.
# 3. Negative checks + old-cache fallback:
#    - Untrusted ML-DSA-65 keys and tampered v2.0 signatures are rejected by
#      both Nix and `laut`.
#    - A legacy cache with only `.narinfo` (no `laut/`) still works on new Nix.
{
  pkgs,
  system,
  laut,
  nixLaut,
  oldNixPackage ? pkgs.nixVersions.nix_2_34,
  ...
}:
let
  testLib = import (pkgs.path + "/nixos/lib/testing-python.nix") { inherit system; };

  # Self-contained 2-step IA chain (`dep -> app`) where `app` has two outputs
  # (`out` and `dev`) and `app.out` holds a runtime reference to `dep.out`.
  iaChainExpr = pkgs.writeText "ia-chain.nix" ''
    let
      shell = builtins.storePath "${pkgs.busybox}";
      dep = derivation {
        name = "laut-ia-dep";
        system = "${system}";
        builder = "''${shell}/bin/sh";
        args = [ "-c" "''${shell}/bin/mkdir -p $out; echo dep-payload > $out/data" ];
      };
      app = derivation {
        name = "laut-ia-app";
        system = "${system}";
        builder = "''${shell}/bin/sh";
        outputs = [ "out" "dev" ];
        args = [
          "-c"
          "''${shell}/bin/mkdir -p $out $dev; echo ''${dep} > $out/dep-ref; echo app-bin > $out/bin; echo app-hdr > $dev/header"
        ];
      };
    in { inherit dep app; }
  '';

  cache = import ./machines/cache.nix {
    inherit pkgs system;
    inherit (pkgs) lib;
    cachePort = 9000;
    cacheStoreUrl = "http://cache:9000";
  };

  commonNode = {
    virtualisation = {
      memorySize = 2048;
      cores = 2;
      diskSize = 2048;
      restrictNetwork = true;
      writableStore = true;
      useNixStoreImage = true;
      mountHostNixStore = false;
      additionalPaths = [ pkgs.busybox ];
    };
    environment.etc."ia-chain.nix".source = iaChainExpr;
    environment.systemPackages = [ laut pkgs.curl pkgs.python3 pkgs.jq ];
  };
in
testLib.runTest {
  name = "laut-ia-direct-interop";

  nodes = {
    inherit cache;

    builder = {
      imports = [ commonNode ];
      nix = {
        package = nixLaut;
        settings = {
          experimental-features = [ "nix-command" ];
          substituters = pkgs.lib.mkForce [ ];
        };
      };
      environment.etc."nix/legacy-ed25519.key".source = ../testkeys/builderA_key.private;
      environment.etc."nix/legacy-ed25519.public".source = ../testkeys/builderA_key.public;
    };

    verifier = {
      imports = [ commonNode ];
      nix = {
        package = nixLaut;
        settings = {
          experimental-features = [ "nix-command" ];
          substituters = pkgs.lib.mkForce [ ];
          require-sigs = true;
        };
      };
    };

    oldclient = {
      imports = [ commonNode ];
      nix = {
        package = oldNixPackage;
        settings = {
          experimental-features = [ "nix-command" ];
          substituters = pkgs.lib.mkForce [ ];
          require-sigs = true;
        };
      };
    };
  };

  testScript = ''
    import base64
    import json
    import re

    start_all()
    cache.wait_for_unit("http-cache-server.service")
    cache.wait_for_open_port(9000)
    builder.wait_for_unit("multi-user.target")
    verifier.wait_for_unit("multi-user.target")
    oldclient.wait_for_unit("multi-user.target")

    def reset_cache():
        cache.succeed("systemctl stop http-cache-server.service")
        cache.succeed("rm -rf /var/lib/cache/*")
        cache.succeed(
            "mkdir -p /var/lib/cache/nar; "
            "printf 'StoreDir: /nix/store\\nWantMassQuery: 1\\nPriority: 30\\n' > /var/lib/cache/nix-cache-info"
        )
        cache.succeed("systemctl start http-cache-server.service")
        cache.wait_for_open_port(9000)
        builder.succeed("rm -rf /root/.cache/nix")

    def reset_verifier_store(paths):
        # Clear narinfo disk cache and delete target paths in reverse order
        # (dependents before dependencies) so every scenario performs a genuine
        # network substitution of the entire chain.
        verifier.succeed("rm -rf /root/.cache/nix /root/.cache/laut")
        for p in reversed(paths):
            verifier.succeed(f"if [ -e {p} ]; then nix-store --delete --ignore-liveness {p}; fi")
            verifier.succeed(f"test ! -e {p}")

    def cache_http_log_lines():
        return cache.succeed("journalctl -u http-cache-server.service --no-pager").splitlines()

    def write_verify_config(machine, spec):
        machine.succeed(
            f"mkdir -p /etc/laut && cat > /etc/laut/verify.json <<'EOF'\n{json.dumps(spec)}\nEOF"
        )

    # =========================================================================
    # Scenario 1: Nix signs (ML-DSA-65 v2.0 + legacy Ed25519 .narinfo)
    # =========================================================================
    reset_cache()

    builder.succeed("nix key generate-secret --key-type ml-dsa-65 --key-name nix-mldsa65 > /tmp/nix-mldsa65.key")
    nix_mldsa65_pub = builder.succeed(
        "nix key convert-secret-to-public --key-name nix-mldsa65 < /tmp/nix-mldsa65.key"
    ).strip()
    legacy_pub = builder.succeed("cat /etc/nix/legacy-ed25519.public").strip()
    assert ":ml-dsa-65:" in nix_mldsa65_pub, nix_mldsa65_pub

    dep_drv = builder.succeed("nix-instantiate /etc/ia-chain.nix -A dep").strip()
    app_drv = builder.succeed("nix-instantiate /etc/ia-chain.nix -A app").strip()
    builder.succeed("nix build -f /etc/ia-chain.nix dep app.out app.dev --no-link")
    dep_out = builder.succeed(f"nix-store -q --outputs {dep_drv}").strip()
    app_outs = builder.succeed(f"nix-store -q --outputs {app_drv}").strip().splitlines()
    assert len(app_outs) == 2, app_outs
    all_built = [dep_out] + app_outs

    # Copy both outputs (and runtime dep) to HTTP cache, signing laut/ v2.0
    # with ML-DSA-65 and legacy .narinfo with Ed25519.
    builder.succeed(
        f"nix copy --to 'http://cache:9000?secret-keys=/tmp/nix-mldsa65.key,/etc/nix/legacy-ed25519.key' "
        f"{' '.join(app_outs)}"
    )

    # Cache must hold exactly 2 laut/nix-ia-drv-modulo files (one for dep, one for app).
    laut_files = sorted(cache.succeed("ls /var/lib/cache/laut/nix-ia-drv-modulo").split())
    assert len(laut_files) == 2, laut_files
    for h in laut_files:
        assert re.fullmatch(r"[0-9a-f]{64}", h), h

    # Verify each envelope is plain DSSE v1 (ML-DSA-65) with sha256:<spki-fp>
    # keyid and app's single envelope carries both `out` and `dev` with signed nix_narinfo.
    found_multi = False
    for h in laut_files:
        lines = cache.succeed(f"cat /var/lib/cache/laut/nix-ia-drv-modulo/{h}").strip().splitlines()
        assert len(lines) == 1, f"expected 1 ML-DSA-65 DSSE v1 line, got {len(lines)}"
        env = json.loads(lines[0])
        assert "mediaType" not in env, env
        assert env["payloadType"] == "application/vnd.in-toto+json", env["payloadType"]
        assert len(env["signatures"]) == 1, env["signatures"]
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", env["signatures"][0]["keyid"]), env["signatures"][0]["keyid"]
        sig_bytes = base64.b64decode(env["signatures"][0]["sig"])
        assert len(sig_bytes) == 3309, f"expected 3309-byte ML-DSA-65 sig, got {len(sig_bytes)}"
        stmt = json.loads(base64.b64decode(env["payload"]))
        assert stmt["predicate"]["buildDefinition"]["buildType"] == "https://github.com/mschwaig/laut/slsa/build-types/ia/v1"
        names = {s["name"] for s in stmt["subject"]}
        if names == {"out", "dev"}:
            found_multi = True
            for s in stmt["subject"]:
                ni = s["annotations"]["nix_narinfo"]
                assert ni["url"].startswith("nar/")
                assert ni["narSize"] > 0
                assert "compression" in ni
    assert found_multi, "expected one envelope covering both out and dev of app"

    # 1a. New Nix verifier substitutes BOTH app.out and app.dev (plus dep)
    # trusting ONLY nix-mldsa65! Local building is disabled (--max-jobs 0).
    verifier_app_drv = verifier.succeed("nix-instantiate /etc/ia-chain.nix -A app").strip()
    assert verifier_app_drv == app_drv
    log_before = len(cache_http_log_lines())
    verifier.succeed(
        f"nix build -f /etc/ia-chain.nix app.out app.dev --no-link --max-jobs 0 "
        f"--option substituters 'http://cache:9000' "
        f"--option trusted-public-keys '{nix_mldsa65_pub}'"
    )
    new_logs = cache_http_log_lines()[log_before:]
    narinfo_gets = [l for l in new_logs if "GET " in l and ".narinfo" in l]
    laut_gets = [l for l in new_logs if "GET /laut/nix-ia-drv-modulo/" in l]
    print("Scenario 1a HTTP logs:\n" + "\n".join(new_logs))
    assert len(narinfo_gets) == 0, f"expected ZERO .narinfo GETs, got: {narinfo_gets}"
    assert len(laut_gets) == 2, f"expected exactly 2 laut GETs (1 per drv), got: {laut_gets}"

    for p in app_outs:
        verifier.succeed(f"test -d {p}")

    # 1b. Old unmodified Nix client still substitutes via legacy .narinfo!
    oldclient.succeed(
        f"nix build -f /etc/ia-chain.nix app.out --no-link --max-jobs 0 "
        f"--option substituters 'http://cache:9000' "
        f"--option trusted-public-keys '{legacy_pub}'"
    )

    # 1c. `laut verify` verifies Nix's ML-DSA-65 v2.0 bundle under `KeyLegacy`
    # and rejects under non-legacy `Key`!
    write_verify_config(verifier, {
        "caches": ["http://cache:9000"],
        "trust_model": {"threshold": 1, "of": [{"key_legacy": nix_mldsa65_pub}]},
    })
    verifier.succeed("rm -rf /root/.cache/laut")
    verifier.succeed(f"laut verify --config /etc/laut/verify.json {app_drv}")

    write_verify_config(verifier, {
        "caches": ["http://cache:9000"],
        "trust_model": {"key": nix_mldsa65_pub},
    })
    verifier.succeed("rm -rf /root/.cache/laut")
    status, out = verifier.execute(f"laut verify --config /etc/laut/verify.json {app_drv} 2>&1")
    assert status == 118, f"non-legacy Key must reject ia/v1, got {status}:\n{out}"

    # 1d. PKCS#8 interop (OpenSSL -> laut): `laut sign --ia-direct` parses
    # OpenSSL's ML-DSA-65 PKCS#8 PEM key generated by `nix key generate-secret`.
    laut_signed_from_nix_key = builder.succeed(
        f"laut sign --ia-direct --secret-key-file /tmp/nix-mldsa65.key {dep_drv}"
    ).strip()
    parsed_laut_dsse = json.loads(laut_signed_from_nix_key)
    assert "mediaType" not in parsed_laut_dsse and parsed_laut_dsse["payloadType"] == "application/vnd.in-toto+json"

    # =========================================================================
    # Scenario 2: `laut generate-key` (default ML-DSA-65, seed-only PKCS#8 PEM)
    #             + `laut sign-and-upload --ia-direct` -> ZERO .narinfo on cache
    #             -> New Nix verifies & substitutes!
    # =========================================================================
    reset_cache()
    reset_verifier_store(all_built)

    key_path = "/tmp/laut-mldsa65.key"
    builder.succeed(f"laut generate-key {key_path}")
    laut_pub_pem = builder.succeed(f"cat {key_path}.public").strip()
    assert laut_pub_pem.startswith("-----BEGIN PUBLIC KEY-----"), laut_pub_pem

    # PKCS#8 interop (laut -> OpenSSL/Nix): Nix loads `laut`'s seed-only
    # RFC 9881 PKCS#8 PEM and produces a single-line trusted-public-keys spec
    # with the exact same SPKI DER.
    laut_pub_spec = builder.succeed(
        f"nix key convert-secret-to-public --key-name laut-mldsa65 < {key_path}"
    ).strip()
    assert laut_pub_spec.startswith("laut-mldsa65:ml-dsa-65:"), laut_pub_spec
    pem_body_b64 = "".join(
        line for line in laut_pub_pem.splitlines() if not line.startswith("-----")
    )
    assert laut_pub_spec.split(":", 2)[2] == pem_body_b64, "SPKI mismatch between laut and Nix"

    builder.succeed(
        f"laut sign-and-upload --ia-direct --secret-key-file {key_path} "
        f"--to http://cache:9000 --db /tmp/laut-mldsa65.sqlite {dep_drv}"
    )
    builder.succeed(
        f"laut sign-and-upload --ia-direct --secret-key-file {key_path} "
        f"--to http://cache:9000 --db /tmp/laut-mldsa65.sqlite {app_drv}"
    )

    # Confirm ZERO .narinfo files exist on the cache!
    narinfos_on_cache = cache.succeed("find /var/lib/cache -name '*.narinfo'").strip()
    assert narinfos_on_cache == "", f"expected no .narinfo files, found: {narinfos_on_cache}"

    # Confirm laut produced the exact same two hashDerivationModulo filenames as Nix!
    laut_files_2 = sorted(cache.succeed("ls /var/lib/cache/laut/nix-ia-drv-modulo").split())
    assert laut_files_2 == laut_files, f"hash mismatch between Nix ({laut_files}) and laut ({laut_files_2})"

    # Also upload a classical v0.3 Ed25519ph ia/v1 line into the same JSONL
    # collection to prove v2.0/v0.3 coexistence: Nix ignores the v0.3 line and
    # still substitutes via the ML-DSA-65 v2.0 line.
    builder.succeed(
        f"laut sign-and-upload --ia-direct --secret-key-file /etc/nix/legacy-ed25519.key "
        f"--to http://cache:9000 --db /tmp/laut-ed.sqlite {app_drv}"
    )

    # New Nix substitutes BOTH app.out and app.dev + dep straight from laut's cache!
    log_before = len(cache_http_log_lines())
    verifier.succeed(
        f"nix build -f /etc/ia-chain.nix app.out app.dev --no-link --max-jobs 0 "
        f"--option substituters 'http://cache:9000' "
        f"--option trusted-public-keys '{laut_pub_spec}'"
    )
    new_logs = cache_http_log_lines()[log_before:]
    narinfo_gets = [l for l in new_logs if "GET " in l and ".narinfo" in l]
    laut_gets = [l for l in new_logs if "GET /laut/nix-ia-drv-modulo/" in l]
    assert len(narinfo_gets) == 0, f"expected ZERO .narinfo GETs, got: {narinfo_gets}"
    assert len(laut_gets) == 2, f"expected 2 laut GETs, got: {laut_gets}"

    # `laut verify` also verifies its own ML-DSA-65 v2.0 bundles under KeyLegacy
    # using both the tagged spec and the SPKI PEM written by `laut generate-key`.
    for pub_key_cfg in [laut_pub_spec, laut_pub_pem]:
        write_verify_config(verifier, {
            "caches": ["http://cache:9000"],
            "trust_model": {"threshold": 1, "of": [{"key_legacy": pub_key_cfg}]},
        })
        verifier.succeed("rm -rf /root/.cache/laut")
        verifier.succeed(f"laut verify --config /etc/laut/verify.json {app_drv}")

    # =========================================================================
    # Scenario 3: Negative security tests + old-cache fallback
    # =========================================================================
    # 3a. Untrusted ML-DSA-65 key must fail substitution on new Nix.
    reset_verifier_store(all_built)
    builder.succeed("nix key generate-secret --key-type ml-dsa-65 --key-name wrong > /tmp/wrong.key")
    wrong_pub = builder.succeed(
        "nix key convert-secret-to-public --key-name wrong < /tmp/wrong.key"
    ).strip()
    verifier.fail(
        f"nix build -f /etc/ia-chain.nix app.out --no-link --max-jobs 0 "
        f"--option substituters 'http://cache:9000' "
        f"--option trusted-public-keys '{wrong_pub}'"
    )

    # 3b. Tampered DSSE signature must fail on both Nix and laut.
    for h in laut_files:
        raw_lines = cache.succeed(f"cat /var/lib/cache/laut/nix-ia-drv-modulo/{h}").strip().splitlines()
        out_lines = []
        for raw in raw_lines:
            b = json.loads(raw)
            if "mediaType" not in b and "signatures" in b:
                sig = bytearray(base64.b64decode(b["signatures"][0]["sig"]))
                sig[0] ^= 0xFF
                b["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
            out_lines.append(json.dumps(b, separators=(",", ":")))
        tampered = "\n".join(out_lines) + "\n"
        cache.succeed(f"cat > /var/lib/cache/laut/nix-ia-drv-modulo/{h} <<'EOF'\n{tampered}EOF")
    reset_verifier_store(all_built)
    verifier.fail(
        f"nix build -f /etc/ia-chain.nix app.out --no-link --max-jobs 0 "
        f"--option substituters 'http://cache:9000' "
        f"--option trusted-public-keys '{laut_pub_spec}'"
    )
    write_verify_config(verifier, {
        "caches": ["http://cache:9000"],
        "trust_model": {"threshold": 1, "of": [{"key_legacy": laut_pub_spec}]},
    })
    verifier.succeed("rm -rf /root/.cache/laut")
    status, _ = verifier.execute(f"laut verify --config /etc/laut/verify.json {app_drv}")
    assert status == 118, status

    # 3c. Old cache (ONLY legacy .narinfo, NO laut/ directory) still works on new Nix!
    reset_cache()
    reset_verifier_store(all_built)
    builder.succeed(
        f"nix copy --to 'http://cache:9000?secret-key=/etc/nix/legacy-ed25519.key' {' '.join(app_outs)}"
    )
    cache.succeed("rm -rf /var/lib/cache/laut")
    verifier.succeed(
        f"nix build -f /etc/ia-chain.nix app.out --no-link --max-jobs 0 "
        f"--option substituters 'http://cache:9000' "
        f"--option trusted-public-keys '{legacy_pub}'"
    )
  '';
}
