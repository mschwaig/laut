{ pkgs, system, laut, laut-sign-only }:
let
  tools = pkgs.callPackage ../nix/rekor-test-tools.nix { };
  python = pkgs.python3.withPackages (p: [ p.cryptography ]);
  logMaterial = pkgs.runCommand "laut-public-test-log-keys" {
    nativeBuildInputs = [ python pkgs.openssl laut-sign-only ];
  } ''
    python ${./make-log-test-root.py} $out
    # Generate post-quantum test build keys (ML-DSA-44 for logged v2.0 +
    # ML-DSA-65 default for direct v2.0) via `laut generate-key`.
    laut generate-key --algorithm ml-dsa-44 $out/builder-mldsa44.key
    laut generate-key $out/builder-mldsa65.key
  '';
  # Opaque store-path context deliberately makes busybox an input source,
  # not an unsigned derivation dependency. Both tiny builds are self-contained.
  expression = ca: pkgs.writeText "small-sigstore-${if ca then "ca" else "ia"}.nix" ''
    let shell = builtins.storePath "${pkgs.busybox}"; in
    derivation {
      name = "laut-small-${if ca then "ca" else "ia"}";
      system = "${system}";
      builder = "''${shell}/bin/sh";
      outputs = [ "out" "dev" ];
      args = [ "-c" "''${shell}/bin/mkdir -p $out $dev; echo result > $out/result; echo header > $dev/header" ];
      ${pkgs.lib.optionalString ca ''
        __contentAddressed = true;
        outputHashMode = "recursive";
        outputHashAlgo = "sha256";
      ''}
    }
  '';
  verifyPqConfig = pkgs.writeText "verify-sigstore-pq.json" (builtins.toJSON {
    caches = [ "http://cache:9000" ];
    trust_model = {
      key = pkgs.lib.trim (builtins.readFile "${logMaterial}/builder-mldsa44.key.public");
    };
  });
  verifyDirect65Config = pkgs.writeText "verify-sigstore-mldsa65.json" (builtins.toJSON {
    caches = [ "http://cache:9000" ];
    trust_model = {
      key = pkgs.lib.trim (builtins.readFile "${logMaterial}/builder-mldsa65.key.public");
    };
  });
  verifyLegacyConfig = pkgs.writeText "verify-sigstore-v03.json" (builtins.toJSON {
    caches = [ "http://cache:9000" ];
    trust_model = {
      key = pkgs.lib.trim (builtins.readFile ../testkeys/builderA_key.public);
    };
  });
  defaults = {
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
    nix.settings = {
      experimental-features = [ "nix-command" "ca-derivations" ];
      substituters = pkgs.lib.mkForce [ ];
    };
    environment.etc = {
      "sigstore/identity-log-root.json".source = "${logMaterial}/identity-log-root.json";
      "sigstore/wrong-identity-log-root.json".source = "${logMaterial}/wrong-identity-log-root.json";
      "sigstore/log-root.json".source = "${logMaterial}/log-root.json";
      "sigstore/wrong-log-root.json".source = "${logMaterial}/wrong-log-root.json";
      "small-ca.nix".source = expression true;
      "small-ia.nix".source = expression false;
      "nix/test-public-key".source = ../testkeys/builderA_key.public;
      "nix/mldsa44.key.public".source = "${logMaterial}/builder-mldsa44.key.public";
      "nix/mldsa65.key.public".source = "${logMaterial}/builder-mldsa65.key.public";
      "laut/verify-pq.json".source = verifyPqConfig;
      "laut/verify-mldsa65.json".source = verifyDirect65Config;
      "laut/verify-v03.json".source = verifyLegacyConfig;
    };
    environment.systemPackages = [ pkgs.curl pkgs.python3 pkgs.jq ];
  };
  cache = import ./machines/cache.nix {
    inherit pkgs system;
    inherit (pkgs) lib;
    cachePort = 9000;
    cacheStoreUrl = "http://cache:9000";
  };
  testLib = import (pkgs.path + "/nixos/lib/testing-python.nix") { inherit system; };
  sign = testLib.runTest {
    name = "laut-small-sigstore-sign";
    inherit defaults;
    nodes = {
      inherit cache;
      # Post-quantum Rekor v2 `serve-identity` node (ML-DSA-44 checkpoints + c2sp.org/idleaf-tlog)
      rekor-identity = {
        networking.firewall.allowedTCPPorts = [ 80 ];
        systemd.services.rekor-identity = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            StateDirectory = "rekor-identity";
            ExecStart = "${tools}/bin/rekor-server serve-identity --hostname=rekor-identity --http-port=80 --http-address=0.0.0.0 --storage-dir=/var/lib/rekor-identity --signer-filepath=${logMaterial}/identity-log.pem --oidc-config=${logMaterial}/oidc-config.json --checkpoint-interval=100ms --batch-max-age=10ms";
          };
        };
      };
      # Classical Rekor v2 `serve` node (ECDSA P-384 checkpoints + hashedrekord v0.0.2)
      rekor = {
        networking.firewall.allowedTCPPorts = [ 80 ];
        systemd.services.rekor = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            StateDirectory = "rekor";
            ExecStart = "${tools}/bin/rekor-server serve --hostname=rekor --http-port=80 --http-address=0.0.0.0 --storage-dir=/var/lib/rekor --signer-filepath=${logMaterial}/log.pem --checkpoint-interval=100ms --batch-max-age=10ms";
          };
        };
      };
      builder = {
        environment.systemPackages = [ laut-sign-only tools ];
        environment.etc = {
          "nix/test-key".source = ../testkeys/builderA_key.private;
          "nix/mldsa44.key".source = "${logMaterial}/builder-mldsa44.key";
          "nix/mldsa65.key".source = "${logMaterial}/builder-mldsa65.key";
        };
        # Post-build hook signs with ML-DSA-44 and logs to `rekor-identity`
        # (Sigstore Bundle v2.0), AND also publishes a direct ML-DSA-65 v2.0
        # bundle into the same scheme-qualified trace collection to exercise
        # container & algorithm coexistence.
        nix.settings.post-build-hook = pkgs.writeShellScript "laut-logged-hook" ''
          set -eu
          ${laut-sign-only}/bin/laut sign-and-upload "$DRV_PATH" \
            --secret-key-file /etc/nix/mldsa44.key --to http://cache:9000 \
            --rekor http://rekor-identity --trusted-root /etc/sigstore/identity-log-root.json --include-preimage
          ${laut-sign-only}/bin/laut sign-and-upload "$DRV_PATH" \
            --secret-key-file /etc/nix/mldsa65.key --to http://cache:9000 --include-preimage
          ${pkgs.nix}/bin/nix copy --to http://cache:9000 --no-check-sigs $OUT_PATHS
        '';
      };
    };
    testScript = ''
      import base64
      import json

      trace_dir = "/var/lib/cache/laut/nix-ca-rdrv"
      start_all()
      rekor_identity.wait_for_unit("rekor-identity.service")
      rekor_identity.wait_for_open_port(80)
      rekor.wait_for_unit("rekor.service")
      rekor.wait_for_open_port(80)
      cache.wait_for_unit("http-cache-server.service")
      cache.wait_for_open_port(9000)
      builder.wait_for_unit("multi-user.target")
      cache.succeed("mkdir -p /var/lib/cache/laut; printf 'StoreDir: /nix/store\\nWantMassQuery: 0\\n' > /var/lib/cache/nix-cache-info")
      # The network restriction applies to the runtime, not source fetching
      # while Nix constructs the test closure.
      builder.fail("curl --connect-timeout 1 --max-time 2 http://192.0.2.1")

      for regime in ["ca", "ia"]:
          builder.succeed(f"nix-build /etc/small-{regime}.nix --no-out-link --no-substitute > /tmp/{regime}-outputs")
      drv = builder.succeed("nix-instantiate /etc/small-ca.nix").strip()
      outputs = " ".join(builder.succeed(f"nix path-info '{drv}^*'").split())

      # Default `laut generate-key` generates ML-DSA-65 RFC 9881 PEM and produces
      # direct Sigstore Bundle v2.0; attempting to log ML-DSA-65 fails explicitly.
      builder.succeed("laut generate-key /tmp/default65.key")
      builder.succeed("grep -q 'BEGIN PUBLIC KEY' /tmp/default65.key.public")
      builder.succeed(f"laut sign {drv} --out-paths '{outputs}' --secret-key-file /tmp/default65.key > /tmp/mldsa65-direct.json")
      builder.fail(f"laut sign {drv} --out-paths '{outputs}' --secret-key-file /tmp/default65.key --rekor http://rekor-identity --trusted-root /etc/sigstore/identity-log-root.json")

      # Direct + logged classical v0.3 coexistence (Ed25519ph + ECDSA P-384) via upstream sigstore-go
      builder.succeed(f"laut sign {drv} --out-paths '{outputs}' --secret-key-file /etc/nix/test-key > /tmp/v03-direct.json")
      builder.succeed("laut-interop /etc/sigstore/log-root.json /tmp/v03-direct.json ${../testkeys/builderA_key.public} direct")
      builder.succeed(f"laut sign {drv} --out-paths '{outputs}' --secret-key-file /etc/nix/test-key --rekor http://rekor --trusted-root /etc/sigstore/log-root.json > /tmp/v03-logged.json")
      builder.succeed("laut-interop /etc/sigstore/log-root.json /tmp/v03-logged.json ${../testkeys/builderA_key.public} logged")
      builder.succeed("laut generate-key --algorithm ecdsa-p384 /tmp/p384.key")
      builder.succeed(f"laut sign {drv} --out-paths '{outputs}' --secret-key-file /tmp/p384.key --rekor http://rekor --trusted-root /etc/sigstore/log-root.json > /tmp/p384-logged.json")
      builder.succeed("laut-interop /etc/sigstore/log-root.json /tmp/p384-logged.json /tmp/p384.key.public logged")

      # Inspect recorded logged Bundle v2.0 + direct plain DSSE v1 lines in the cache.
      assert cache.succeed("ls -A /var/lib/cache/laut").split() == ["nix-ca-rdrv"]
      lines = [json.loads(line) for line in cache.succeed(f"cat {trace_dir}/*").splitlines() if line.strip()]
      logged_v2 = [b for b in lines if b.get("mediaType") == "application/vnd.dev.sigstore.bundle.v2.0+json" and "transparencyLogProof" in b.get("verificationMaterial", {})]
      direct_dsse = [b for b in lines if "mediaType" not in b and "signatures" in b]
      assert len(logged_v2) == 2 and len(direct_dsse) == 2, (len(logged_v2), len(direct_dsse))

      recorded = logged_v2[0]
      assert recorded["mediaType"] == "application/vnd.dev.sigstore.bundle.v2.0+json"
      assert "dsseEnvelope" not in recorded
      statement = json.loads(base64.b64decode(recorded["payload"]["payload"]))
      assert statement["predicate"]["buildDefinition"]["buildType"] in (
          "https://github.com/mschwaig/laut/slsa/build-types/ca/v1",
          "https://github.com/mschwaig/laut/slsa/build-types/synthetic-ia/v1",
      )
      assert statement["predicate"]["buildDefinition"]["externalParameters"]["criticalFeatures"] == []
      params = statement["predicate"]["buildDefinition"]["externalParameters"]
      assert set(params) == {"resolvedInput", "criticalFeatures"}
      assert set(params["resolvedInput"]["digest"]) == {"nix-ca-rdrv"}
      for subject in statement["subject"]:
          assert set(subject["digest"]) == {"nix-ca-store-path", "nix-nar-sha256", "snix-castore-entry"}
          assert "mediaType" not in subject

      proof_text = base64.b64decode(recorded["verificationMaterial"]["transparencyLogProof"]["proof"]).decode("utf-8")
      assert proof_text.startswith("c2sp.org/tlog-proof@v1\n"), proof_text[:80]
      wire_bytes = lambda value: len(json.dumps(value, separators=(",", ":")).encode())
      print("sample logged v2.0 ML-DSA-44 bundle bytes (with debug preimage):", wire_bytes(recorded))
      print("sample direct DSSE v1 ML-DSA-65 envelope bytes (with debug preimage):", wire_bytes(direct_dsse[0]))

      # Stopping the identity log must not silently turn logged publication into direct.
      before = cache.succeed(f"sha256sum {trace_dir}/*")
      rekor_identity.succeed("systemctl stop rekor-identity.service")
      builder.fail(f"laut sign-and-upload {drv} --out-paths '{outputs}' --secret-key-file /etc/nix/mldsa44.key --to http://cache:9000 --rekor http://rekor-identity --trusted-root /etc/sigstore/identity-log-root.json")
      assert before == cache.succeed(f"sha256sum {trace_dir}/*")
      cache.copy_from_machine("/var/lib/cache", "")
    '';
  };
  verify = testLib.runTest {
    name = "laut-small-sigstore-verify";
    inherit defaults;
    nodes = {
      cache = cache // {
        environment.etc."mutate-bundles.py".source = ./mutate-bundles.py;
        environment.etc."tamper-preimage.py".source = ./tamper-preimage.py;
      };
      verifier.environment.systemPackages = [ laut tools ];
    };
    testScript = ''
      trace_dir = "/var/lib/cache/laut/nix-ca-rdrv"
      start_all()
      cache.wait_for_unit("http-cache-server.service")
      cache.succeed("systemctl stop http-cache-server.service")
      cache.copy_from_host("${sign}/cache", "/var/lib")
      cache.succeed(f"chmod -R u+w /var/lib/cache; cp -r {trace_dir} /var/lib/original-traces; systemctl start http-cache-server.service")
      cache.wait_for_open_port(9000)
      verifier.wait_for_unit("multi-user.target")
      verifier.fail("curl --connect-timeout 1 --max-time 2 http://192.0.2.1")
      targets = [verifier.succeed(f"nix-instantiate /etc/small-{r}.nix").strip() for r in ["ca", "ia"]]
      verifier.succeed(f"nix copy --from http://cache:9000 --no-check-sigs $(nix-store -q --outputs {targets[1]})")

      base_pq = "laut verify --config /etc/laut/verify-pq.json"
      logged_pq = base_pq + " --require-log --trusted-root /etc/sigstore/identity-log-root.json"
      direct_65 = "laut verify --config /etc/laut/verify-mldsa65.json"

      # 1. Verify logged ML-DSA-44 Bundle v2.0 offline (no log node, no network).
      for drv in targets:
          verifier.succeed("rm -rf /root/.cache/laut")
          verifier.succeed(f"{logged_pq} {drv}")
          # Signature-only mode also accepts logged v2.0 bundles.
          verifier.succeed("rm -rf /root/.cache/laut")
          verifier.succeed(f"{base_pq} {drv}")

      # 2. Verify direct ML-DSA-65 Bundle v2.0 succeeds without --require-log
      #    and is rejected with --require-log.
      for drv in targets:
          verifier.succeed("rm -rf /root/.cache/laut")
          verifier.succeed(f"{direct_65} {drv}")
          verifier.succeed("rm -rf /root/.cache/laut")
          status, output = verifier.execute(f"{direct_65} --require-log --trusted-root /etc/sigstore/identity-log-root.json {drv}")
          assert status == 118, (status, output)

      # 3. Wrong ML-DSA-44 log root fails.
      verifier.succeed("rm -rf /root/.cache/laut")
      verifier.fail(f"{base_pq} --require-log --trusted-root /etc/sigstore/wrong-identity-log-root.json {targets[0]}")

      # 4. Adversarial mutations on logged v2.0 bundles:
      #    keep only the logged ML-DSA-44 bundle lines before mutating.
      cache.succeed(
          "python3 -c 'import json, pathlib; "
          "[p.write_text(\"\".join(json.dumps(b, separators=(\",\", \":\")) + \"\\n\" "
          "for b in (json.loads(l) for l in p.read_text().splitlines() if l.strip()) "
          "if \"transparencyLogProof\" in b.get(\"verificationMaterial\", {}))) "
          "for p in pathlib.Path(\"/var/lib/original-traces\").iterdir()]'"
      )
      for mutation in ["strip", "payload", "signature", "checkpoint", "proof", "index"]:
          cache.succeed(f"cp /var/lib/original-traces/* {trace_dir}/")
          cache.succeed(f"python3 /etc/mutate-bundles.py {trace_dir} {mutation}")
          for drv in targets:
              verifier.succeed("rm -rf /root/.cache/laut")
              status, output = verifier.execute(f"{logged_pq} {drv}")
              assert status == 118, (mutation, status, output)
          # In Bundle v2.0, stripping tlog proof into publicKey MUST ALSO fail
          # without --require-log because of sigstore.dev/v1 vs idleaf-tlog domain separation!
          if mutation == "strip":
              for drv in targets:
                  verifier.succeed("rm -rf /root/.cache/laut")
                  status, output = verifier.execute(f"{base_pq} {drv}")
                  assert status == 118, ("strip-domain-sep", status, output)

      # 5. Hash-divergence debug probe works on Sigstore Bundle v2.0.
      cache.succeed(f"cp /var/lib/original-traces/* {trace_dir}/")
      marker = "LAUT_SIGSTORE_V2_PREIMAGE_TAMPER"
      cache.succeed(f"python3 /etc/tamper-preimage.py {trace_dir} {marker}")
      failures = 0
      for drv in targets:
          verifier.succeed("rm -rf /root/.cache/laut")
          status, output = verifier.execute(f"{logged_pq} --debug-preimage-corpus http://cache:9000 --debug-out-dir /tmp/probe {drv} 2>&1")
          if status == 118:
              failures += 1
              assert marker in output, output
          else:
              assert status == 0, output
      assert failures == 1

      cache.succeed(f"cp /var/lib/original-traces/* {trace_dir}/")
      verifier.succeed("rm -rf /root/.cache/laut")
      verifier.succeed(f"{logged_pq} {targets[0]}")
    '';
  };
in { inherit sign verify; }
