{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.laut.sign;
  nix = "${config.nix.package}/bin/nix --extra-experimental-features nix-command";
  stateDir = "/var/lib/laut";
  keyFile = lib.defaultTo cfg.generatedKeyFile cfg.secretKeyFile;
  uploadFlag = lib.optionalString (cfg.cacheUrl != null) ''--to "${cfg.cacheUrl}"'';
  rekorFlags = lib.optionalString (cfg.rekorUrl != null)
    ''--rekor "${cfg.rekorUrl}" --trusted-root "${cfg.trustedRoot}"'';
in {
  options.services.laut.sign = {
    enable = lib.mkEnableOption "laut build-trace signing via a Nix post-build hook";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.laut or (import ../default.nix { inherit pkgs; }).laut;
      defaultText = lib.literalExpression "pkgs.laut";
      description = "The laut package to use.";
    };

    cacheUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "http://cache.example.org:9000";
      description = ''
        HTTP cache to also upload signed traces to (the `--to` argument of
        `laut sign-and-upload`). The hook records traces in this
        host's trace DB, `${stateDir}/traces.sqlite`, which `laut verify`
        on the same host reads.
      '';
    };

    copyStorePaths = lib.mkOption {
      type = lib.types.bool;
      default = cfg.cacheUrl != null;
      defaultText = lib.literalExpression "cacheUrl != null";
      description = ''
        Also `nix copy` the built outputs and derivations to `cacheUrl`.
      '';
    };

    secretKeyFile = lib.mkOption {
      # A string, not a path: a path literal would copy the key into the
      # world-readable Nix store.
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = lib.literalExpression "config.sops.secrets.laut-key.path";
      description = ''
        Runtime path to a secret key file readable by the nix-daemon:
        RFC 9881 PKCS#8 PEM (ML-DSA-65 or ML-DSA-44), PKCS#8/SEC1 PEM
        (ECDSA P-384 or Ed25519), or legacy Nix format (`name:base64-private-key`).
        When using a Nix-format key with `copyStorePaths = true`, it is also
        passed to `nix copy --secret-key-files`.

        Trust it by its public key in `services.laut.verify.trustModel`.

        If null, `laut generate-key` creates a key at `generatedKeyFile` on
        first boot, which a `{ generated = true; }` leaf stands for.
      '';
    };

    keyAlgorithm = lib.mkOption {
      type = lib.types.enum [ "ml-dsa-65" "ml-dsa-44" "ecdsa-p384" "ed25519" ];
      default = "ml-dsa-65";
      description = ''
        Algorithm for the auto-generated host key when `secretKeyFile` is null.
        Defaults to `ml-dsa-65` (post-quantum, Sigstore Bundle v2.0 direct).
        Use `ml-dsa-44` when logging Sigstore Bundle v2.0 traces to Rekor
        `serve-identity` (`c2sp.org/idleaf-tlog`).
      '';
    };

    generatedKeyFile = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      internal = true;
      default = "${stateDir}/local.key";
      description = ''
        Where the key is generated if `secretKeyFile` is null. Its public
        half is next to it, in `local.key.public`.
      '';
    };

    rekorUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "https://rekor.example.org";
      description = ''
        Optional Rekor v2 transparency log base URL. Requires `trustedRoot`.
      '';
    };

    trustedRoot = lib.mkOption {
      type = lib.types.nullOr (lib.types.either lib.types.path lib.types.str);
      default = null;
      example = "/etc/sigstore/trusted-root.json";
      description = ''
        Path to a Sigstore TrustedRoot v0.1 JSON file authenticating `rekorUrl`.
      '';
    };

    includePreimage = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Embed the resolved ATerm preimage in the signed `laut-debug-preimage`
        byproduct. Test/dev only — production signers should keep this off so
        preimages never leak into shared caches.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.copyStorePaths -> cfg.cacheUrl != null;
        message = "services.laut.sign.copyStorePaths needs a cacheUrl to copy to.";
      }
      {
        assertion =
          cfg.cacheUrl == null || lib.hasPrefix "http://" cfg.cacheUrl || lib.hasPrefix "https://" cfg.cacheUrl;
        message = "services.laut.sign.cacheUrl must be an http(s):// cache. Local traces always go to ${stateDir}/traces.sqlite, so drop a file:// cacheUrl.";
      }
      {
        assertion = (cfg.rekorUrl == null) == (cfg.trustedRoot == null);
        message = "services.laut.sign: `rekorUrl` and `trustedRoot` must be set together.";
      }
    ];

    environment.systemPackages = [ cfg.package ];

    # World-readable, so unprivileged `laut verify` can read the trace DB.
    systemd.tmpfiles.rules = [ "d ${stateDir} 0755 root root -" ];

    # The post-build hook runs inside the nix-daemon, so the key must exist
    # before it starts.
    systemd.services.laut-keygen = lib.mkIf (cfg.secretKeyFile == null) {
      description = "Generate laut signing key";
      wantedBy = [ "multi-user.target" "nix-daemon.service" ];
      before = [ "nix-daemon.service" ];
      serviceConfig = {
        Type = "oneshot";
        StateDirectory = "laut";
        ExecStart = "${cfg.package}/bin/laut generate-key --algorithm ${cfg.keyAlgorithm} ${cfg.generatedKeyFile}";
      };
    };

    nix.settings.post-build-hook = lib.mkDefault (pkgs.writeShellScript "laut-post-build-hook" ''
      set -eux
      set -f # disable globbing

      [ -n "$OUT_PATHS" ]
      [ -n "$DRV_PATH" ]

      ${lib.optionalString cfg.copyStorePaths ''
        echo Pushing "$OUT_PATHS" to ${cfg.cacheUrl}
        printf "%s" "$OUT_PATHS" | xargs ${nix} copy --to "${cfg.cacheUrl}" --no-require-sigs
        if head -n 1 "${keyFile}" | grep -q '^-----BEGIN '; then
          printf "%s" "$DRV_PATH"^'*' | xargs ${nix} copy --to "${cfg.cacheUrl}" --no-require-sigs
        else
          printf "%s" "$DRV_PATH"^'*' | xargs ${nix} copy --to "${cfg.cacheUrl}" --secret-key-files "${keyFile}"
        fi
      ''}

      ${cfg.package}/bin/laut sign-and-upload ${lib.optionalString cfg.includePreimage "--include-preimage "}"$DRV_PATH" \
        --secret-key-file "${keyFile}" ${uploadFlag} ${rekorFlags}
    '');
  };
}
