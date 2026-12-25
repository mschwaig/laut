{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.laut.verify;
  inherit (lib) mkOption types;

  # Submodule checks accept any attrset, so each node kind is discriminated by
  # its tag field before `oneOf` picks it.
  node = tag: options: types.addCheck (types.submodule { inherit options; }) (v: v ? ${tag});

  trustModelType = types.oneOf [
    (node "key" { key = mkOption { type = types.str; }; })
    (node "key_legacy" { key_legacy = mkOption { type = types.str; }; })
    # The key services.laut.sign generated on this host.
    (node "generated" { generated = mkOption { type = types.enum [ true ]; }; })
    (node "threshold" {
      threshold = mkOption { type = types.ints.positive; };
      of = mkOption { type = types.nonEmptyListOf trustModelType; };
    })
  ];

  hasGenerated = m: m.generated or false || (m ? threshold && lib.any hasGenerated m.of);

  # `or false`: the sign module may not be imported (`nixosModules.laut-verify`).
  signEnabled = config.services.laut.sign.enable or false;
  signCfg = config.services.laut.sign;
  # This host's own traces come from its trace DB. Also query the cache it
  # uploads to.
  caches = lib.unique (cfg.caches ++ lib.optional (signEnabled && signCfg.cacheUrl != null) signCfg.cacheUrl);

  toSpec =
    m:
    if m.generated or false then { generated = signCfg.generatedKeyFile; }
    else if m ? threshold then m // { of = map toSpec m.of; }
    else m;

  # Validated by laut itself at build time, so a bad trust model fails
  # `nixos-rebuild` rather than `laut verify`. Cross builds skip the check,
  # since cfg.package can't run on the build platform.
  canCheck = pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform;
  configFile =
    pkgs.runCommand "laut-verify.json"
      {
        json = builtins.toJSON {
          inherit caches;
          trust_model = toSpec cfg.trustModel;
        };
        passAsFile = [ "json" ];
      }
      ''
        ${lib.optionalString canCheck ''${lib.getExe' cfg.package "laut"} verify --check-config --config "$jsonPath"''}
        cp "$jsonPath" "$out"
      '';
in
{
  options.services.laut.verify = {
    enable = lib.mkEnableOption "laut build-trace verification";

    package = mkOption {
      type = types.package;
      default = pkgs.laut or (import ../default.nix { inherit pkgs; }).laut;
      defaultText = lib.literalExpression "pkgs.laut";
      description = ''
        The laut package to use. This contains both signing and
        verification code (the full build).
      '';
    };

    caches = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "https://cache.example.org" ];
      description = ''
        Signature caches (`http(s)://` or `file://`) to query during
        verification, in addition to this host's trace DB. If
        `services.laut.sign` uploads to a `cacheUrl`, laut queries that
        too.
      '';
    };

    trustModel = mkOption {
      type = trustModelType;
      default = { generated = true; };
      example = lib.literalExpression ''
        {
          threshold = 2;
          of = [
            { key = builtins.readFile ./builderA.public; }
            { key = builtins.readFile ./builderB.public; }
          ];
        }
      '';
      description = ''
        Trust model: a `{ key = "ML-DSA-65 public key PEM"; }` leaf, a
        `{ generated = true; }` leaf (the key
        `services.laut.sign` generated on this host), or
        `{ threshold = n; of = [ ... ]; }`. Each key may appear only once.

        `{ key_legacy = "name:base64"; }` trusts a Nix Ed25519 cache key
        for input-addressed outputs present in the local store. Verification
        stops at outputs authenticated by the cache. This leaf is only
        allowed directly under a top-level `threshold = 1`.

        The default trusts only this host's own builds, so enabling both
        `services.laut.sign` and `services.laut.verify` works without
        further configuration.

        Written together with `caches` to `/etc/laut/verify.json`, which
        `laut verify` reads by default.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = caches != [ ] || signEnabled;
        message = "services.laut.verify: set `caches` or enable `services.laut.sign` on this host.";
      }
      {
        assertion = !(hasGenerated cfg.trustModel) || (signEnabled && signCfg.secretKeyFile == null);
        message = "services.laut.verify.trustModel: a `generated` leaf needs `services.laut.sign` enabled on this host without `secretKeyFile`. For a provided key, use `{ key = \"ML-DSA-65 public key PEM\"; }`.";
      }
    ];

    environment = {
      systemPackages = [ cfg.package ];
      etc."laut/verify.json".source = configFile;
    };
  };
}
