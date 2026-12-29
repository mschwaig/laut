{
  system,
  laut-sign-only,
  pkgs,
  nixpkgs-under-test,
  lib,
  pkgsIA,
  pkgsCA,
  nixpkgs-swh,
  packageToBuild,
  fodScanPackage ? packageToBuild,
  name,
  stage,
  prebuild ? null,
  cacheStoreUrl,
  nixPackage,
  ...
}:

let
  signing = stage == "sign";
  # Use infra built for collaboration with Software Heritage Foundation
  # to find fixed-output derivations via expression-level traversal.
  # This finds most FODs but misses some hidden behind passthru attributes.
  #
  # Walk pkgsIA — pkgsIA and pkgsCA derive from the same pinned commit, so
  # their FOD outputs agree (FODs are content-addressed by declared hash
  # regardless of `contentAddressedByDefault`). Picking either is fine.
  nixpkgs-swh-patched = pkgs.applyPatches {
    name = "patch-swh-find-tarballs";
    src = nixpkgs-swh;
    patches = [ ../../patches/nixpkgs-swh/0001-make-find-tarballs.nix-return-drvs-and-be-pure.patch ];
  };
  findTarballFods = import (nixpkgs-swh-patched + "/scripts/find-tarballs.nix");
  autoDiscoveredFods = findTarballFods { pkgs = pkgsIA; expr = lib.getAttrFromPath fodScanPackage pkgsIA; };

  # FODs that find-tarballs never discovers (hidden in let-bindings
  # or behind inaccessible passthru paths).
  supplementaryFods = [
    (pkgsIA.fetchurl {
      name = "config.guess-948ae97";
      url = "https://git.savannah.gnu.org/cgit/config.git/plain/config.guess?id=948ae97ca5703224bd3eada06b7a69f40dd15a02";
      hash = "sha256-ZByuPAx0xJNU0+3gCfP+vYD+vhUBp3wdn6yNQsxFtss=";
    })
    (pkgsIA.fetchurl {
      name = "config.sub-948ae97";
      url = "https://git.savannah.gnu.org/cgit/config.git/plain/config.sub?id=948ae97ca5703224bd3eada06b7a69f40dd15a02";
      hash = "sha256-/jovMvuv9XhIcyVJ9I2YP9ZSYCTsLw9ancdcL0NZo6Y=";
    })
    pkgsIA.pkg-config-unwrapped.src
  ];

  prefetchedSources =
    map (drv: drv.out.outPath) autoDiscoveredFods
    ++ map (drv: drv.out.outPath) supplementaryFods;
in {
  imports = lib.optional signing ../../nixos/sign.nix;

  virtualisation.memorySize = 1024 * 6;
  virtualisation.cores = 4;  # Reduced from 6 to lower peak memory usage during parallel GCC builds
  # The signer holds both the restored secondary store and the copied outputs.
  virtualisation.diskSize = 1024 * (if signing then 16 else 8);
  virtualisation.writableStore = true;
  # Keep copied bootstrap outputs off the signer's RAM-backed overlay.
  virtualisation.writableStoreUseTmpfs = !signing;
  virtualisation.useNixStoreImage = true;
  # With a disk-backed upper layer, mkdir and the read-only mount can race
  # to create /sysroot/nix. Let the mount create their shared parent first.
  boot.initrd.systemd.services.rw-sysroot-nix-store.after = lib.mkIf signing [
    "sysroot-nix-.ro\\x2dstore.mount"
  ];
  systemd.services.nix-daemon.enable = true;
  virtualisation.mountHostNixStore = false;

  virtualisation.additionalPaths = prefetchedSources;

  virtualisation.sharedDirectories = lib.optionalAttrs signing {
    prebuilt = {
      source = "${prebuild}/${name}";
      target = "/mnt/prebuilt";
    };
  };

  services = lib.optionalAttrs signing {
    laut.sign = {
      enable = true;
      package = laut-sign-only;
      cacheUrl = cacheStoreUrl;
      secretKeyFile = "/etc/nix/private-key";
      includePreimage = true;
    };
  };

  nix = {
    package = nixPackage;
    # Do not check config to prevent the following error:
    # > Validating generated nix.conf
    # > error: The ca-derivations experimental feature is deprecated and will be removed in Lix 2.94. See https://git.lix.systems/lix-project/lix/issues/815 for more details.
    checkConfig = false;
    # see https://jade.fyi/blog/pinning-nixos-with-npins/ for an explanation
    # and how to do something similar with flakes
    nixPath = [
      # `<nixpkgs>` and `<nixpkgs-ca>` both resolve to the pinned
      # nixpkgs-under-test source; the latter wraps it with
      # `contentAddressedByDefault = true`. Same source = same FOD outputs,
      # so find-tarballs.nix (walked over pkgsIA above) discovers the same
      # things the in-VM build will request.
      "nixpkgs=${nixpkgs-under-test}"
      "nixpkgs-ca=${
        pkgs.writeTextFile {
          name = "nixpkgs-ca";
          destination = "/default.nix";
          text =
          ''
            { ... }@args:
            let
              pkgs = import ${nixpkgs-under-test} (args // {
                config = args.config or { } // {
                  contentAddressedByDefault = true;
                };
              });
            in pkgs
          '';
        }
      }"
    ];
    extraOptions =
      let
        emptyRegistry = builtins.toFile "empty-flake-registry.json" ''{"flakes":[],"version":2}''; # TODO: check if I should remove this
      in
      ''
        experimental-features = nix-command flakes ca-derivations
        flake-registry = ${emptyRegistry}
      '';
    settings = {
      trusted-substituters = [ ];
    } // lib.optionalAttrs signing {
      max-jobs = 0;
      # Both the coordinator and localhost's secondary store read nix.conf.
      # A missing prebuild must fail instead of silently compiling locally.
      pre-build-hook = pkgs.writeShellScript "unexpected-build" ''
        echo "Missing prebuilt output for $1" >&2
        exit 1
      '';
    };
  };

  environment = {
    etc = if signing then {
      "nix/private-key".source = ../../testkeys + "/${name}_key.private";
    } else {
      "prebuild-sources".text = lib.concatStringsSep "\n" prefetchedSources + "\n";
    };
    systemPackages = [
      nixPackage
      pkgs.git
      pkgs.zstd
    ];
  };
}
