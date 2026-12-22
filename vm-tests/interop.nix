# Each peer builds the same IA graph locally. Only evidence crosses the network.
{ platform, pkgs, lib, nixPackage, nix-and-match, laut, ... }:
let
  # Each signer uploads under its own prefix, so verification can be limited
  # to one signer's evidence.
  cacheBase = "http://reference:9000";
  cacheUrl = signer: "${cacheBase}/${signer}";
  offlineBundle = args: import ./offline-bundle.nix ({
    inherit pkgs laut;
    cacheUrl = cacheUrl "peer";
  } // args);
  # Give the VM its own writable store instead of the host's.
  independentStore = {
    useNixStoreImage = true;
    writableStore = true;
  };
  peer = {
    nixos-lix = {
      os = "nixos";
      versionPattern = "Lix";
      module.nodes.peer = nixos "peer" pkgs.lix;
    };
    nixos-dix = rec {
      os = "nixos";
      versionPattern = "Determinate";
      # Use the upstream distribution instead of rebuilding the entire fork in CI.
      bundle = offlineBundle {
        release = pkgs.fetchurl {
          url = "https://install.determinate.systems/determinate-nix/tag/v3.25.0/x86_64-linux";
          hash = "sha256-kmOLMtIsZecatvs0AsmuRhXQBw0/PTll5fUFbqE+7QY=";
        };
      };
      module.nodes.peer = {
        # Install the pinned binary release in a VM with no other Nix daemon.
        nix.enable = false;
        # The default has `ro`, but setup writes to the store without a daemon.
        boot.nixStoreMountOpts = [ "x-initrd.mount" "rw" "nodev" "nosuid" ];
        virtualisation = independentStore // {
          # Setup unpacks the bundle into the writable store, which is a tmpfs.
          memorySize = 2048;
          sharedDirectories.laut = bundle;
        };
        environment.sessionVariables.PATH = [ "/usr/local/bin" ];
      };
    };
    ubuntu-nix = rec {
      os = "ubuntu";
      versionPattern = "(Nix)";
      bundle = offlineBundle { inherit nixPackage; };
      module = {
        imports = [ (nix-and-match + "/lib/module.nix") ];
        foreignNodes.peer = {
          image = "ubuntu-24.04";
          sharedDirectories.laut = bundle;
        };
      };
    };
  }.${platform};
  nixos = signer: package: {
    imports = [ ../nixos/sign.nix ];
    services.laut.sign = {
      enable = true;
      package = laut;
      cacheUrl = cacheUrl signer;
      copyStorePaths = false;
    };
    environment.etc."laut-chain.nix".source = ./chain.nix;
    nix.package = package;
    nix.settings.substituters = lib.mkForce [ ];
    virtualisation = independentStore;
  };
in pkgs.testers.runNixOSTest {
  name = "laut-interop-ia-${platform}";
  imports = [ peer.module ];
  nodes.reference = {
    imports = [
      (nixos "reference" nixPackage)
      (import ./machines/cache-server.nix { inherit pkgs; cachePort = 9000; })
    ];
    nix.settings.experimental-features = [ "nix-command" "ca-derivations" ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
  };
  testScript = ''
    import json
    import shlex

    start_all()
    reference.wait_for_unit("http-cache-server.service")
    reference.wait_for_open_port(9000)
    reference.wait_for_file("/var/lib/laut/local.key.public")
    ${lib.optionalString (peer ? bundle) ''
    peer.succeed("bash /mnt/laut/setup")
    peer.wait_for_file("/nix/var/nix/daemon-socket/socket")
    ''}
    peer.wait_for_file("/var/lib/laut/local.key.public")
    peer.succeed("grep -qx 'ID=${peer.os}' /etc/os-release")
    peer.succeed("nix --version | grep -i '${peer.versionPattern}'")

    chain = "/etc/laut-chain.nix -A greeting"
    ia = f"{chain} --arg ca false"
    def build(machine, expr):
        return machine.succeed(f"NIX_REMOTE=daemon nix-build {expr} --no-out-link").strip()

    drv = reference.succeed(f"nix-instantiate {ia}").strip()
    assert peer.succeed(f"nix-instantiate {ia}").strip() == drv
    ia_out = build(reference, ia)
    peer_ia_out = build(peer, ia)
    assert peer_ia_out == ia_out, (peer_ia_out, ia_out)

    # Each machine trusts only the other's key.
    def verify(machine, other, caches):
        public = other.succeed("cat /var/lib/laut/local.key.public").strip()
        config = json.dumps({"trust_model": {"key": public}})
        machine.succeed(f"echo {shlex.quote(config)} > /tmp/peer.json")
        flags = " ".join(f"--cache {url}" for url in caches)
        # Exclude the host's own DB and any previously cached remote signatures.
        return machine.execute("XDG_CACHE_HOME=$(mktemp -d) laut verify --config /tmp/peer.json "
                               f"--db /tmp/absent.sqlite {flags} {drv} 2>&1")

    def cache(signer):
        return f"${cacheBase}/{signer}"

    pairs = ((reference, peer, "reference"), (peer, reference, "peer"))
    with subtest("neither machine can verify with its own evidence"):
        for machine, other, signer in pairs:
            # Exit 118 alone would also pass on an empty prefix.
            reference.succeed(
                f"test -n \"$(ls /var/lib/cache/{signer}/laut/nix-ca-rdrv)\""
            )
            status, message = verify(machine, other, [cache(signer)])
            assert status == 118, (status, message)

    with subtest("verify one another's IA traces against CppNix's native CA output"):
        # Verify before building the CA oracle so only IA evidence is available.
        caches = [cache("reference"), cache("peer")]
        results = [verify(machine, other, caches) for machine, other, _ in pairs]
        expected = build(reference, chain)
        for status, result in results:
            assert status == 0, (status, result)
            assert f"out={expected}" in result.split(), result
  '';
}
