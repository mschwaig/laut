# Each peer builds the same IA graph locally. Only evidence crosses the network.
{ platform, pkgs, lib, nixPackage, nix-and-match, laut, ... }@args:
let
  cacheUrl = "http://reference:9000";
  offline = import ./machines/offline.nix { inherit pkgs nixPackage laut cacheUrl platform; };
  peer = {
    nixos-lix = {
      version = "Lix";
      provision = false;
      module.nodes.peer = nixos pkgs.lix;
    };
    nixos-dix = {
      version = "Determinate";
      provision = true;
      module.nodes.peer = {
        # Install the pinned binary release in a VM with no other Nix daemon.
        nix.enable = false;
        users.users.lautbuild = {
          isSystemUser = true;
          group = "nixbld";
        };
        users.groups.nixbld.members = [ "lautbuild" ];
        boot.nixStoreMountOpts = [ "x-initrd.mount" "rw" "nodev" "nosuid" ];
        virtualisation = {
          mountHostNixStore = false;
          useNixStoreImage = true;
          writableStore = true;
          memorySize = 2048;
          sharedDirectories.laut = offline;
        };
        environment.sessionVariables.PATH = [ "/usr/local/bin" ];
      };
    };
    ubuntu-nix = {
      version = "(Nix)";
      provision = true;
      module = {
        imports = [ (nix-and-match + "/lib/module.nix") ];
        foreignNodes.peer = {
          image = "ubuntu-24.04";
          sharedDirectories.laut = offline;
        };
      };
    };
  }.${platform};
  nixos = package: {
    imports = [ ../nixos/sign.nix ];
    services.laut.sign = {
      enable = true;
      package = laut;
      inherit cacheUrl;
      copyStorePaths = false;
    };
    environment.etc."laut-chain.nix".source = ./chain.nix;
    nix.package = package;
    nix.settings.substituters = lib.mkForce [ ];
    virtualisation.mountHostNixStore = false;
    virtualisation.useNixStoreImage = true;
    virtualisation.writableStore = true;
  };
in pkgs.testers.runNixOSTest {
  name = "laut-interop-ia-${platform}";
  imports = [ peer.module ];
  nodes.reference = {
    imports = [
      (nixos nixPackage)
      (import ./machines/cache.nix (args // { cachePort = 9000; cacheStoreUrl = cacheUrl; }))
    ];
    # cache.nix sets this via extraOptions, after the structured settings.
    nix.extraOptions = lib.mkForce "experimental-features = nix-command ca-derivations";
  };
  testScript = ''
    import json
    import shlex

    start_all()
    reference.wait_for_unit("http-cache-server.service")
    reference.wait_for_open_port(9000)
    reference.succeed("mkdir -p /var/lib/cache/traces")
    reference.wait_for_file("/var/lib/laut/local.key.public")
    ${lib.optionalString peer.provision ''
    peer.succeed("bash /mnt/laut/setup")
    peer.wait_for_file("/nix/var/nix/daemon-socket/socket")
    ''}
    peer.wait_for_file("/var/lib/laut/local.key.public")
    peer.succeed("nix --version | grep -i '${peer.version}'")

    chain = "/etc/laut-chain.nix -A greeting --arg ca false"
    def trust_other(machine, other):
        public = other.succeed("cat /var/lib/laut/local.key.public").strip()
        config = json.dumps({"trust_model": {"key": public}, "caches": ["${cacheUrl}"]})
        machine.succeed(f"echo {shlex.quote(config)} > /tmp/peer.json")

    trust_other(reference, peer)
    trust_other(peer, reference)
    drv = reference.succeed(f"nix-instantiate {chain}").strip()
    assert peer.succeed(f"nix-instantiate {chain}").strip() == drv
    # Exclude the host's own DB and any previously cached remote signatures.
    verify = ("XDG_CACHE_HOME=$(mktemp -d) laut verify --config /tmp/peer.json "
              f"--db /tmp/absent.sqlite {drv}")
    build = f"NIX_REMOTE=daemon nix-build {chain} --no-out-link"
    with subtest("the reference cannot verify with its own evidence"):
        output = reference.succeed(build).strip()
        status, message = reference.execute(verify + " 2>&1")
        assert status == 118, (status, message)

    with subtest("verify one another's IA traces against CppNix's native CA output"):
        assert peer.succeed(build).strip() == output
        # Verify before building the CA oracle so only IA evidence is available.
        results = []
        for machine in (reference, peer):
            status, result = machine.execute(verify + " 2>&1")
            assert status == 0, (status, result)
            results.append(result.strip().splitlines()[-1])
        expected = reference.succeed("nix-build /etc/laut-chain.nix -A greeting --no-out-link").strip()
        for result in results:
            assert f"out={expected}" in result.split(), result
  '';
}
