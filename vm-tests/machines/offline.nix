# Offline installation in the guest. additionalPaths would mount a read-only
# host store, whereas the daemon needs its own writable store and database.
{ pkgs, nixPackage, laut, cacheUrl, platform }:
let
  inherit (pkgs) lib;
  dix = platform == "nixos-dix";
  # Use the upstream distribution instead of rebuilding the entire fork in CI.
  release = pkgs.fetchurl {
    url = "https://install.determinate.systems/determinate-nix/tag/v3.25.0/x86_64-linux";
    hash = "sha256-kmOLMtIsZecatvs0AsmuRhXQBw0/PTll5fUFbqE+7QY=";
  };
  closure = pkgs.closureInfo { rootPaths = [ laut ] ++ lib.optional (!dix) nixPackage; };
  hook = pkgs.writeText "post-build-hook" ''
    #!/bin/sh
    exec ${laut}/bin/laut sign-and-upload --to ${cacheUrl} \
      --secret-key-file /var/lib/laut/local.key "$DRV_PATH"
  '';
  setup = pkgs.writeText "setup" ''
    set -eu
    tar -C / --skip-old-files -xf /mnt/laut/store.tar
    ${if dix then ''
      tar -C /nix --skip-old-files --strip-components=1 -xJf /mnt/laut/determinate.tar.xz
      bin=$(dirname /nix/store/*-determinate-nix-*/bin/nix)
    '' else ''
      bin=${nixPackage}/bin
    ''}
    export PATH=$bin:${laut}/bin:$PATH
    mkdir -p /usr/local/bin
    ln -s "$bin"/* ${laut}/bin/laut /usr/local/bin/
    ${lib.optionalString (!dix) ''
      groupadd -r nixbld
      useradd -r -g nixbld -G nixbld -M -s /usr/sbin/nologin nixbld1
    ''}
    chown root:nixbld /nix/store
    chmod 1775 /nix/store
    install -Dm755 /mnt/laut/hook /etc/nix/post-build-hook
    cat >/etc/nix/nix.conf <<EOF
    substituters =
    build-users-group = nixbld
    post-build-hook = /etc/nix/post-build-hook
    EOF
    ${lib.optionalString dix "nix-store --load-db < /nix/.reginfo"}
    nix-store --load-db < /mnt/laut/registration
    mkdir -p /var/lib/laut
    laut generate-key /var/lib/laut/local.key
    cp /mnt/laut/chain.nix /etc/laut-chain.nix
    systemd-run --unit=nix-daemon --setenv=PATH="$PATH" "$bin/nix-daemon"
  '';
  bundle = pkgs.runCommand "laut-${platform}-offline" { } ''
    mkdir $out
    tar -cf $out/store.tar -T ${closure}/store-paths
    cp ${closure}/registration $out/registration
    cp ${hook} $out/hook
    cp ${setup} $out/setup
    cp ${../chain.nix} $out/chain.nix
    ${lib.optionalString dix "cp ${release} $out/determinate.tar.xz"}
  '';
in {
  source = "${bundle}";
  target = "/mnt/laut";
}
