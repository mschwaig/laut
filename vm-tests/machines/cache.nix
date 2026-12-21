{
  system,
  pkgs,
  lib,
  cachePort,
  cacheStoreUrl,
  ...
}:

{
  imports = [ (import ./cache-server.nix { inherit pkgs cachePort; }) ];

  virtualisation.writableStore = true;
  virtualisation.memorySize = 2 * 1024;
  virtualisation.cores = 2;
  nix.extraOptions = "experimental-features = nix-command";
}
