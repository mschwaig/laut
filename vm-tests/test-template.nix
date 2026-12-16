{
  system,
  pkgs,
  lib,
  pkgsIA,
  testName,
  cachePort ? 9000,
  cacheStoreUrl ? "http://cache:${builtins.toString cachePort}",
  packageToBuild,
  addressing,
  verifierExtraConfig ? {},
  isMemoryConstrained ? false,
  needsExtraTime ? false,
  testScriptFile,
  stage ? "verify",
  binaryCacheData? "",
  ...
}@args:

let
  fullArgs = {
    inherit cacheStoreUrl cachePort verifierExtraConfig;
  } // args;
  # `pkgs` is the infra Nix evaluator (rolling). We use its nixpkgs path to
  # locate the test-runner library, and its `nix` binary to drive the test
  # itself from inside the VM (writers / wrappers also come from here in
  # builder.nix and verifier.nix).
  testLib = import (pkgs.path + "/nixos/lib/testing-python.nix") { inherit system; };
  packageToBuildStr = lib.concatStringsSep "." packageToBuild;
  test =  testLib.runTest ({
      name = "laut-${testName}";

      # Keep the expensive build independent of laut, keys and cache server.
      nodes = lib.optionalAttrs (stage != "prebuild") {
        cache = import ./machines/cache.nix fullArgs;
      } // (if stage == "verify" then {
        verifier = import ./machines/verifier.nix fullArgs;
      } else lib.genAttrs [ "builderA" "builderB" ] (name:
        import ./machines/builder.nix (fullArgs // { inherit name; })
      ));

    testScript = ''
        packageToBuild = "${packageToBuildStr}"
        addressing = "${addressing}"
        isMemoryConstrained = ${if isMemoryConstrained then "True" else "False"}
        ${lib.optionalString (stage != "prebuild") ''
        cachePort = ${builtins.toString cachePort}
        cacheStoreUrl = "${cacheStoreUrl}"
        binaryCacheData = "${binaryCacheData}"
        ''}

        ${builtins.readFile testScriptFile}
      '';
} // (if needsExtraTime then {
    # Set timeout to 8 hours for large VM tests
    globalTimeout = 28800;
  } else { }));
in
  test
