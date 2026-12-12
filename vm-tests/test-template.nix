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
  nixPackage ? pkgs.nix,
  # null for ordinary tests; otherwise the complete /etc/laut-experiment.json.
  experiment ? null,
  gccSmokeTest ? false,
  verifierExtraConfig ? {},
  isMemoryConstrained ? false,
  needsExtraTime ? false,
  testScriptFile,
  binaryCacheData? "",
  ...
}@args:

let
  fullArgs = {
    inherit cacheStoreUrl cachePort verifierExtraConfig;
    inherit nixPackage experiment gccSmokeTest;
  } // args;
  # `pkgs` is the infra Nix evaluator (rolling). We use its nixpkgs path to
  # locate the test-runner library; only builders use the selected nixPackage.
  testLib = import (pkgs.path + "/nixos/lib/testing-python.nix") { inherit system; };
  packageToBuildStr = lib.concatStringsSep "." packageToBuild;
  test =  testLib.runTest ({
      name = "laut-${testName}";

      # Sign runs build cache + builders only; verify runs build cache +
      # verifier only. Discriminating on `binaryCacheData` (empty for sign,
      # set for verify) keeps the two nodes sets disjoint so a change in
      # verifier.nix doesn't invalidate the sign-test drv hash (and vice
      # versa). Verify still transitively depends on sign through
      # `${binaryCacheData}`, so builder-side changes still rebuild verify
      # — just via the cache derivation, not via eager module evaluation.
      nodes = {
        cache = import ./machines/cache.nix (fullArgs);
      } // (if binaryCacheData == "" then {
        builderA = import ./machines/builder.nix (fullArgs // {
          builderPublicKey = ../testkeys/builderA_key.public;
          builderPrivateKey = ../testkeys/builderA_key.private;
        });
        builderB = import ./machines/builder.nix (fullArgs // {
          builderPublicKey = ../testkeys/builderB_key.public;
          builderPrivateKey = ../testkeys/builderB_key.private;
        });
      } else {
        verifier = import ./machines/verifier.nix (fullArgs);
      });

    testScript = ''
        cachePort = ${builtins.toString cachePort}
        packageToBuild = "${packageToBuildStr}"
        cacheStoreUrl = "${cacheStoreUrl}"
        addressing = "${addressing}"
        isMemoryConstrained = ${if isMemoryConstrained then "True" else "False"}
        builderA_pub = "${../testkeys/builderA_key.public}"
        builderB_pub = "${../testkeys/builderB_key.public}"
        binaryCacheData = "${binaryCacheData}"
        experimentEnabled = ${if experiment != null then "True" else "False"}
        gccSmokeTest = ${if gccSmokeTest then "True" else "False"}
        storePathSeed = ${builtins.toJSON (if experiment == null then "" else experiment.seed)}

        ${builtins.readFile testScriptFile}
      '';
} // (if needsExtraTime then {
    # Set timeout to 8 hours for large VM tests
    extraDriverArgs = ["--global-timeout=28800"];
  } else { }));
in
  test
