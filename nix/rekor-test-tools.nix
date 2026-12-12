{ pkgs, fetchFromGitHub, fetchurl, buildGoModule }:
let
  # Test-only toolchain: nixpkgs currently pins Go 1.27.1 while rekor-tiles
  # v2.4.10's go.mod requires Go 1.27.3 (with stdlib crypto/mldsa + RFC 9881).
  go127 = pkgs.go_1_27.overrideAttrs {
    version = "1.27.3";
    src = fetchurl {
      url = "https://go.dev/dl/go1.27.3.src.tar.gz";
      sha256 = "1fr6gxvm13jz6xf9x23iys7dm7yzg7m65lbm4mmz0q7kbh1ljxvf";
    };
  };
  buildGo127 = buildGoModule.override { go = go127; };
  server = buildGo127 {
    pname = "laut-rekor-test-tools";
    version = "2.4.10";
    src = fetchFromGitHub {
      owner = "sigstore";
      repo = "rekor-tiles";
      rev = "v2.4.10";
      sha256 = "1hz0rjhbm8xzzi6mvhkd1prmw7b8jnjn0snlmc35disvr42hy5lb";
    };
    vendorHash = "sha256-LG2+fHFOUa4NSBIo4Jn1ZaCWyYrvkB4uUm0I4qZw4UY=";
    subPackages = [ "cmd/rekor-server/posix" ];
    # Upstream suites may contact public services. Our VM tests provide their
    # own private log and independently exercise signing and verification.
    doCheck = false;
    postInstall = ''
      mv $out/bin/posix $out/bin/rekor-server
    '';
  };
  interop = buildGoModule {
    pname = "laut-sigstore-interop";
    version = "1.3.0";
    src = fetchFromGitHub {
      owner = "sigstore";
      repo = "sigstore-go";
      rev = "v1.3.0";
      sha256 = "0fg7wi3i0qfwsnkya1zxmh0mgwwlh1zlzwrlik84m9900p4m86ix";
    };
    vendorHash = "sha256-c+VWpciT9vVgvFuF0GhCIWaX6w4/gi95J/NG+ZX0wVU=";
    postPatch = ''
      install -Dm644 ${../vm-tests/sigstore-interop.go} cmd/laut-interop/main.go
    '';
    subPackages = [ "cmd/laut-interop" ];
    doCheck = false;
  };
in pkgs.symlinkJoin {
  name = "laut-rekor-test-tools";
  paths = [ server interop ];
  passthru = { inherit server interop; };
}
