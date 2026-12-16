"""Build independently in two isolated stores, retaining Nix's CA realisations."""

from concurrent.futures import ThreadPoolExecutor
import shutil

nixpkgs_attr = "<nixpkgs-ca>" if addressing == "ca" else "<nixpkgs>"


def prebuild(builder, name):
    builder.start()
    builder.wait_for_unit("default.target")
    # Only seed fixed-output inputs. Keep the VM's own system closure out of
    # the snapshot and use the same logical /nix/store paths as the signer.
    # The local VM image supplies these pinned inputs without narinfo signatures.
    builder.succeed("xargs nix copy --no-check-sigs --to /prebuilt < /etc/prebuild-sources")
    builder.succeed(
        f"nix build --store /prebuilt -f '{nixpkgs_attr}' {packageToBuild} "
        "--no-substitute --no-link -L"
    )
    # No daemon owns this store: after nix exits the DB and store are quiescent.
    # Stream directly to the host rather than keeping another copy in the VM.
    archive = f"{name}.tar.zst"
    builder.succeed(
        "set -o pipefail; tar -C /prebuilt -cf - nix/store nix/var/nix/db "
        f"| zstd -1 -T2 -o /tmp/shared/{archive}"
    )
    dest = builder.out_dir / name
    dest.mkdir()
    shutil.move(builder.shared_dir / archive, dest / "store.tar.zst")
    builder.shutdown()


with ThreadPoolExecutor(max_workers=1 if isMemoryConstrained else 2) as pool:
    a = pool.submit(prebuild, builderA, "builderA")
    b = pool.submit(prebuild, builderB, "builderB")
    a.result()
    b.result()
