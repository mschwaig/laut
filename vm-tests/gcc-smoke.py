"""Native, same-compiler smoke checks; not cross-compiler PCH safety checks."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import traceback


def main():
    root = Path("/var/lib/laut-gcc-smoke")
    root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="work-", dir=root))
    report = {"workdir": str(work), "passed": False, "commands": []}
    env = dict(os.environ, LC_ALL="C")
    for key in ("GCC_EXEC_PREFIX", "COMPILER_PATH", "LIBRARY_PATH",
                "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"):
        env.pop(key, None)

    def run(args, override=None, reject=None):
        command = [str(arg) for arg in args]
        entry = {"argv": command, "env": override or {}, "reject": reject}
        report["commands"].append(entry)
        result = subprocess.run(
            command, cwd=work, env=env | (override or {}),
            text=True, capture_output=True, timeout=120,
        )
        entry.update(returncode=result.returncode, stdout=result.stdout,
                     stderr=result.stderr)
        if reject is None:
            assert result.returncode == 0, entry
        else:
            assert result.returncode != 0, entry
            assert reject in result.stderr, entry
            assert "invalid-pch" in result.stderr, entry
        return result

    try:
        candidates = [p for p in Path("/nix/store").glob(
            "*-xgcc-14.2.1.20250322")
            if p.is_dir() and (p / "bin/gcc").is_file()]
        report["candidates"] = [str(p) for p in candidates]
        assert len(candidates) == 1, report["candidates"]
        compiler = candidates[0]
        override_dir = work / "override/libexec/gcc"
        override_dir.mkdir(parents=True)
        exec_prefix = work / "override/lib/gcc"
        exec_prefix.mkdir(parents=True)
        frontends = {}
        for name in ("cc1", "cc1plus"):
            matches = [p for p in compiler.rglob(name) if p.is_file()]
            assert len(matches) == 1, matches
            frontends[name] = matches[0]
            (override_dir / name).symlink_to(matches[0])

        for language, driver, frontend, suffix in (
            ("c", "gcc", "cc1", "c"),
            ("c++", "g++", "cc1plus", "cc"),
        ):
            cc = compiler / "bin" / driver
            source = work / f"ordinary.{suffix}"
            source.write_text(
                "int answer(void) { return 42; }\n" if language == "c" else
                "template<int N> int value() { return N; }\n"
                "int answer() { return value<42>(); }\n"
            )
            run([cc, "-print-search-dirs"])
            for name in sorted({"cc1", frontend}):
                found = run([cc, f"-print-prog-name={name}"]).stdout.strip()
                assert Path(found).resolve() == frontends[name].resolve()
            # Bootstrap xgcc may not ship target libraries: record the lookup.
            run([cc, "-print-file-name=libgcc.a"])
            # Exercise include-path initialization without hosted headers.
            direct = run([frontends[frontend], "-ffreestanding", "-E", source])
            assert "int answer" in direct.stdout, direct.stdout

            for mode, flags, extra_env in (
                ("default", [], {}),
                ("B", [f"-B{override_dir}/"], {}),
                ("exec-prefix", [],
                 {"GCC_EXEC_PREFIX": f"{exec_prefix}/"}),
            ):
                if mode != "default":
                    found = run([cc, *flags, f"-print-prog-name={frontend}"],
                                extra_env).stdout.strip()
                    assert (os.path.normpath(found)
                            == str(override_dir / frontend)), found
                assembly = work / f"{driver}-{mode}.s"
                run([cc, *flags, "-nostdinc", "-S", source, "-o", assembly],
                    extra_env)
                assert assembly.stat().st_size > 0, assembly

            header = work / f"smoke-{suffix}.h"
            pch = Path(str(header) + ".gch")
            header.write_text("struct smoke { int value[LAUT_SMOKE]; };\n")
            source = work / f"pch.{suffix}"
            source.write_text(
                f'#include "{header.name}"\n'
                "int smoke_size(void) { return sizeof(struct smoke); }\n"
            )
            flags = ["-DLAUT_SMOKE=1", "-nostdinc", "-Werror=invalid-pch"]
            if language == "c++":
                flags.append("-fexceptions")
            run([cc, *flags, "-x", f"{language}-header", header, "-o", pch])
            # A successful compile must consume the PCH, never the header.
            header.write_text('#error "PCH fallback is forbidden"\n')
            consume = ["-H", "-S", source, "-o", work / f"pch-{suffix}.s"]
            result = run([cc, *flags, *consume])
            assert any(line.startswith("! ") and pch.name in line
                       for line in result.stderr.splitlines()), result.stderr

            # GCC IDENT_LENGTH is 8; the executable checksum follows it.
            with pch.open("r+b") as stream:
                stream.seek(8)
                original = stream.read(1)
                assert original, "missing PCH checksum"
                stream.seek(8)
                stream.write(bytes([original[0] ^ 1]))
            run([cc, *flags, *consume],
                reject="created by a different GCC executable")
            with pch.open("r+b") as stream:
                stream.seek(8)
                stream.write(original)
            changed = ["-DLAUT_SMOKE=2", *flags[1:]]
            run([cc, *changed, *consume], reject="LAUT_SMOKE")
            if language == "c++":
                run([cc, *flags[:-1], "-fno-exceptions", *consume],
                    reject="-fexceptions")
        report["passed"] = True
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        # copy_from_vm dereferences links on the host, where these guest-only
        # compilers do not exist. Record targets and remove the fixture links.
        links = list(work.glob("override/libexec/gcc/*"))
        report["frontend_overrides"] = {
            str(p): os.readlink(p) for p in links if p.is_symlink()
        }
        for path in links:
            if path.is_symlink():
                path.unlink()
        (root / "report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
