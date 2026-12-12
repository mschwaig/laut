{ pkgs, patchedSource }:
let
  gccSource = (import patchedSource { system = pkgs.stdenv.hostPlatform.system; }).gcc.cc.src;
in
assert pkgs.stdenv.hostPlatform.isLinux;
assert pkgs.stdenv.buildPlatform.system == pkgs.stdenv.hostPlatform.system;
pkgs.runCommand "laut-gcc-prefix" {
  nativeBuildInputs = [ pkgs.python3 pkgs.stdenv.cc pkgs.patch ];
} ''
  mkdir -p original
  tar -xf ${gccSource} --strip-components=1 -C original --wildcards \
    '*/gcc/prefix.cc' '*/gcc/prefix.h' '*/gcc/Makefile.in' \
    '*/gcc/gcc.cc' '*/gcc/toplev.cc' '*/gcc/BASE-VER'
  cp -R original patched
  patch -d patched -p1 < ${patchedSource + "/pkgs/development/compilers/gcc/common/live-prefix.patch"}
  python3 - <<'PY'
  import os
  from pathlib import Path
  import subprocess

  assert Path("original/gcc/BASE-VER").read_text().startswith("14.")
  Path("shim/common").mkdir(parents=True)
  Path("shim/config.h").write_text("#define DIR_SEPARATOR '/'\n")
  Path("shim/coretypes.h").touch()
  # Only the native Linux facilities used by prefix.cc, not a replacement
  # implementation of its translation or canonicalization routines.
  Path("shim/system.h").write_text(r"""
  #include <alloca.h>
  #include <stdarg.h>
  #include <stdio.h>
  #include <stdlib.h>
  #include <string.h>
  #include <unistd.h>
  #define XNEWVEC(T, n) static_cast<T *>(malloc(sizeof(T) * (n)))
  #define CONST_CAST(T, value) const_cast<T>(value)
  #define IS_DIR_SEPARATOR(c) ((c) == '/')
  #define filename_ncmp strncmp
  #define xstrdup strdup
  static inline char *concat(const char *first, ...) {
    va_list args;
    size_t size = 1;
    va_start(args, first);
    for (const char *s = first; s; s = va_arg(args, const char *))
      size += strlen(s);
    va_end(args);
    char *result = static_cast<char *>(malloc(size)), *p = result;
    va_start(args, first);
    for (const char *s = first; s; s = va_arg(args, const char *)) {
      size_t len = strlen(s);
      memcpy(p, s, len);
      p += len;
    }
    va_end(args);
    *p = 0;
    return result;
  }
  """)
  Path("shim/common/common-target.h").write_text(
      "struct gcc_targetm_common { bool always_strip_dotdot; };\n"
      "extern gcc_targetm_common targetm_common;\n"
  )
  Path("caller.cc").write_text(r"""
  #include "system.h"
  #include "prefix.h"
  #include "common/common-target.h"
  gcc_targetm_common targetm_common = { false };
  static void relocate() {
    set_std_prefix("/relocated/toolchain/ignored", strlen("/relocated/toolchain"));
  }
  int main(int argc, char **argv) {
    if (argc != 5) return 2;
    if (strstr(argv[1], "before")) relocate();
  #ifdef LIVE_PREFIX
    init_prefix(PREFIX);
  #endif
    if (strstr(argv[1], "after")) relocate();
  #ifdef LIVE_PREFIX
    if (strstr(argv[1], "repeat")) init_prefix("/must-not-replace-either-prefix");
  #endif
    targetm_common.always_strip_dotdot = !strcmp(argv[4], "strip");
    char *result = update_path(argv[2], !strcmp(argv[3], "NULL") ? nullptr : argv[3]);
    puts(result);
    free(result);
  }
  """)

  prefixes = ["/nix/store/" + c * 32 + "-gcc-14" for c in ("a", "b")]
  assert len(prefixes[0]) == len(prefixes[1])
  objects = {}
  binaries = {}
  for variant in ("original", "patched"):
      objects[variant] = []
      for index, prefix in enumerate(prefixes):
          obj = f"{variant}-{index}.o"
          caller = f"caller-{variant}-{index}.o"
          binary = f"./{variant}-{index}"
          # Same source filename, no debug info or LTO: compare actual prefix.o
          # bytes, without normalization of paths or other object contents.
          flags = ["c++", "-O2", "-g0", "-fno-lto", "-Ishim", f"-I{variant}/gcc"]
          define = [f'-DPREFIX="{prefix}"']
          subprocess.run(flags + (define if variant == "original" else []) + [
              "-c", f"{variant}/gcc/prefix.cc", "-o", obj,
          ], check=True)
          subprocess.run(flags + define + (["-DLIVE_PREFIX"] if variant == "patched" else []) + [
              "-c", "caller.cc", "-o", caller,
          ], check=True)
          subprocess.run(["c++", "-fno-lto", obj, caller, "-o", binary], check=True)
          data = Path(obj).read_bytes()
          objects[variant].append(data)
          if variant == "original":
              assert prefix.encode() in data
          else:
              assert all(p.encode() not in data for p in prefixes)
              assert prefix.encode() in Path(caller).read_bytes(), "caller lost runtime prefix"
              assert prefix.encode() in Path(binary).read_bytes()
          binaries[variant, index] = binary
  assert objects["original"][0] != objects["original"][1], "negative control did not differ"
  assert objects["patched"][0] == objects["patched"][1], "prefix.o still depends on output path"

  Path("accessible").mkdir()
  assert os.access("accessible", os.X_OK) and not Path("inaccessible").exists()
  count = 0
  for index, configured in enumerate(prefixes):
      for mode in ("default", "default-repeat", "before", "before-repeat", "after", "after-repeat"):
          current = configured if mode.startswith("default") else "/relocated/toolchain"
          # Each process starts fresh, so setter-before-init and repeated init
          # cannot accidentally inherit initialized state from another case.
          cases = [
              (current + "/lib", "NULL", {"GCC_ROOT": "/override"}, current + "/lib"),
              (current + "/lib", "", {}, current + "/lib"),
              (current + "/lib", "", {"_ROOT": "/empty-key"}, "/empty-key/lib"),
              (current + "/lib", "GCC", {}, current + "/lib"),
              (current + "/lib", "BINUTILS", {}, current + "/lib"),
              (current + "/lib", "GCC", {"GCC_ROOT": "/gcc"}, "/gcc/lib"),
              (current + "/lib", "BINUTILS", {"BINUTILS_ROOT": "/binutils"}, "/binutils/lib"),
              (current + "/lib", "GCC", {"GCC_ROOT": ""}, "/lib"),
              (current + "/lib", "$ENV", {}, configured + "/lib"),
              (current + "/lib", "$ENV", {"ENV": ""}, "/lib"),
              (current + "/lib", "$ENV", {"ENV": "/environment"}, "/environment/lib"),
              (current + "/lib", "$", {}, configured + "/lib"),
              (current + "/lib", "GCC", {"GCC_ROOT": "$MISSING"}, configured + "/lib"),
              (current + "/lib", "GCC", {"GCC_ROOT": "$ENV", "ENV": "@BINUTILS", "BINUTILS_ROOT": "/chain"}, "/chain/lib"),
              (current + "/lib", "$ENV", {"ENV": "@MISSING"}, current + "/lib"),
              (current + "/lib", "$ENV", {"ENV": "$NEXT", "NEXT": ""}, "/lib"),
              (current + "/lib", "GCC", {"GCC_ROOT": "/gcc/"}, "/gcc//lib"),
              (current, "GCC", {"GCC_ROOT": "/gcc"}, "/gcc"),
              (current, "$ENV", {}, configured),
              (current, "$ENV", {"ENV": ""}, ""),
              (current + "-other/lib", "GCC", {"GCC_ROOT": "/gcc"}, current + "-other/lib"),
              (current[:-1], "GCC", {"GCC_ROOT": "/gcc"}, current[:-1]),
              ("/unrelated/lib", "GCC", {"GCC_ROOT": "/gcc"}, "/unrelated/lib"),
              ("$ENV/lib", "NULL", {"ENV": "/environment"}, "$ENV/lib"),
              ("@GCC/lib", "GCC", {"GCC_ROOT": "/gcc"}, "@GCC/lib"),
              ("", "GCC", {}, ""),
              ("accessible/../leaf", "NULL", {}, "accessible/../leaf"),
              ("inaccessible/../leaf", "NULL", {}, "leaf"),
              ("inaccessible/./../leaf", "NULL", {}, "leaf"),
              ("inaccessible/..//leaf", "NULL", {}, "leaf"),
              ("../leaf", "NULL", {}, "../leaf"),
              ("file.name", "NULL", {}, "file.name"),
              (current + "/../leaf", "GCC", {"GCC_ROOT": "accessible"}, "accessible/../leaf"),
              (current + "/../leaf", "GCC", {"GCC_ROOT": "inaccessible"}, "leaf"),
          ]
          if current != configured:
              cases.append((configured + "/lib", "GCC", {"GCC_ROOT": "/gcc"}, configured + "/lib"))
          for path, key, env, expected in cases:
              outputs = [subprocess.check_output([
                  binaries[variant, index], mode, path, key, "native",
              ], env=env, text=True, timeout=5) for variant in ("original", "patched")]
              assert outputs[0] == outputs[1] == expected + "\n", (mode, path, key, env, expected, outputs)
              count += 1
          outputs = [subprocess.check_output([
              binaries[variant, index], mode, "accessible/../leaf", "NULL", "strip",
          ], env={}, text=True, timeout=5) for variant in ("original", "patched")]
          assert outputs[0] == outputs[1] == "leaf\n", (mode, outputs)
          count += 1

  print(f"GCC 14 native Linux prefix checks passed: {count} behavior cases and object-byte controls")
  out = Path(os.environ["out"])
  out.mkdir()
  (out / "passed").touch()
  PY
''
