"""Compare laut with Nix's independent IA closure conversion, not a CA rebuild."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import tempfile


def run(*cmd, **kwargs):
    return subprocess.check_output(cmd, text=True, **kwargs).strip()


def compare(nix, probe, drv, output, dest, filename=False):
    closure = run('nix-store', '-qR', output).splitlines()
    rewrites = json.loads(run(nix, 'store', 'make-content-addressed', '--json',
                              '--to', dest, *closure))['rewrites']
    if set(rewrites) != set(closure) or output not in rewrites:
        raise ValueError('incomplete native rewrite')
    info = json.loads(run(nix, '--store', dest, 'path-info', '-r', '--json',
                          '--json-format', '1', rewrites[output]))
    # Inspect a path mismatch before using that path for direct castore reads.
    args = [] if filename else [dest / 'nix/store']
    outputs = json.loads(run(probe, drv, *args, input='\n'.join(closure)))
    if set(info) != set(rewrites.values()) or set(outputs) != set(closure):
        raise ValueError('incomplete closure comparison')
    for path, native in rewrites.items():
        result = outputs[path]
        expected = info[native]
        if filename and path == output:
            refs = expected['references']
            if len(refs) != 1 or len(closure) != 2:
                raise ValueError('expected one filename-only dependency')
            control = Path(probe).with_name('ca_identity_probe')
            supplied = json.loads(run(control, output, *refs))
            omitted = json.loads(run(control, output))
            if supplied['path'] != native or omitted['path'] == native:
                raise ValueError('reference-set control failed')
            if result['path'] == omitted['path'] and supplied['nar_hash'] == result['nar_hash']:
                raise ValueError(f"filename reference omitted: {result['path']} != {native}; "
                                 f"supplying {refs[0]} alone reproduces Nix's path")
        if (result['path'] != native or result['nar_size'] != expected['narSize'] or
                result['nar_hash'] != base64.b64decode(expected['narHash'].removeprefix('sha256-')).hex()):
            raise ValueError(f'{path}: {result} != {expected}')

    return outputs


def smoke_test(dest, hello):
    # No host store in this namespace: a stale interpreter/library cannot be
    # accidentally satisfied by the IA installation.
    actual = run('bwrap', '--ro-bind', dest / 'nix/store', '/nix/store',
                 '--dev', '/dev', '--proc', '/proc', '--chdir', '/',
                 '--clearenv', '--setenv', 'LC_ALL', 'C', hello + '/bin/hello')
    if actual != 'Hello, world!':
        raise ValueError(actual)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe', default='target/debug/examples/ia_replay')
    parser.add_argument('--filename', action='store_true', help='run the filename-only regression separately')
    args = parser.parse_args()
    prefix = 'let f = builtins.getFlake (toString ./.); pkgs = import f.inputs.nixpkgs-under-test {}; in '
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        nix = run('nix', 'build', '.#nix-seeded', '--out-link', root / 'nix', '--print-out-paths')
        reports = {}
        for case in (['filename'] if args.filename else ['hello', 'seedA', 'seedB']):
            if case == 'hello':
                expr = prefix + 'pkgs.hello'
            elif case == 'filename':
                expr = prefix + '''let leaf = pkgs.runCommand "filename-leaf" {} "echo data > $out";
                    in pkgs.runCommand "filename-root" {} "mkdir $out; touch $out/$(basename ${leaf})"'''
            else:
                expr = prefix + f'import ./vm-tests/rewrite-fixture.nix {{ inherit pkgs; seed = "{case}"; }}'
            output = run('nix', 'build', '--expr', expr, '--impure', '--out-link', root / case,
                         '--print-out-paths')
            drv = run('nix', 'eval', '--impure', '--raw', '--expr', f'({expr}).drvPath')
            dest = root / (case + '-native')
            reports[case] = compare(nix + '/bin/nix', args.probe, drv, output, dest, args.filename)
            if case == 'hello':
                smoke_test(dest, reports[case][output]['path'])
        if not args.filename:
            a, b = reports['seedA'], reports['seedB']
            if len(a) != 4 or len(b) != 4 or set(a) & set(b):
                raise ValueError('expected four distinct IA paths per seed')
            shared = {r['path'] for r in a.values()} & {r['path'] for r in b.values()}
            if len(shared) != 3 or any(p.endswith('-rewrite-root') for p in shared):
                raise ValueError('only the root with the partial hash should retain seed dependence')
        print(json.dumps(reports, indent=2))
