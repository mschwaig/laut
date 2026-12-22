"""Compare laut with Nix's independent IA closure conversion, not a CA rebuild."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile


def run(*cmd, **kwargs):
    return subprocess.check_output(cmd, text=True, **kwargs).strip()


def check_bare(case, dest, output, rewrites, info, result):
    # The converter replaces absolute external paths. Laut substitutes the
    # bare hash too. Check both predictions against actual filesystem bytes.
    leaf, = set(rewrites) - {output}
    old = Path(leaf).name[:32]
    new = Path(rewrites[leaf]).name[:32]
    native = dest / 'nix/store' / Path(rewrites[output]).name
    model = dest / 'expected'
    if case == 'crossing':
        own = Path(output).name[:32]
        old += own[1:]
        new += own[1:]
        if own in old or new[31:] != own:
            raise ValueError('fixture must introduce self only after dependency substitution')
        # Independently framed NARs in docs/ia-rewrite.md. Checking only the
        # NAR digest misses the bug: pass 2 already produced these bytes.
        if (rewrites[output] != '/nix/store/33g8glcsx55jd1cgg1x2pvgf5jj69mgq-crossing' or
                result['path'] != '/nix/store/7k7xwxfh7jb010wxkil9lp78drmr257d-crossing'):
            raise ValueError(f'unexpected crossing paths: {rewrites[output]}, {result["path"]}')
    if case == 'bare-link':
        observed = os.readlink(native)
        model.symlink_to(new)
    else:
        observed = native.read_text()
        model.write_text(new)
    if observed != old or info[rewrites[output]]['references'] != [rewrites[leaf]]:
        raise ValueError(f'{case}: unexpected Nix conversion')
    if (new == old or rewrites[output] == result['path'] or
            result['nar_hash'] != run('nix', 'hash', 'path', '--base16', model)):
        raise ValueError(f'{case}: expected the rewritten hash in laut only')


def compare(nix, probe, drv, output, dest, case):
    closure = run('nix-store', '-qR', output).splitlines()
    rewrites = json.loads(run(nix, 'store', 'make-content-addressed', '--json',
                              '--to', dest, *closure))['rewrites']
    if set(rewrites) != set(closure) or output not in rewrites:
        raise ValueError('incomplete native rewrite')
    info = json.loads(run(nix, '--store', dest, 'path-info', '-r', '--json',
                          '--json-format', '1', rewrites[output]))
    bare = case.startswith('bare-') or case == 'crossing'
    args = [] if bare else [dest / 'nix/store']
    outputs = json.loads(run(probe, drv, *args, input='\n'.join(closure)))
    if set(info) != set(rewrites.values()) or set(outputs) != set(closure):
        raise ValueError('incomplete closure comparison')
    for path, native in rewrites.items():
        result = outputs[path]
        expected = info[native]
        if bare and path == output:
            check_bare(case, dest, output, rewrites, info, result)
            continue
        if case == 'filename' and path == output:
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

    if case.startswith('self-'):
        root = dest / 'nix/store' / Path(rewrites[output]).name
        if [p.name for p in root.iterdir()] != [root.name]:
            raise ValueError('Nix did not substitute the self name')
    if case == 'self-filename':
        # Independent directory vector: the original IA hash is masked at 136.
        r = outputs[output]
        if (r['path'] != '/nix/store/q29wr3a1207pn83ch3ri260wxb7qcf33-self-filename' or
                r['nar_size'] != 320 or
                r['nar_hash'] != 'dac7b9d6ba5f4120bbaf3a6e984f00449593fbe3cf902fd90ed52fbc06455a39'):
            raise ValueError('self-name result disagrees with independent NAR vector')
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
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--filename', action='store_true', help='run the filename-only regression separately')
    group.add_argument('--conversion', action='store_true', help='check where Nix conversion and laut differ')
    args = parser.parse_args()
    prefix = 'let f = builtins.getFlake ("git+file:" + toString ./.); pkgs = import f.inputs.nixpkgs-under-test {}; in '
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        nix = run('nix', 'build', '.#nix-seeded', '--out-link', root / 'nix', '--print-out-paths')
        reports = {}
        cases = ['hello', 'seedA', 'seedB']
        if args.filename:
            cases = ['filename']
        if args.conversion:
            cases = ['filename', 'self-filename', 'self-directory', 'full-file', 'full-link',
                     'bare-file', 'bare-link', 'crossing']
        for case in cases:
            if case == 'hello':
                expr = prefix + 'pkgs.hello'
            elif case.startswith('seed'):
                expr = prefix + f'import ./vm-tests/rewrite-fixture.nix {{ inherit pkgs; seed = "{case}"; }}'
            else:
                expr = prefix + f'import ./vm-tests/conversion-cases.nix {{ inherit pkgs; case = "{case}"; }}'
            build, = json.loads(run('nix', 'build', '--expr', expr, '--impure',
                                    '--out-link', root / case, '--json'))
            output, drv = build['outputs']['out'], build['drvPath']
            dest = root / (case + '-native')
            reports[case] = compare(nix + '/bin/nix', args.probe, drv, output, dest, case)
            if case == 'hello':
                smoke_test(dest, reports[case][output]['path'])
        if 'seedA' in reports:
            a, b = reports['seedA'], reports['seedB']
            if len(a) != 4 or len(b) != 4 or set(a) & set(b):
                raise ValueError('expected four distinct IA paths per seed')
            shared = {r['path'] for r in a.values()} & {r['path'] for r in b.values()}
            if len(shared) != 3 or any(p.endswith('-rewrite-root') for p in shared):
                raise ValueError('only the root with the partial hash should retain seed dependence')
        print(json.dumps(reports, indent=2))
