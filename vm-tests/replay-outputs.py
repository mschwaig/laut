"""Diagnostic replay of retained IA VM artifacts. No signature/trust assertions."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


def restore(cache, store, info, path):
    narinfo = cache / (Path(path).name[:32] + '.narinfo')
    fields = dict(line.split(': ', 1) for line in narinfo.read_text().splitlines())
    archive = (cache / fields['URL']).resolve()
    if not archive.is_relative_to(cache) or fields['StorePath'] != path:
        raise ValueError(narinfo)
    target = store / Path(path).name
    with subprocess.Popen(['xz', '-dc', archive], stdout=subprocess.PIPE) as xz:
        subprocess.run(['nix-store', '--restore', target], stdin=xz.stdout, check=True)
    if xz.returncode:
        raise ValueError(archive)
    with subprocess.Popen(['nix-store', '--dump', target], stdout=subprocess.PIPE) as dump:
        digest = hashlib.file_digest(dump.stdout, 'sha256').digest()
    if dump.returncode or 'sha256-' + base64.b64encode(digest).decode() != info[path]['narHash']:
        raise ValueError(f'NAR mismatch: {path}')


def replay(probe, store, root, paths):
    # Expose the guest ATerms and outputs at their original paths without
    # registering any guest output in the host's Nix store.
    libs = subprocess.check_output(['ldd', probe], text=True)
    cmd = ['bwrap', '--ro-bind', '/', '/', '--ro-bind', store, '/nix/store']
    roots = sorted(set(re.findall(r'/nix/store/[^/\s]+', libs)))
    for lib in subprocess.check_output(['nix-store', '-qR', *roots], text=True).splitlines():
        (store / Path(lib).name).mkdir(exist_ok=True)
        cmd.extend(['--ro-bind', lib, lib])
    return json.loads(subprocess.check_output(cmd + [probe, root], text=True,
                                              input=''.join(p + '\n' for p in paths)))


def identity(claim):
    return (claim['nix-ca-store-path'], claim['nix-nar-sha256'],
            base64.b64decode(claim['snix-castore-entry']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ia', type=Path)
    parser.add_argument('reports', type=Path)
    parser.add_argument('--probe', default='target/debug/examples/ia_replay')
    args = parser.parse_args()
    records = {}
    for builder in ['builderA', 'builderB']:
        data = args.ia / 'experiment' / builder / 'laut-experiment'
        inventory = json.loads((data / 'inventory.json').read_text())
        info = json.loads((data / 'realized-path-info.json').read_text())
        root = json.loads((data / 'manifest.json').read_text())['root_drv']
        report = json.loads((args.reports / builder / 'report.json').read_text())
        if report['errors'] or any(report['unpaired'].values()) or not report['nodes']:
            raise ValueError('incomplete comparison')
        current = {}
        ordinary = set()
        for node in report['nodes']:
            if node['boundary'] is not None:
                continue
            evidence = node['signed_evidence']
            ordinary.update(inventory[node['left']]['outputs'].values())
            names = set(node['signed_outputs'])
            if not names or any(set(evidence[s]['outputs']) != names for s in ['left', 'right']):
                raise ValueError(node['name'])
            for name in sorted(names):
                path = inventory[node['left']]['outputs'][name]
                current[path] = (info[path]['narHash'], identity(evidence['left']['outputs'][name]),
                                 identity(evidence['right']['outputs'][name]))
        if not current or (records and records != current):
            raise ValueError('missing outputs or builders disagree')
        records = current
    with tempfile.TemporaryDirectory() as tmp:
        store = Path(tmp)
        for drv in (data / 'aterms').glob('*.drv'):
            (store / drv.name).write_bytes(drv.read_bytes())
        # Some runtime dependencies are unsigned sibling outputs. Use registered
        # references for staging only; the walker discovers references itself.
        needed = set(records)
        pending = list(needed)
        while pending:
            for ref in info[pending.pop()]['references']:
                path = '/nix/store/' + ref
                if path in ordinary and path not in needed:
                    needed.add(path)
                    pending.append(path)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda p: restore(args.ia.resolve() / 'cache', store, info, p), needed))
        results = replay(args.probe, store, root, records)
    different = []
    for path, (_, old, native) in records.items():
        r = results[path]
        actual = (r['path'], r['nar_hash'], base64.urlsafe_b64decode(r['castore'] + '=='))
        if actual != old:
            raise ValueError(f'changed synthetic identity: {path}')
        if actual != native:
            different.append(path)
    print(json.dumps({'reproduced': len(records), 'native_differences': different}, indent=2))


if __name__ == '__main__':
    main()
