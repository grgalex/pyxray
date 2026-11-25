"""Manifest of a local-mode (--install-dir) XLCG scan.

Answers, for every binary that went into the unified call graph: which
file was analysed, its sha256, and who owns it (pip distribution, or Debian
package via ``dpkg -S``). Also records what was *not* analysed and why, and
enforces two invariants of a deployment-faithful scan:

* no analysed path lies under the analysis toolchain prefix
  (``--tool-prefix``, default /opt/pyxray), and
* every system library belongs to a package that already existed in the
  target image (``--dpkg-baseline``: output of ``dpkg-query -W`` taken from
  the unmodified target image).

Reads (all under ``<data>/``): dependencies/<snip>/deps.json,
system_deps/<snip>/system_deps.json, bincg_status/<snip>/bincg_status.json,
a run's leaf_bridges/<snip>/leaf_bridges.json (ignored_libs; a run made
before the rename has bridges/<snip>/bridges.json), install/<snip> (RECORDs).
Writes scan_manifest/<snip>/manifest.json. Exit status 1 when an invariant is
violated (unless --no-fail).

Usage::

    python3 -m pyxray.tools.scan_manifest myapp:3f9c2d1 \\
        --meta target_image=myapp:1.2.3 --meta app_commit=3f9c2d1 \\
        --dpkg-baseline /work/target-dpkg.txt
"""

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from pyxray import utils

from pyxray import paths
from pyxray.utils import namesnip, normalize_name


def _load(path, default=None):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return default


def dpkg_owner(path):
    """Return (package, version) owning path, or (None, None)."""
    if not shutil.which('dpkg-query'):
        return None, None
    real = os.path.realpath(path)
    candidates = [path, real]
    # usrmerge: dpkg records /lib/x86_64-linux-gnu/libc.so.6 while the file
    # resolves to /usr/lib/...; try both spellings.
    for c in (path, real):
        if c.startswith('/usr/lib/') or c.startswith('/usr/bin/'):
            candidates.append(c[len('/usr'):])
        elif c.startswith('/lib/') or c.startswith('/bin/'):
            candidates.append('/usr' + c)
    seen = set()
    for candidate in [c for c in candidates if not (c in seen or seen.add(c))]:
        try:
            out = subprocess.run(['dpkg-query', '-S', candidate],
                                 capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None, None
        if out.returncode != 0 or not out.stdout.strip():
            continue
        pkg = out.stdout.split(':', 1)[0].strip().split(',')[0]
        pkg = pkg.split(':')[0]  # drop :amd64
        ver = subprocess.run(['dpkg-query', '-W', '-f', '${Version}', pkg],
                             capture_output=True, text=True).stdout.strip()
        return pkg, ver or None
    return None, None


def load_dpkg_baseline(path):
    """Parse ``dpkg-query -W`` output: '<pkg>\\t<version>' per line."""
    base = {}
    for line in open(path, encoding='utf-8'):
        parts = line.rstrip('\n').split('\t')
        if len(parts) >= 2 and parts[0]:
            base[parts[0].split(':')[0]] = parts[1]
    return base


def pip_owners(install_dir):
    """Map RECORD-listed .so paths (relative to install_dir) -> 'name:version'."""
    owners = {}
    for record in Path(install_dir).glob('*.dist-info/RECORD'):
        stem = record.parent.name[:-len('.dist-info')]
        parts = stem.split('-')
        if len(parts) < 2:
            continue
        spec = f"{normalize_name('-'.join(parts[:-1]))}:{parts[-1]}"
        with open(record, encoding='utf-8') as f:
            for row in csv.reader(f):
                if row and (row[0].endswith('.so') or '.so.' in row[0]):
                    owners[os.path.normpath(row[0])] = spec
    return owners


def build_manifest(pkg_spec, data_root, meta, tool_prefix, baseline_path=None,
                   run_label='wheels'):
    name, version = pkg_spec.split(':', 1)
    d = data_root
    rd = os.path.join(d, 'runs', namesnip(name, version), run_label)
    install_dir = os.path.realpath(os.path.join(d, 'install', f"{normalize_name(name)}___{version}"))

    deps = _load(os.path.join(rd, 'dependencies', 'deps.json'), [])
    direct = _load(os.path.join(rd, 'dependencies', 'direct.json'), [])
    sysdeps = _load(os.path.join(rd, 'system_deps', 'system_deps.json'), {})
    status = _load(os.path.join(rd, 'bincg_status', 'bincg_status.json'), {})
    # Every package's leaf bridges of this run, not only the target's: a hop
    # into the analysis toolchain during a dependency's run must be flagged
    # too. A run made before the rename keeps them as bridges/**/bridges.json.
    bridges = {'ignored_libs': []}
    leaf = sorted(Path(os.path.join(rd, 'leaf_bridges')).rglob('leaf_bridges.json'))
    if not leaf:
        leaf = sorted(Path(os.path.join(rd, 'bridges')).rglob('bridges.json'))
        if leaf:
            print(f"scan_manifest: leaf bridges found under their old name "
                  f"in {os.path.join(rd, 'bridges')}", file=sys.stderr)
    for bp in leaf:
        bridges['ignored_libs'] += (_load(str(bp), {}) or {}).get('ignored_libs', [])
    baseline = load_dpkg_baseline(baseline_path) if baseline_path else None

    violations = []
    owners = pip_owners(install_dir) if os.path.isdir(install_dir) else {}
    tool_prefix = os.path.realpath(tool_prefix) if tool_prefix else None

    def under_tool(p):
        return bool(tool_prefix) and os.path.realpath(p).startswith(tool_prefix + os.sep)

    binaries = []
    for entry in status.get('analysed', []):
        path = entry.get('path')
        rec = {'lib': entry.get('lib'), 'path': path,
               'bincg': entry.get('bincg'), 'sha256': None,
               'symbols_from': entry.get('symbols_from'),
               'syms_fallback_reason': entry.get('syms_fallback_reason'),
               'owner_kind': None, 'owner': None, 'dpkg_version': None}
        if path and os.path.exists(path):
            rec['sha256'] = utils.sha256_file(path)
            if under_tool(path):
                violations.append(f"analysed binary under tool prefix: {path}")
            real = os.path.realpath(path)
            if real.startswith(install_dir + os.sep):
                rel = os.path.normpath(os.path.relpath(real, install_dir))
                rec['owner_kind'] = 'pip'
                rec['owner'] = owners.get(rel) or entry.get('package')
            else:
                pkg, ver = dpkg_owner(path)
                rec['owner_kind'] = 'dpkg' if pkg else 'unknown'
                rec['owner'] = pkg
                rec['dpkg_version'] = ver
                if baseline is not None:
                    if pkg is None:
                        violations.append(f"system library with no dpkg owner: {path}")
                    elif pkg not in baseline:
                        violations.append(
                            f"system library {path} owned by {pkg}, which is not in "
                            f"the target image")
                    elif baseline[pkg] != ver:
                        violations.append(
                            f"{pkg} version differs from target image: {ver} != {baseline[pkg]}")
        else:
            rec['owner_kind'] = 'missing'
        binaries.append(rec)

    interpreter = None
    py = sysdeps.get('python3')
    if py and os.path.exists(py):
        pkg, ver = dpkg_owner(py)
        interpreter = {'path': py, 'sha256': utils.sha256_file(py),
                       'dpkg': pkg, 'dpkg_version': ver}
        if under_tool(py):
            violations.append(f"interpreter under tool prefix: {py}")

    ignored = bridges.get('ignored_libs', [])
    for lib in ignored:
        if under_tool(lib):
            violations.append(f"bridge detection hop into tool prefix (shadowed module?): {lib}")

    # Packages present in site-packages but outside the dependency closure of the target
    closure = set()
    for dd in direct:
        closure.add(normalize_name(dd.get('name', '')))
    orphans = []
    if closure:
        # deps.json has no edges; report only what is clearly tooling
        for dep in deps:
            n = normalize_name(dep.split(':')[0])
            if n in ('pip', 'setuptools', 'wheel', 'pkg-resources'):
                orphans.append(dep)

    manifest = {
        'target': pkg_spec,
        'meta': meta,
        'data_root': d,
        'install_dir': install_dir,
        'interpreter': interpreter,
        'dependencies': {'all': deps, 'direct': direct, 'tooling_not_imported_by_target': orphans},
        'binaries': binaries,
        'system_library_closure': sysdeps.get('lib2systemdeps', {}),
        'not_analysed': {
            'unmapped_to_package': status.get('skipped_unmapped', []),
            'ghidra_failed': status.get('failed', []),
        },
        'bridge_detection_ignored_libs': ignored,
        'invariants': {
            'tool_prefix': tool_prefix,
            'dpkg_baseline': baseline_path,
            'violations': violations,
        },
    }
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(prog='python3 -m pyxray.tools.scan_manifest',
                                 description=__doc__.split('\n\n')[0])
    ap.add_argument('package', help='name:version as given to pyxray xlcg')
    ap.add_argument('--data-root', help='default: <git root>/data')
    ap.add_argument('--meta', action='append', default=[],
                    help='key=value recorded verbatim (image digest, commits...)')
    ap.add_argument('--tool-prefix', default='/opt/pyxray')
    ap.add_argument('--run-label', default='wheels',
                    help='run whose artifacts to read (default: wheels)')
    ap.add_argument('--dpkg-baseline',
                    help='dpkg-query -W output of the unmodified target image')
    ap.add_argument('--no-fail', action='store_true',
                    help='exit 0 even when invariants are violated')
    args = ap.parse_args(argv)

    data_root = args.data_root or os.path.join(paths.find_git_root(), 'data')
    meta = dict(kv.split('=', 1) for kv in args.meta)
    manifest = build_manifest(args.package, data_root, meta, args.tool_prefix,
                              args.dpkg_baseline, args.run_label)

    name, version = args.package.split(':', 1)
    out_dir = os.path.join(data_root, 'runs', namesnip(name, version),
                           args.run_label, 'scan_manifest')
    utils.create_dir(out_dir)
    out = os.path.join(out_dir, 'manifest.json')
    with open(out, 'w') as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    print(f"manifest: {out}")
    v = manifest['invariants']['violations']
    print(f"binaries: {len(manifest['binaries'])}, violations: {len(v)}")
    for line in v:
        print(f"  VIOLATION: {line}", file=sys.stderr)
    if v and not args.no_fail:
        sys.exit(1)


if __name__ == '__main__':
    main()
