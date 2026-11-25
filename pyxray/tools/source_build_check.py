"""Pre-flight for --syms-from-source: source-build the dependencies of a
deployed environment and check that each build reproduces the *same set of
extension modules* the deployed wheel ships, before spending hours on PyCG
and Ghidra.

A source build only stands in for a wheel if it was given the same build
configuration. A wheel compiled with Cython (pydantic) or mypyc
(charset-normalizer), or one with an optional module compiled in (Pillow's
_avif), produces extension modules that a default sdist build does not.
This tool names those packages and the modules they are missing, so the
scan's build inputs can be corrected until every package is reproduced in
full.

Runs the same installer step the xlcg pipeline runs (dependency resolution
over --install-dir, then install_full_from_deps with debug flags) into the
current data directory, so a subsequent `pyxray xlcg --syms-from-source`
reuses the builds. Prints one line per package and exits 1 if any package
fell back.

Usage (inside the analysis image):

    python3 -m pyxray.tools.source_build_check \\
        --install-dir /srv/venv/lib/python3.11/site-packages \\
        [--app-dir /srv/app] [-j 8] [--only pkg1,pkg2] name:version
"""

import argparse
import json
import logging
import os
import sys

from pyxray import utils

from pyxray import paths
from pyxray.installer import PackageInstaller
from pyxray.utils import PyXrayError, normalize_name


def main(argv=None):
    ap = argparse.ArgumentParser(prog='python3 -m pyxray.tools.source_build_check',
                                 description=__doc__.split('\n\n')[0])
    ap.add_argument('package', help='name:version label of the target')
    ap.add_argument('--install-dir', required=True)
    ap.add_argument('--app-dir')
    ap.add_argument('--app-exclude', default='')
    ap.add_argument('-j', '--jobs', type=int, default=None)
    ap.add_argument('--only', help='comma-separated package names to (re)build')
    ap.add_argument('--build-options', metavar='FILE',
                    help='JSON file with per-package source-build options')
    ap.add_argument('-A', '--always', action='store_true',
                    help='rebuild even if a source tree exists')
    ap.add_argument('--log', default='info',
                    help='logging level for the build steps (default: info)')
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log.upper(), logging.INFO),
        format='%(asctime)s [%(levelname)s] %(message)s',
        datefmt='%H:%M:%S')

    git_root = paths.find_git_root()
    name, version = args.package.split(':', 1)
    build_options = None
    if args.build_options:
        with open(args.build_options) as f:
            build_options = json.load(f)
    inst = PackageInstaller(git_root, always=args.always, jobs=args.jobs,
                            syms_from_source=True, build_options=build_options)
    excl = [e.strip() for e in args.app_exclude.split(',') if e.strip()]
    inst.link_local(args.install_dir, name, version,
                    app_dir=args.app_dir, app_excludes=excl)
    deps_all, _direct = inst.resolve_deps(name, version)
    deps = sorted(deps_all)
    if args.only:
        wanted = {normalize_name(p) for p in args.only.split(',')}
        deps = [d for d in deps if normalize_name(d.split(':')[0]) in wanted]
        if not deps:
            print(f"no installed dependency matches --only {args.only}",
                  file=sys.stderr)
            return 2
        # naming packages explicitly means rebuilding them
        inst.always = True
        # force a rebuild of just these by dropping them from the fallback marker
        marker = inst.source_dir(name, version) + '.fallbacks.json'
        if os.path.exists(marker):
            with open(marker) as f:
                prev = json.load(f)
            keep = [p for p in prev if normalize_name(p.split(':')[0]) in wanted]
            with open(marker, 'w') as f:
                json.dump(keep, f)

    print(f"source-building {len(deps)} dependencies of {args.package} "
          f"into {inst.source_dir(name, version)}")
    try:
        inst.install_full_from_deps(name, version, deps)
    except PyXrayError as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 2

    fallbacks = inst.source_fallbacks(name, version)
    src = inst.source_dir(name, version)
    deployed_root = inst.local_install_dir

    rows = []
    for dep in deps:
        pkg, ver = dep.split(':', 1)
        key = f"{normalize_name(pkg)}:{ver}"
        # What the deployed wheel ships, from its own RECORD.
        di = PackageInstaller._find_dist_info(deployed_root, pkg)
        deployed_mods = []
        if di:
            record = os.path.join(di, 'RECORD')
            if os.path.exists(record):
                with open(record, encoding='utf-8') as f:
                    for line in f:
                        rel = line.split(',', 1)[0].strip()
                        if not rel or rel.startswith('..'):
                            continue
                        if not (rel.endswith('.so') or '.so.' in rel):
                            continue
                        # Vendored third-party libraries (auditwheel's
                        # <pkg>.libs/) are shipped, not built, and are always
                        # analysed as shipped: not something to reproduce.
                        if rel.split('/', 1)[0].endswith('.libs'):
                            continue
                        dep_path = os.path.join(deployed_root, rel)
                        if os.path.exists(dep_path) and \
                                not PackageInstaller.is_extension_module(dep_path):
                            continue
                        deployed_mods.append(rel)
        # Which of them the source build reproduced (same relative path, or
        # the same module stem with another ABI tag in the same directory).
        missing = [m for m in deployed_mods
                   if inst.debug_binary_for(name, version, m,
                                            owner=dep)[0] is None
                   and not os.path.exists(os.path.join(src, m))]
        status = ('FALLBACK' if key in fallbacks
                  else 'incomplete' if missing and deployed_mods
                  else 'built')
        rows.append((dep, status, len(deployed_mods),
                     len(deployed_mods) - len(missing), missing))

    width = max((len(r[0]) for r in rows), default=20)
    print(f"\n{'package':{width}}  {'result':11} {'deployed .so':>12} {'built':>6}")
    for dep, status, ndep, nbuilt, missing in rows:
        if status == 'built' and ndep == 0:
            continue  # pure-Python package with nothing to reproduce
        print(f"{dep:{width}}  {status:11} {ndep:>12} {nbuilt:>6}")
        for m in missing[:4]:
            print(f"{'':{width}}    missing: {m}")
        if len(missing) > 4:
            print(f"{'':{width}}    ... and {len(missing) - 4} more")

    nf = sum(1 for r in rows if r[1] == 'FALLBACK')
    ninc = sum(1 for r in rows if r[1] == 'incomplete')
    native = [r for r in rows if r[2]]
    print(f"\n{len(native)} packages ship native modules: "
          f"{len(native) - nf - ninc} reproduced in full, {ninc} incomplete, "
          f"{nf} fell back to the deployed wheel")
    if ninc:
        print("\nIncomplete packages build a different configuration than the "
              "deployed wheel (a wheel compiled with Cython/mypyc, or an optional\n"
              "module whose headers are missing). Give the build the same knobs "
              "the wheel used (environment variables in the scan's build.env,\n"
              "packages in build-pip.txt / build-deps.txt) and rerun with "
              "--only <pkg>.", file=sys.stderr)
    if nf:
        print("\nFallback packages keep their deployed (stripped) binaries; fix "
              "their build inputs and rerun with --only <pkg>.", file=sys.stderr)
    return 1 if (nf or ninc) else 0


if __name__ == '__main__':
    sys.exit(main())
