"""
PyXray: Cross-Language Call Graph Construction Tool

Usage:
    pyxray bridges <package...> [options]
    pyxray bridge-reach <package...> [options]
    pyxray xlcg <package...> [options]
    pyxray bloat <package...> [options]

Examples:
    pyxray bridges numpy:1.26.4
    pyxray bridges pillow                   # uses latest version from PyPI
    pyxray bridge-reach numpy:1.26.4
    pyxray xlcg cryptography:42.0.0
    pyxray xlcg -i packages.csv -j 4
    pyxray xlcg --source-dir .
    pyxray xlcg --install-dir /opt/mypackage mypackage:1.0.0
    pyxray bloat numpy:1.26.4
"""

import argparse
import sys
import os
import json
import csv
import logging
import concurrent.futures
import urllib.request
import urllib.error

from pyxray import __version__
from pyxray import utils
from pyxray.utils import PyXrayError
from pyxray.installer import PackageInstaller

log = logging.getLogger('pyxray')


def load_packages_csv(filepath):
    """Load package:version list from a CSV file (first column)."""
    packages = []
    with open(filepath, 'r') as f:
        reader = csv.reader(f)
        for row in reader:
            if row and row[0].strip():
                packages.append(row[0].strip())
    return packages


def detect_source_project(source_dir):
    """Detect project name and version by pip-installing into a temp dir.

    Installs the source directory (with --no-deps) into a temporary
    location and reads the resulting .dist-info for name and version.
    This handles dynamic versions (e.g., setuptools_scm) correctly.

    If pip install fails, prints instructions for the user and exits.
    """
    import subprocess
    import tempfile
    source_dir = os.path.abspath(source_dir)

    with tempfile.TemporaryDirectory() as tmp:
        cmd = [
            'pip3', 'install', '-t', tmp, '--no-deps', source_dir,
        ]
        log.info(f"Detecting project metadata: pip install -t {tmp} "
                 f"--no-deps {source_dir}")
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            print(f"Error: could not install source project at "
                  f"'{source_dir}'.", file=sys.stderr)
            print(f"pip output:\n{r.stderr[-500:]}", file=sys.stderr)
            print(f"\nYou have two options:", file=sys.stderr)
            print(f"  1. Provide a requirements file with "
                  f"--requirements FILE\n"
                  f"     (one name==version or name:version per line)\n"
                  f"     PyXray will treat the source directory as the\n"
                  f"     installed application code.",
                  file=sys.stderr)
            print(f"  2. Pre-install the project yourself and use "
                  f"--install-dir DIR", file=sys.stderr)
            sys.exit(1)

        # Read dist-info from tmp
        for entry in os.listdir(tmp):
            if entry.endswith('.dist-info'):
                stem = entry[:-len('.dist-info')]
                parts = stem.split('-')
                if len(parts) >= 2:
                    name = parts[0]
                    version = '-'.join(parts[1:])
                    log.info(f"Detected: {name}:{version}")
                    return name, version

    print(f"Error: pip install succeeded but no .dist-info found.",
          file=sys.stderr)
    sys.exit(1)


def _save_deps_from_requirements(req_path, name, version, git_root, inst):
    """Parse a requirements file and save as deps.json + direct.json."""
    snip = utils.namesnip(name, version)
    deps_dir = os.path.join(git_root, 'data', 'dependencies', snip)
    deps_path = os.path.join(deps_dir, 'deps.json')
    direct_path = os.path.join(deps_dir, 'direct.json')

    if os.path.exists(deps_path) and os.path.exists(direct_path) \
       and not inst.always:
        log.info(f"Dependencies from requirements already saved — skipping")
        return

    deps_all = []
    with open(req_path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            # Accept name:version or name==version
            if ':' in line:
                deps_all.append(line)
            elif '==' in line:
                pkg, ver = line.split('==', 1)
                deps_all.append(f"{pkg.strip()}:{ver.strip()}")
            else:
                log.warning(f"Skipping unpinned requirement: {line}")

    utils.create_dir(deps_dir)
    with open(deps_path, 'w') as f:
        json.dump(deps_all, f, indent=2)
    # All are treated as direct (no tree info from flat requirements)
    direct = [{"name": d.split(':')[0], "required_version": d.split(':')[1]}
              for d in deps_all]
    with open(direct_path, 'w') as f:
        json.dump(direct, f, indent=2)
    log.info(f"Loaded {len(deps_all)} dependencies from {req_path}")


def resolve_latest_version(name):
    """Query PyPI for the latest version of a package."""
    url = f"https://pypi.org/pypi/{name}/json"
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read())
        return data['info']['version']
    except (urllib.error.URLError, KeyError, json.JSONDecodeError) as e:
        print(f"Error: could not resolve latest version for '{name}' "
              f"from PyPI: {e}", file=sys.stderr)
        sys.exit(1)


def resolve_packages(args):
    """Resolve the list of package specs from args."""
    packages = []

    if args.input_file:
        packages.extend(load_packages_csv(args.input_file))
    if args.packages:
        packages.extend(args.packages)
    if args.source_dir:
        name, version = detect_source_project(args.source_dir)
        packages.append(f"{name}:{version}")

    if not packages:
        print("Error: no packages specified. Use positional args, "
              "-i FILE, or --source-dir.", file=sys.stderr)
        sys.exit(1)

    resolved = []
    for p in packages:
        if ':' not in p:
            version = resolve_latest_version(p)
            log.info(f"Resolved {p} -> {p}:{version} (latest on PyPI)")
            resolved.append(f"{p}:{version}")
        else:
            resolved.append(p)

    return resolved


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def _do_bridges_single(pkg_spec, git_root, always, jobs=1,
                       source_dir=None, install_dir=None,
                       wheel_only=False):
    """Run bridge detection for a single package."""
    from pyxray.pyxray_bridges import BridgeDetector

    name, version = pkg_spec.split(':', 1)
    inst = PackageInstaller(git_root, always, jobs=jobs,
                            wheel_only=wheel_only)

    log.info(f"=== Bridge detection: {name}:{version} ===")

    if source_dir:
        inst.install_from_source(source_dir, name, version)
    elif install_dir:
        inst.link_local(install_dir, name, version)
        inst.resolve_deps(name, version)

    sbs_obj = BridgeDetector(name, version, git_root, inst)
    sbs_obj.process()
    log.info(f"=== Bridges complete: {sbs_obj.sb_path} ===")


def cmd_bridges(args):
    """Find Python-to-native bridges for packages."""
    git_root = utils.find_git_root()
    packages = resolve_packages(args)

    log.info(f"Bridge detection for {len(packages)} package(s), "
             f"workers={args.jobs}")

    if args.jobs > 1 and len(packages) > 1:
        n_workers = min(len(packages), args.jobs)
        per_pkg_jobs = max(1, args.jobs // n_workers)
        log.info(f"Thread budget: {n_workers} workers x {per_pkg_jobs} "
                 f"build threads each (total <= {args.jobs})")
        with concurrent.futures.ProcessPoolExecutor(
                max_workers=n_workers) as executor:
            futures = {
                executor.submit(
                    _do_bridges_single, pkg, git_root, args.always,
                    per_pkg_jobs,
                    args.source_dir, args.install_dir,
                    args.wheel_only,
                ): pkg for pkg in packages
            }
            done = 0
            for future in concurrent.futures.as_completed(futures):
                pkg = futures[future]
                done += 1
                try:
                    future.result()
                    log.info(f"[{done}/{len(packages)}] {pkg} OK")
                except Exception as e:
                    log.error(f"[{done}/{len(packages)}] {pkg} FAILED: {e}")
    else:
        for i, pkg in enumerate(packages, 1):
            log.info(f"[{i}/{len(packages)}] Processing {pkg}")
            _do_bridges_single(
                pkg, git_root, args.always, args.jobs,
                args.source_dir, args.install_dir,
                args.wheel_only)


def _do_bridge_reach_single(pkg_spec, git_root, always, binary_always,
                            jobs=1, source_dir=None, install_dir=None,
                            wheel_only=False):
    """Run bridge reachability analysis for a single package."""
    from pyxray.bridge_reach import BridgeReachAnalyzer

    name, version = pkg_spec.split(':', 1)
    inst = PackageInstaller(git_root, always, jobs=jobs,
                            wheel_only=wheel_only)

    log.info(f"=== Bridge reachability: {name}:{version} ===")

    if source_dir:
        inst.install_from_source(source_dir, name, version)
    elif install_dir:
        inst.link_local(install_dir, name, version)

    analyzer = BridgeReachAnalyzer(
        name, version, git_root, inst, binary_always, jobs=jobs)
    analyzer.process()
    log.info(f"=== Bridge reachability complete: {analyzer.output_path} ===")


def cmd_bridge_reach(args):
    """Compute native reachability from all bridges."""
    git_root = utils.find_git_root()
    packages = resolve_packages(args)

    log.info(f"Bridge reachability for {len(packages)} package(s), "
             f"jobs={args.jobs}")

    # Packages are processed sequentially to avoid races on the shared
    # binary CG cache (common transitive deps).  -j threads are used
    # for binary CG generation within each package.
    for i, pkg in enumerate(packages, 1):
        log.info(f"[{i}/{len(packages)}] Processing {pkg}")
        _do_bridge_reach_single(
            pkg, git_root, args.always, args.binary_always,
            jobs=args.jobs,
            source_dir=args.source_dir, install_dir=args.install_dir,
            wheel_only=args.wheel_only)


def _do_xlcg_single(pkg_spec, git_root, always, binary_always, jobs=1,
                     source_dir=None, install_dir=None,
                     wheel_only=False, requirements=None):
    """Run full XLCG pipeline for a single package."""
    from pyxray.resolve_deps import DependencyResolver
    from pyxray.produce_partial_cg import PartialCallgraphGenerator
    from pyxray.pypi_unistitch import UnifiedStitcher
    from pyxray.reachability import ReachabilityAnalyzer

    name, version = pkg_spec.split(':', 1)
    inst = PackageInstaller(git_root, always, jobs=jobs,
                            wheel_only=wheel_only)

    log.info(f"=== XLCG pipeline: {name}:{version} ===")

    # Stage 1: Dependency resolution
    with utils.StageTimer(f"[1/5] Resolving dependencies for {name}:{version}"):
        if source_dir:
            inst.install_from_source(source_dir, name, version)
            if requirements:
                # Use provided requirements file instead of pipdeptree
                _save_deps_from_requirements(
                    requirements, name, version, git_root, inst)
            else:
                inst.resolve_deps(name, version)
        elif install_dir:
            inst.link_local(install_dir, name, version)
            inst.resolve_deps(name, version)
        else:
            DependencyResolver(pkg_spec, git_root, inst).process()

    snip = utils.namesnip(name, version)
    deps_path = os.path.join(
        git_root, 'data', 'dependencies', snip, 'deps.json')
    if not os.path.exists(deps_path):
        raise PyXrayError(f"Dependencies not found at {deps_path}")
    with open(deps_path) as f:
        deps = json.load(f)
    log.info(f"    {len(deps)} dependencies resolved")

    # Source-build early so fix_externals() can match FFI refs against
    # debug-built .so files (richer symbols than wheel .so).
    source_base = None
    if not wheel_only:
        inst.install_full_from_deps(name, version, deps)
        source_d = inst.source_dir(name, version)
        if os.path.isdir(source_d):
            source_base = source_d

    # Stage 2: Python call graphs (PyCG)
    with utils.StageTimer(f"[2/5] Generating Python call graphs ({1+len(deps)} packages)"):
        # Main package first (is_app=True, unbounded iteration)
        PartialCallgraphGenerator(
            pkg_spec, True, git_root, inst
        ).process(source_base_dir=source_base)

        # Dependencies in parallel (is_app=False, single-pass)
        def _do_pycg(dep):
            PartialCallgraphGenerator(
                dep, False, git_root, inst
            ).process(source_base_dir=source_base)

        if len(deps) > 1 and jobs > 1:
            pycg_workers = min(len(deps), jobs)
            log.info(f"    PyCG: {len(deps)} deps, {pycg_workers} workers")
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=pycg_workers) as executor:
                futures = {
                    executor.submit(_do_pycg, dep): dep
                    for dep in deps
                }
                for i, future in enumerate(
                        concurrent.futures.as_completed(futures), 1):
                    dep = futures[future]
                    try:
                        future.result()
                        log.info(f"    PyCG [{i}/{len(deps)}] {dep}")
                    except Exception as e:
                        log.error(f"    PyCG failed for {dep}: {e}")
                        raise
        else:
            for i, dep in enumerate(deps, 1):
                log.info(f"    PyCG [{i}/{len(deps)}] {dep}")
                _do_pycg(dep)

    # Stage 3: Unified stitching (bridges + augment + Ghidra binary CG + unify)
    with utils.StageTimer(f"[3/5] Stitching + binary CG ({name}:{version})"):
        stitcher = UnifiedStitcher(
            pkg_spec, git_root, inst, binary_always)
        stitcher.process()

    # Stage 4: Reachability analysis
    with utils.StageTimer(f"[4/5] Reachability analysis"):
        ReachabilityAnalyzer(
            git_root, always, target_package=pkg_spec).process()

    # Stage 5: Done
    log.info(f"[5/5] XLCG complete")
    log.info(f"    Unified CG: {stitcher.unified_cg_path}")
    reached_path = os.path.join(
        git_root, 'data', 'reached_cg', 'pypi', snip, 'reached.json')
    if os.path.exists(reached_path):
        log.info(f"    Reached CG: {reached_path}")


def cmd_xlcg(args):
    """Compute the cross-language call graph for packages."""
    git_root = utils.find_git_root()
    packages = resolve_packages(args)

    log.info(f"XLCG pipeline for {len(packages)} package(s), "
             f"workers={args.jobs}")

    if args.jobs > 1 and len(packages) > 1:
        n_workers = min(len(packages), args.jobs)
        per_pkg_jobs = max(1, args.jobs // n_workers)
        log.info(f"Thread budget: {n_workers} workers x {per_pkg_jobs} "
                 f"build threads each (total <= {args.jobs})")
        with concurrent.futures.ProcessPoolExecutor(
                max_workers=n_workers) as executor:
            futures = {
                executor.submit(
                    _do_xlcg_single, pkg, git_root, args.always,
                    args.binary_always, per_pkg_jobs,
                    args.source_dir, args.install_dir,
                    args.wheel_only,
                    getattr(args, 'requirements', None),
                ): pkg for pkg in packages
            }
            done = 0
            for future in concurrent.futures.as_completed(futures):
                pkg = futures[future]
                done += 1
                try:
                    future.result()
                    log.info(f"[{done}/{len(packages)}] {pkg} OK")
                except Exception as e:
                    log.error(f"[{done}/{len(packages)}] {pkg} FAILED: {e}")
    else:
        for i, pkg in enumerate(packages, 1):
            log.info(f"[{i}/{len(packages)}] Processing {pkg}")
            _do_xlcg_single(
                pkg, git_root, args.always, args.binary_always,
                args.jobs,
                args.source_dir, args.install_dir,
                args.wheel_only,
                getattr(args, 'requirements', None))


def cmd_bloat(args):
    """Calculate dependency bloat for packages."""
    git_root = utils.find_git_root()
    packages = resolve_packages(args)

    for pkg_spec in packages:
        name, version = pkg_spec.split(':', 1)
        inst = PackageInstaller(git_root, args.always, jobs=args.jobs)
        snip = utils.namesnip(name, version)

        install_dir = inst.full_dir(name, version)
        unified_path = os.path.join(
            git_root, 'data', 'unified_cg', 'pypi', snip, 'unified.json')
        reached_path = os.path.join(
            git_root, 'data', 'reached_cg', 'pypi', snip, 'reached.json')

        for path, label in [
            (unified_path, 'Unified CG'),
            (reached_path, 'Reached CG'),
            (install_dir, 'Install directory'),
        ]:
            if not os.path.exists(path):
                raise PyXrayError(
                    f"{label} not found at {path}. "
                    f"Run 'pyxray xlcg {pkg_spec}' first.")

        bloat_dir = os.path.join(git_root, 'data', 'bloat', snip)
        utils.create_dir(bloat_dir)

        # Step 1: Extract dependency structure
        deps_json_path = os.path.join(bloat_dir, 'dependencies.json')
        raw_deps_path = os.path.join(bloat_dir, 'raw_deps.txt')

        utils.run_cmd_checked([
            sys.executable, '-m', 'pyxray.python_dependencies',
            '-d', install_dir,
            '-o', deps_json_path,
            '-t', pkg_spec,
            '--raw', raw_deps_path,
        ])

        # Step 2: Calculate bloat metrics
        bloat_path = os.path.join(bloat_dir, 'bloat.json')
        missing_log_path = os.path.join(bloat_dir, 'missing_packages.log')

        utils.run_cmd_checked([
            sys.executable, '-m', 'pyxray.bloat',
            '-d', deps_json_path,
            '-r', reached_path,
            '-u', unified_path,
            '-i', install_dir,
            '-o', bloat_path,
            '-t', pkg_spec,
            '-l', missing_log_path,
        ])

        print(f"Bloat: {bloat_path}")

        if args.table:
            from pyxray.bloat import format_bloat_table
            format_bloat_table(bloat_path)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog='pyxray',
        description='PyXray: Cross-Language Call Graph Construction Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  pyxray bridges numpy:1.26.4
  pyxray bridges pillow            # latest version from PyPI
  pyxray bridge-reach numpy:1.26.4
  pyxray xlcg cryptography:42.0.0
  pyxray xlcg -i packages.csv -j 4
  pyxray xlcg --source-dir /path/to/myproject
  pyxray xlcg --install-dir /opt/mypackage mypackage:1.0.0
  pyxray bloat numpy:1.26.4
""",
    )
    parser.add_argument(
        '--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument(
        '--log', default='info',
        help='Logging level (debug, info, warning, error)')
    parser.add_argument(
        '-v', '--verbose', action='store_true',
        help='Stream subprocess output in real time')

    subparsers = parser.add_subparsers(dest='command')
    subparsers.required = True

    def add_common_args(p, with_binary=False):
        p.add_argument(
            'packages', nargs='*', default=[],
            help='Package(s) as name:version (e.g. numpy:1.26.4) or just '
                 'name (e.g. pillow) to use the latest PyPI version')
        p.add_argument(
            '-i', '--input-file', metavar='FILE',
            help='CSV file with name:version entries (one per line)')
        p.add_argument(
            '--source-dir', metavar='DIR',
            help='Source project directory (auto-detect & install)')
        p.add_argument(
            '--install-dir', metavar='DIR',
            help='Pre-installed site-packages directory')
        p.add_argument(
            '--requirements', metavar='FILE',
            help='Requirements file (name:version per line) for '
                 '--source-dir deps')
        p.add_argument(
            '-j', '--jobs', type=int, default=1,
            help='Number of parallel workers (default: 1)')
        p.add_argument(
            '-A', '--always', action='store_true',
            help='Force regeneration of all artifacts')
        p.add_argument(
            '-W', '--wheel-only', action='store_true',
            help='Use pre-built wheels instead of source builds (faster, '
                 'but Ghidra will extract fewer symbols from stripped binaries)')
        if with_binary:
            p.add_argument(
                '-B', '--binary-always', action='store_true',
                help='Force regeneration of binary call graphs (Ghidra)')

    p = subparsers.add_parser(
        'bridges',
        help='Find Python-to-native bridges of the given package itself '
             '(dependencies excluded)')
    add_common_args(p)

    p = subparsers.add_parser(
        'bridge-reach',
        help='Compute native functions reachable from ANY bridge '
             '(baseline for CVE reachability)')
    add_common_args(p, with_binary=True)

    p = subparsers.add_parser(
        'xlcg', help='Compute cross-language call graph (XLCG)')
    add_common_args(p, with_binary=True)

    p = subparsers.add_parser(
        'bloat', help='Calculate dependency bloat (requires prior xlcg)')
    add_common_args(p)
    p.add_argument(
        '-T', '--table', action='store_true',
        help='Print ASCII bloat summary table after computation')

    args = parser.parse_args()

    utils.setup_logging(args.log)
    if args.verbose:
        utils.verbose = True

    handlers = {
        'bridges': cmd_bridges,
        'bridge-reach': cmd_bridge_reach,
        'xlcg': cmd_xlcg,
        'bloat': cmd_bloat,
    }

    try:
        handlers[args.command](args)
    except Exception as e:
        if isinstance(e, SystemExit):
            raise
        log.error(str(e))
        sys.exit(1)


if __name__ == '__main__':
    main()
