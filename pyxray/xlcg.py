import os
import sys
import json
import logging
from pathlib import Path
import shutil
import multiprocessing
import concurrent.futures
import tempfile
import re
import subprocess

from pyxray import utils

from pyxray import paths

from pyxray import ghidra
from pyxray import find_candidates
from pyxray import analyze_candidates
from pyxray import unify
from pyxray.utils import PyXrayError, normalize_name, namesnip
from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)

#: How `find_bridges` computes a package's leaf bridges (`--bridges-from`):
#: 'bridges' resolves the package's PyCG names against its bridges (the
#: module walk, data/bridges/); 'leaf-bridges' is the candidate-driven path
#: (find_candidates + analyze_candidates, gdb).
BRIDGES_FROM = ('bridges', 'leaf-bridges')
DEFAULT_BRIDGES_FROM = 'bridges'
# what the `bridges_from` key of a leaf-bridges file was called before
_MADE_BY_ALIASES = {'resolver': 'bridges', 'candidates': 'leaf-bridges'}



class XlcgPipeline:
    def __init__(self, package, git_root, installer, binary_always=False,
                 bridges_from=DEFAULT_BRIDGES_FROM, static_scan=True,
                 gc_heap=True):
        self.package = package
        self.binary_always = binary_always
        if bridges_from not in BRIDGES_FROM:
            raise PyXrayError(f"unknown bridge source {bridges_from!r}; "
                              f"expected one of {', '.join(BRIDGES_FROM)}")
        self.bridges_from = bridges_from
        # Each package's bridges also carry what the static scan of its
        # binaries found (bridges.BridgeDetector), and the resolver
        # matches against those rows too; --no-static-scan turns both off
        self.static_scan = static_scan
        # Likewise the GC heap scan of the walk and the rows only it found
        self.gc_heap = gc_heap
        if (not static_scan or not gc_heap) and bridges_from != 'bridges':
            log.warning("--no-static-scan and --no-gc-heap have no effect "
                        f"with --bridges-from {bridges_from}: only the "
                        "resolver reads the package's bridges table")
        self.name = package.split(':')[0]
        self.version = package.split(':')[1]
        self.git_root = git_root
        self.installer = installer

        self.n2cgpath = None
        # Everything this run produces lives in one directory; the caches it
        # reads (install trees, binary call graphs) are shared and keyed by
        # content. See paths.run_dir / paths.binary_cg_path.
        self.run_dir = installer.run_dir(self.name, self.version)
        self.analysis_tree = installer.analysis_tree(self.name, self.version)

        self.deps_dir = os.path.join(self.run_dir, 'dependencies')
        self.deps_path = os.path.join(self.deps_dir, 'deps.json')
        self.deps = []

        self.partial_cg_root = os.path.join(git_root, 'data/partial_callgraphs')

        # Leaf bridges: one file per package, all inside this run. (A
        # package's bridges, which they are resolved against, are shared
        # between runs: paths.package_bridges_path.)
        self.leaf_bridges_root = os.path.join(self.run_dir, 'leaf_bridges')

        self.augstitched_cg_dir = os.path.join(self.run_dir, 'augstitched_cg')
        self.augstitched_cg_path = os.path.join(
            self.augstitched_cg_dir, 'augstitched.json')
        self.stitching_stats_path = os.path.join(
            self.augstitched_cg_dir, 'stats.json')

        # The cross-language call graph of this run: runs/<snip>/<label>/xlcg/xlcg.json
        # (was unified_cg/unified.json; paths.xlcg_path reads either).
        self.unified_cg_dir = os.path.join(self.run_dir, 'xlcg')
        self.unified_cg_path = os.path.join(self.unified_cg_dir, 'xlcg.json')

        self.lib2bcg = {}
        self.pkg2pcg = {}
        self.pkg2pcg_path = os.path.join(self.run_dir, 'pkg2pcg.json')
        self.tl2pkg = {}
        self.tl2pkg_path = os.path.join(self.run_dir, 'tl2pkg.json')
        self.first_comp2pkg = {}
        self.first_comp2pkg_path = os.path.join(
            self.run_dir, 'first_comp2pkg.json')

        self.libs = set()
        self.lib2pkg = {}
        self.lib2deployed = {}
        self.lib2symsrc = {}
        self.lib2symsfallback = {}
        self.all_libs = None


        self.system_deps = []
        self.lib2systemdeps = {}

        utils.create_dir(self.run_dir)

    def load_dependencies(self):
        log.info(f"Loading dependencies of {self.package} from {self.deps_path}")
        with open(self.deps_path, 'r') as infile:
            self.deps = json.loads(infile.read())

    def find_toplevels(self):
        log.info(f"Finding top_level import names for {self.package}")
        if os.path.exists(self.tl2pkg_path) \
           and os.path.exists(self.first_comp2pkg_path):
            with open(self.tl2pkg_path, 'r') as infile:
                self.tl2pkg = json.loads(infile.read())
            with open(self.first_comp2pkg_path, 'r') as infile:
                self.first_comp2pkg = json.loads(infile.read())
            log.info('Loaded cached tl2pkg and first_comp2pkg')
            return

        self.tl2pkg, self.first_comp2pkg = self.installer.build_tl2pkg(
            self.name, self.version, self.deps
        )

    def save_toplevels(self):
        if not os.path.exists(self.tl2pkg_path):
            with open(self.tl2pkg_path, 'w') as outfile:
                outfile.write(json.dumps(self.tl2pkg, indent=2))
            log.info(f"Saved tl2pkg to {self.tl2pkg_path}")

        if not os.path.exists(self.first_comp2pkg_path):
            with open(self.first_comp2pkg_path, 'w') as outfile:
                outfile.write(json.dumps(self.first_comp2pkg, indent=2))
            log.info(f"Saved first_comp2pkg to {self.first_comp2pkg_path}")

    def install_packages(self):
        """Source-build pkg + all deps (--no-binary) into source_dir.

        This is separate from full_dir (wheels) used for dep resolution,
        stitching, and lib discovery.  Source-built .so files have debug
        symbols that improve GDB bridge analysis accuracy.
        Skipped when --wheel-only is set.
        """
        log.info(f"Installing packages with --no-binary (source builds) "
                 f"for {self.package}")
        log.info(f"    Strategy: --no-deps --no-binary per package "
                 f"-> source-built .so files for GDB bridge analysis")
        self.installer.install_full_from_deps(
            self.name, self.version, self.deps)

    def install_wheel_packages(self):
        """Install deps as binary wheels into wheel_dir."""
        log.info(f"Installing binary wheels for {self.package}")
        log.info(f"    Strategy: standard pip install -> binary wheels "
                 f"with vendored libs (e.g. libssl in cryptography) for "
                 f"ldd analysis and Ghidra binary CG")
        self.installer.install_wheel_deps(
            self.name, self.version, self.deps)

    def find_partial_cgs(self):
        log.info(f"Finding partial cgs for {self.package} and deps")

        all_packages = [self.package] + self.deps
        for dep in all_packages:
            log.info(f"Finding partial CG of dep {dep}")
            pkg, version = utils.pkg_name_to_tuple(dep)
            snip = namesnip(pkg, version)
            partial_cg_path = os.path.join(
                self.partial_cg_root, snip, 'cg.json')
            if not os.path.exists(partial_cg_path):
                raise PyXrayError(
                    f"CG path {partial_cg_path} does not exist for {dep}")
            self.pkg2pcg[dep] = partial_cg_path

        with open(self.pkg2pcg_path, 'w') as outfile:
            outfile.write(json.dumps(self.pkg2pcg, indent=2))

    def do_find_candidates_single(self, partial_cg_path, output_file,
                                  only_external=False):
        p = multiprocessing.Process(
            target=find_candidates.parse_fasten,
            args=(partial_cg_path, only_external, output_file))
        p.start()
        p.join()

    def do_analyze_candidates_single(self, candidates_path, sysdir_path,
                                     output_file, pkg):
        cmd = [
            sys.executable, '-m', 'pyxray.analyze_candidates',
            '-i', candidates_path,
            '-s', sysdir_path,
            '-o', output_file,
            '-p', pkg
        ]
        if getattr(self.installer, 'app_dir', None):
            cmd += ['-x', self.installer.app_dir]
        ret, out, err = utils.run_cmd(cmd)
        log.info(out)
        log.info(err)
        if ret != 0:
            raise PyXrayError(
                f"analyze_candidates failed for {pkg} (exit {ret}): {err[:300]}")

    def do_resolve_bridges_single(self, partial_cg_path, sysdir_path,
                                  output_file, pkg, bridges_file):
        """resolve_bridges in its own interpreter: it imports the package,
        and one package's imports must not decide another's."""
        cmd = [
            sys.executable, '-m', 'pyxray.resolve_bridges',
            '-i', partial_cg_path,
            '-s', sysdir_path,
            '-o', output_file,
            '-p', pkg,
            '-b', bridges_file,
        ]
        if not self.static_scan:
            cmd.append('--no-static-scan')
        if not self.gc_heap:
            cmd.append('--no-gc-heap')
        if getattr(self.installer, 'app_dir', None):
            cmd += ['-x', self.installer.app_dir]
        ret, out, err = utils.run_cmd(cmd)
        log.info(out)
        log.info(err)
        if ret != 0:
            raise PyXrayError(
                f"resolve_bridges failed for {pkg} (exit {ret}): {err[:300]}")

    def _leaf_bridges_current(self, path):
        """An existing leaf-bridges file this run may reuse: made the way
        this run makes them."""
        if not os.path.exists(path) or self.installer.always:
            return False
        try:
            with open(path) as f:
                made = json.load(f)
        except (OSError, ValueError):
            return False
        made_by = made.get('bridges_from', 'leaf-bridges')
        if _MADE_BY_ALIASES.get(made_by, made_by) != self.bridges_from:
            return False
        if self.bridges_from == 'bridges' \
                and bool(made.get('static_scan')) != self.static_scan:
            # resolved against a table with, or without, the static rows
            return False
        if self.bridges_from == 'bridges' \
                and bool(made.get('gc_heap')) != self.gc_heap:
            # or with, or without, the rows only the GC heap scan found
            return False
        return True

    def _bridge_tree(self):
        """Bridge detection reads the run's analysis tree — the same
        binaries Ghidra disassembles — so a bridge's symbol always exists in
        the binary call graph it points into. Analysing debug builds here
        while Ghidra reads deployed ones silently loses every bridge whose
        symbol names differ between the two (Rust crate hashes, Cython
        statics)."""
        source_d = self.analysis_tree
        if not os.path.isdir(source_d):
            source_d = self.installer.full_dir(self.name, self.version)
            log.info(f"No analysis tree; using install dir at {source_d} "
                     f"for bridge detection")
        return source_d

    @staticmethod
    def bridges_match_tree(bridges_file, tree):
        """True when every library a package's bridges were read from is
        byte-identical in `tree`: names and addresses mean something only for
        the file they came from."""
        try:
            with open(bridges_file) as f:
                shas = json.load(f).get('lib_shas', {}) or {}
        except (OSError, ValueError):
            return False
        for lib, sha in shas.items():
            rel = paths.strip_pkg_label(lib)
            try:
                if utils.sha256_file(os.path.join(tree, rel)) != sha:
                    return False
            except OSError:
                return False
        return True

    def package_bridges(self, dep, tree):
        """The package's bridges file, valid for `tree`: reused when its
        `lib_shas` match the files there, else the module walk is run on the
        tree the way `pyxray bridges` runs it, and written to the package's
        bridges path."""
        from pyxray.bridges import BridgeDetector, made_with_gc_heap
        pkg, ver = utils.pkg_name_to_tuple(dep)
        new = paths.package_bridges_path(self.git_root, pkg, ver)
        path = paths.existing_or_legacy(
            new, paths.legacy_package_bridges_path(self.git_root, pkg, ver),
            f"bridges of {pkg}:{ver}")
        if os.path.exists(path) and not self.installer.always:
            if not self.bridges_match_tree(path, tree):
                log.info(f"Bridges of {pkg}:{ver} at {path} were read from "
                         f"other binaries than the analysis tree's — "
                         f"walking again")
            elif self.gc_heap and not made_with_gc_heap(path):
                log.info(f"Bridges of {pkg}:{ver} at {path} were made "
                         f"without the GC heap scan — walking again")
            else:
                log.info(f"Bridges of {pkg}:{ver} at {path} match the "
                         f"analysis tree — reusing")
                if self.static_scan:
                    # a file the walk wrote with --no-static-scan: the scan
                    # reads the same binaries, so it is added, not re-walked
                    BridgeDetector(pkg, ver, self.git_root, self.installer,
                                   analysis_tree=tree,
                                   static_scan=True).ensure_static_scan()
                return path
        try:
            BridgeDetector(pkg, ver, self.git_root, self.installer,
                           analysis_tree=tree,
                           static_scan=self.static_scan,
                           gc_heap=self.gc_heap).process(
                               force=True, install=False)
        except PyXrayError as e:
            # identity, PyInit and dlopen still resolve without the table;
            # only method chains need it, and the leaf-bridges file says so
            log.warning(f"No bridges for {pkg}:{ver}: {e}")
        return new

    def find_bridges(self):
        log.info(f"Leaf bridges of {self.package} and its deps "
                 f"(--bridges-from {self.bridges_from})")
        source_d = self._bridge_tree()
        for dep in [self.package] + list(self.deps):
            pkg, ver = utils.pkg_name_to_tuple(dep)
            leaf_dir = self.package_leaf_bridges_dir(dep)
            leaf_path = self.package_leaf_bridges_path(dep)
            if self._leaf_bridges_current(leaf_path):
                log.info(f"Leaf bridges file {leaf_path} exists — skipping")
                continue
            leaf_path = paths.leaf_bridges_path(self.run_dir, pkg, ver)
            utils.create_dir(leaf_dir)
            if self.bridges_from == 'bridges':
                bridges_file = self.package_bridges(dep, source_d)
                log.info(f"Resolving {pkg}:{ver}'s call graph against its "
                         f"bridges {bridges_file}")
                self.do_resolve_bridges_single(
                    self.pkg2pcg[dep], source_d, leaf_path, pkg, bridges_file)
            else:
                candidates_path = os.path.join(leaf_dir, 'candidates.json')
                if not (os.path.exists(candidates_path)
                        and not self.installer.always):
                    self.do_find_candidates_single(
                        self.pkg2pcg[dep], candidates_path,
                        only_external=False)
                    log.info(f"Candidates written to {candidates_path}")
                else:
                    log.info(f"Candidates file {candidates_path} exists — "
                             f"skipping")
                log.info(f"Analyzing candidates for {pkg}:{ver}")
                self.do_analyze_candidates_single(
                    candidates_path, source_d, leaf_path, pkg)
            log.info(f"Leaf bridges written to {leaf_path}")

    def package_leaf_bridges_dir(self, pkg_spec):
        """Where this run keeps one package's leaf bridges."""
        pkg, ver = utils.pkg_name_to_tuple(pkg_spec)
        return os.path.join(self.leaf_bridges_root, namesnip(pkg, ver))

    def package_leaf_bridges_path(self, pkg_spec):
        """One package's leaf-bridges file of this run, or the file a run
        made before the rename (`bridges/<snip>/bridges.json`) when only that
        exists."""
        pkg, ver = utils.pkg_name_to_tuple(pkg_spec)
        return paths.existing_or_legacy(
            paths.leaf_bridges_path(self.run_dir, pkg, ver),
            paths.legacy_leaf_bridges_path(self.run_dir, pkg, ver),
            f"leaf bridges of {pkg}:{ver}")

    def stitch_python_cgs(self):
        """Stitch every package's PyCG graph into one, each leaf bridge
        attached to the namespace it was resolved from.

        The stitcher reads the partial call graphs as PyCG wrote them and the
        leaf-bridges files as `find_bridges` wrote them; nothing is copied or
        rewritten in between. It runs in its own interpreter because it
        imports the packages to bind external names."""
        if os.path.exists(self.augstitched_cg_path) \
           and not self.installer.always:
            log.info(f"Augstitched CG exists at {self.augstitched_cg_path} "
                     f"— skipping")
            return
        log.info(f"Stitching Python callgraphs for {self.package}")
        utils.create_dir(self.augstitched_cg_dir)

        cgs = [self.pkg2pcg[dep] for dep in [self.package] + list(self.deps)]
        leaf = []
        for dep in [self.package] + list(self.deps):
            path = self.package_leaf_bridges_path(dep)
            if os.path.exists(path):
                # namespaces are only unique within one package's graph
                leaf += ['-b', f"{dep}={path}"]
            else:
                log.warning(f"No leaf bridges for {dep} at {path}: its "
                            f"graph is stitched without bridges")

        full_d = self.installer.full_dir(self.name, self.version)
        cmd = [
            sys.executable, '-m', 'pyxray.stitch',
            '-o', self.augstitched_cg_path,
            '-t', self.tl2pkg_path,
            '-s', full_d,
            '-f', self.stitching_stats_path,
        ] + leaf + cgs

        log.info(cmd)
        utils.run_cmd_checked(cmd)
        log.info(f"Saved augstitched callgraph to {self.augstitched_cg_path}")

    def _bincg_with_retry(self, lib, binary_path, retries=1):
        """Ghidra occasionally fails on startup when many instances race
        to initialise their shared cache; one retry separates that from a
        genuine analysis failure."""
        for attempt in range(retries + 1):
            try:
                return self.do_bincg_single(lib, binary_path)
            except PyXrayError as e:
                if attempt >= retries:
                    raise
                log.warning(f"Binary CG for {lib} failed (attempt "
                            f"{attempt + 1}); retrying: {str(e)[:120]}")

    def do_bincg_single(self, lib, binary_path):
        log.info(f"Generating bincg for library: {lib}")

        output_path = self.lib2bcg.get(lib)
        if output_path is None:
            raise PyXrayError(f"No output path for lib {lib}")

        if os.path.exists(output_path) and not self.binary_always:
            ghidra.add_fun_suffix(lib, output_path)
            pkg_name = self.lib2pkg.get(lib, "SYSTEM")
            log.info(f"Binary CG of {lib} ({pkg_name}) exists — skipping")
            return

        # Ghidra writes next to the cache entry and the finished graph is
        # moved into place: a run reading the cache never sees a partial file
        tmp_path = output_path + '.tmp'
        with tempfile.TemporaryDirectory() as temp_dir:
            cmd = [
                sys.executable, '-m', 'ghidra_callgraph',
                "-i", binary_path,
                "-o", tmp_path,
                "-d", temp_dir,
                "-n", lib,
            ]
            log.info(cmd)
            utils.run_cmd_checked(cmd, timeout=None)
        if not os.path.exists(tmp_path):
            raise PyXrayError(f"ghidra_callgraph wrote no graph for {lib}")
        os.replace(tmp_path, output_path)

        ghidra.add_fun_suffix(lib, output_path)
        log.info(f"Stored binary cg at: {output_path}")

    def find_all_libs(self):
        """Every shared library under the install dir (and the wheel dir),
        named by its path relative to that dir: the name the package sees.

        Walked with symlinks followed and named lexically. An install dir
        can be a symlink to the deployed site-packages, or a tree of
        symlinks into other installs (one entry per package); globbing
        does not descend into a symlinked directory, and naming a library
        by its resolved target made every such entry '../...', which no
        package owns, so it was never analysed."""
        full_d = self.installer.full_dir(self.name, self.version)
        wheel_d = self.installer.wheel_dir(self.name, self.version)

        def libs_under(base):
            found = []
            for dirpath, _dirs, files in os.walk(base, followlinks=True):
                for fn in files:
                    if fn.endswith('.so') or '.so.' in fn:
                        found.append(os.path.relpath(
                            os.path.join(dirpath, fn), base))
            return sorted(set(found))

        libs_dir = libs_under(full_d)
        libs_wheel_dir = libs_under(wheel_d) if os.path.exists(wheel_d) \
            else []

        self.all_libs = libs_dir.copy()
        for lib in libs_wheel_dir:
            if lib not in libs_dir:
                self.all_libs.append(lib)

        log.debug(f"Discovered {len(self.all_libs)} libraries")

    def find_system_deps(self):
        path_pattern = re.compile(r'(?:=>\s+)?(/[\S]+)')
        wheel_d = self.installer.wheel_dir(self.name, self.version)
        dir_wheel = Path(wheel_d).resolve()

        binaries_to_examine = []
        if dir_wheel.exists():
            for root, _, files in os.walk(dir_wheel):
                for file in files:
                    if '.so' in file:
                        binaries_to_examine.append(Path(root) / file)

        unique_deps = set()
        python_cmd_path = shutil.which('python3')
        if python_cmd_path:
            unique_deps.add(str(Path(python_cmd_path).resolve()))

        for binary_path in binaries_to_examine:
            try:
                ldd_output = subprocess.check_output(
                    ['ldd', str(binary_path)],
                    text=True,
                    stderr=subprocess.DEVNULL
                )
            except subprocess.CalledProcessError:
                continue

            current_bin_deps = []
            for line in ldd_output.splitlines():
                match = path_pattern.search(line)
                if match:
                    dep_path = Path(match.group(1)).resolve()
                    if not str(dep_path).startswith(str(dir_wheel)):
                        dep_str = str(dep_path)
                        unique_deps.add(dep_str)
                        current_bin_deps.append(dep_str)

            self.lib2systemdeps[str(binary_path)] = current_bin_deps

        self.system_deps = sorted(unique_deps)
        for d in self.system_deps:
            log.info(f"    system dep: {d}")
        self.save_system_deps(python_cmd_path)

    def save_system_deps(self, python_cmd_path=None):
        """Persist the ldd closure: which system libraries each analysed
        binary pulls in, and the interpreter that was analysed. Consumed by
        the scan manifest."""
        out_dir = os.path.join(self.run_dir, 'system_deps')
        utils.create_dir(out_dir)
        data = {
            'package': self.package,
            'python3': (str(Path(python_cmd_path).resolve())
                        if python_cmd_path else None),
            'system_deps': self.system_deps,
            'lib2systemdeps': self.lib2systemdeps,
        }
        path = os.path.join(out_dir, 'system_deps.json')
        with open(path, 'w') as f:
            json.dump(data, f, indent=2)
        log.info(f"System dependency closure saved to {path}")

    def prepare_unify(self):
        log.info(f"Preparing binary CG generation for {self.package}")

        full_d = self.installer.full_dir(self.name, self.version)
        wheel_d = self.installer.wheel_dir(self.name, self.version)
        tasks = []
        skipped = []

        for lib in self.all_libs:
            try:
                first_comp = lib.split('/')[0]
                if first_comp not in self.first_comp2pkg:
                    log.error(f"'{first_comp}' NOT FOUND in first_comp2pkg")
                    skipped.append(lib)
                    continue

                pkg_and_ver = self.first_comp2pkg[first_comp]
                self.lib2pkg[lib] = pkg_and_ver
                pkg, ver = utils.pkg_name_to_tuple(pkg_and_ver)

                deployed = os.path.join(full_d, lib)
                if not os.path.exists(deployed):
                    deployed = os.path.join(wheel_d, lib)
                self.lib2deployed[lib] = deployed

                # The analysis tree already decided what this run analyses.
                binary_path = os.path.join(self.analysis_tree, lib)
                if not os.path.exists(binary_path):
                    binary_path = deployed
                origin = ('from-source' if lib in self.lib2symsrc
                          else 'from-wheel')
                bcg_path = paths.binary_cg_path(
                    self.git_root, origin, pkg, ver, lib,
                    utils.sha256_file(binary_path)[:12])

                self.lib2bcg[lib] = bcg_path
                tasks.append((lib, binary_path))
            except Exception as e:
                log.error(f"Error processing library {lib}: {e}")
                continue

        for system_dep in self.system_deps:
            try:
                binary_path = system_dep
                lib = system_dep.split('/')[-1]

                bcg_path = paths.binary_cg_path(
                    self.git_root, 'from-system', None, None, lib,
                    utils.sha256_file(binary_path)[:12])

                self.lib2bcg[lib] = bcg_path
                tasks.append((lib, binary_path))
            except Exception as e:
                log.error(f"Error processing system dep {system_dep}: {e}")
                continue

        workers = self.installer.jobs or min(32, (os.cpu_count() or 1) * 2)
        pending = sum(1 for lib, _bp in tasks if self.binary_always
                      or not os.path.exists(self.lib2bcg[lib]))
        ghidra.warm_up(pending, workers)

        failures = []
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=workers) as executor:
            futures = {
                executor.submit(self._bincg_with_retry, lib, bin_path): lib
                for lib, bin_path in tasks
            }
            for future in concurrent.futures.as_completed(futures):
                lib = futures[future]
                try:
                    future.result()
                except Exception as e:
                    log.error(f"Binary CG failed for {lib}: {e}")
                    failures.append(lib)

        if failures:
            log.warning(f"{'='*60}")
            log.warning(f"  {len(failures)}/{len(tasks)} binary CG(s) failed "
                        f"Ghidra analysis:")
            for lib in failures[:10]:
                log.warning(f"    - {lib}")
            if len(failures) > 10:
                log.warning(f"    ... and {len(failures)-10} more")
            log.warning(f"  Unified CG will be incomplete for these libraries.")
            log.warning(f"{'='*60}")

        self.save_bincg_status(tasks, skipped, failures)

    def _system_stems(self):
        return {self.installer.lib_stem(p) for p in self.system_deps}

    def compose_analysis_tree(self):
        """Materialise the exact set of binaries this run analyses.

        A symlink farm mirroring the install dir: every entry points at the
        deployed file, except extension modules whose debug build passed
        debug_build_acceptable(), which point at that build. Bridge detection
        and Ghidra both read this tree, so a bridge's symbol always belongs to
        the binary that was disassembled.
        """
        tree = self.analysis_tree
        install_d = os.path.realpath(
            self.installer.full_dir(self.name, self.version))
        if os.path.islink(tree) or os.path.isfile(tree):
            os.remove(tree)
        elif os.path.isdir(tree):
            shutil.rmtree(tree)
        Path(tree).mkdir(parents=True, exist_ok=True)

        # Mirror the install dir one level down; deeper paths ride along on the
        # symlinked directories unless a substitution forces a real directory.
        for entry in sorted(os.listdir(install_d)):
            os.symlink(os.path.join(install_d, entry),
                       os.path.join(tree, entry))

        if not self.installer.syms_from_source:
            log.info(f"Analysis tree: {len(os.listdir(tree))} entries, all "
                     f"as deployed ({install_d})")
            return

        system_stems = self._system_stems()
        for lib in sorted(self.all_libs or []):
            first_comp = lib.split('/')[0]
            owner = self.first_comp2pkg.get(first_comp)
            if not owner:
                continue
            debug, why_not = self.installer.debug_binary_for(
                self.name, self.version, lib, owner=owner,
                system_stems=system_stems)
            if debug:
                self._graft(tree, install_d, lib, debug)
                self.lib2symsrc[lib] = debug
                log.info(f"Analysis tree: {lib} from its debug build")
            elif why_not:
                self.lib2symsfallback[lib] = why_not
                log.info(f"Analysis tree: {lib} as deployed ({why_not})")
        log.info(f"Analysis tree: {len(self.lib2symsrc)} of "
                 f"{len(self.all_libs or [])} libraries from debug builds")

    @staticmethod
    def _graft(tree, install_d, rel_path, target):
        """Replace one file inside the symlinked tree, turning the symlinked
        directories along its path into real directories first."""
        parts = rel_path.split('/')
        cur = tree
        for part in parts[:-1]:
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                real = os.path.realpath(cur)
                os.remove(cur)
                Path(cur).mkdir(parents=True, exist_ok=True)
                for entry in os.listdir(real):
                    os.symlink(os.path.join(real, entry),
                               os.path.join(cur, entry))
            elif not os.path.exists(cur):
                Path(cur).mkdir(parents=True, exist_ok=True)
        dst = os.path.join(tree, rel_path)
        if os.path.lexists(dst):
            os.remove(dst)
        os.symlink(target, dst)

    def save_bincg_status(self, tasks, skipped, failures):
        """Record which binaries were analysed, skipped or failed, so that
        absences in the unified graph are explicit (used by the scan manifest)."""
        out_dir = os.path.join(self.run_dir, 'bincg_status')
        utils.create_dir(out_dir)
        failed = set(failures)
        data = {
            'package': self.package,
            'analysed': [
                {'lib': lib,
                 'path': self.lib2deployed.get(lib, path),
                 'symbols_from': self.lib2symsrc.get(lib),
                 'syms_fallback_reason': self.lib2symsfallback.get(lib),
                 'package': self.lib2pkg.get(lib, 'system'),
                 'bincg': self.lib2bcg.get(lib)}
                for lib, path in tasks if lib not in failed],
            'skipped_unmapped': skipped,
            'failed': sorted(failed),
        }
        path = os.path.join(out_dir, 'bincg_status.json')
        with open(path, 'w') as f:
            json.dump(data, f, indent=2)
        log.info(f"Binary CG status saved to {path}")

    def do_unify(self):
        log.info(f"Unifying callgraphs for {self.package}")

        wheel_d = self.installer.wheel_dir(self.name, self.version)
        # A binary whose Ghidra analysis failed has no graph file (it is in
        # bincg_status.json's `failed`); the XLCG is built without it, as
        # ARCHITECTURE.md says, instead of the unifier dying on the open()
        bcg_paths = [p for p in self.lib2bcg.values() if os.path.exists(p)]
        missing = [lib for lib, p in self.lib2bcg.items() if not os.path.exists(p)]
        if missing:
            log.warning(f"{len(missing)} binary call graph(s) were not produced "
                        f"and are left out of the XLCG: {sorted(missing)}")
        log.info(f'bcg_paths = {bcg_paths}')

        log.info(f"lib2pkg has {len(self.lib2pkg)} entries")
        for lib, pkg in self.lib2pkg.items():
            log.debug(f"  lib2pkg: {lib} -> {pkg}")
        unifier = unify.Unifier(
            self.augstitched_cg_path, bcg_paths, wheel_d,
            lib2pkg=self.lib2pkg)
        unified_cg = unifier.unify()
        utils.create_dir(self.unified_cg_dir)
        with open(self.unified_cg_path, 'w') as outfile:
            outfile.write(json.dumps(unified_cg, indent=2))

        log.info(f"Wrote XLCG to {self.unified_cg_path}")

    def process(self):
        if os.path.exists(self.unified_cg_path) \
           and not self.installer.always:
            log.info(f'Unified CG for {self.package} already exists — skipping')
            return

        log.info(f"=== Unified stitching pipeline: {self.package} ===")
        log.info(f"    Leaf bridges: {self.leaf_bridges_root} ("
                 + ("the package's bridges, resolved by PyCG's names"
                    if self.bridges_from == 'bridges' else
                    "candidate-driven, gdb on PyCG's line-less names")
                 + ")")
        log.info(f"    Bridges (every bridge of a package, shared between "
                 f"runs): data/bridges/ (object layout, 'pyxray bridges')")

        with utils.StageTimer(f"[stitch 1/10] Load dependencies"):
            self.load_dependencies()
            log.info(f"    {len(self.deps)} dependencies")

        with utils.StageTimer(f"[stitch 2/10] Discover top-level modules"):
            self.find_toplevels()
            self.save_toplevels()
            log.debug(f"    tl2pkg: {self.tl2pkg}")

        with utils.StageTimer(f"[stitch 3/10] Source-build install (--no-binary)"):
            self.install_packages()

        with utils.StageTimer(f"[stitch 4/10] Wheel install (binary, for ldd/Ghidra)"):
            self.install_wheel_packages()

        with utils.StageTimer(f"[stitch 5/10] System dependency discovery (ldd)"):
            self.find_system_deps()
            self.find_all_libs()
            log.info(f"    {len(self.all_libs)} shared libraries found")

        with utils.StageTimer(f"[stitch 6/10] Compose analysis tree"):
            self.compose_analysis_tree()

        with utils.StageTimer(f"[stitch 7/10] Locate partial call graphs"):
            self.find_partial_cgs()

        with utils.StageTimer(f"[stitch 8/10] Leaf bridges "
                              f"(--bridges-from {self.bridges_from})"):
            # Run in separate process (the walk and gdb can crash)
            p = multiprocessing.Process(target=self.find_bridges, args=())
            p.start()
            p.join()
            if p.exitcode != 0:
                log.warning(f"Leaf-bridge subprocess exited with code "
                            f"{p.exitcode} — leaf bridges may be incomplete")

        with utils.StageTimer(f"[stitch 9/10] Stitch Python CGs"):
            self.stitch_python_cgs()

        with utils.StageTimer(f"[stitch 10/10] Binary CG (Ghidra) + unify"):
            self.prepare_unify()
            self.do_unify()


def do_single(pkg_spec, git_root, installer, binary_always=False):
    log.info(f"Processing: {pkg_spec}")
    XlcgPipeline(
        pkg_spec, git_root, installer, binary_always).process()
