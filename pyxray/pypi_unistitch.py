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
from pyxray import find_candidates
from pyxray import analyze_candidates
from pyxray import augment_partial_cg
from pyxray import unify_cg_all_binary
from pyxray.utils import PyXrayError, normalize_name, namesnip
from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)



class UnifiedStitcher:
    def __init__(self, package, git_root, installer, binary_always=False):
        self.package = package
        self.binary_always = binary_always
        self.name = package.split(':')[0]
        self.version = package.split(':')[1]
        self.git_root = git_root
        self.installer = installer

        self.n2cgpath = None
        self.namesnip = namesnip(self.name, self.version)

        self.deps_dir = os.path.join(
            git_root, 'data', 'dependencies', self.namesnip)
        self.deps_path = os.path.join(self.deps_dir, 'deps.json')
        self.deps = []

        self.partial_cg_root = os.path.join(git_root, 'data/partial_callgraphs')

        self.bridges_root = os.path.join(git_root, 'data/bridges')
        self.bridges_apps_root = os.path.join(git_root, 'data/bridges/pypi')

        self.augmented_cg_root = os.path.join(
            git_root, 'data/augmented_partial_cg/pypi')
        self.augmented_cg_dir = os.path.join(
            self.augmented_cg_root, self.namesnip)

        self.augstitched_cg_root = os.path.join(
            git_root, 'data/augstitched_cg/pypi')
        self.augstitched_cg_dir = os.path.join(
            self.augstitched_cg_root, self.namesnip)
        self.augstitched_cg_path = os.path.join(
            self.augstitched_cg_dir, 'augstitched.json')
        self.stitching_stats_path = os.path.join(
            self.augstitched_cg_dir, 'stats.json')

        self.unified_cg_root = os.path.join(git_root, 'data/unified_cg/pypi')
        self.unified_cg_dir = os.path.join(
            self.unified_cg_root, self.namesnip)
        self.unified_cg_path = os.path.join(
            self.unified_cg_dir, 'unified.json')

        self.bcg_root = os.path.join(git_root, 'data/binary_callgraphs')
        self.lib2bcg = {}
        self.pkg2pcg = {}
        self.pkg2pcg_path = os.path.join(
            self.bridges_apps_root, self.namesnip, 'pkg2pcg.json')
        self.tl2pkg = {}
        self.tl2pkg_path = os.path.join(
            self.bridges_apps_root, self.namesnip, 'tl2pkg.json')
        self.first_comp2pkg = {}
        self.first_comp2pkg_path = os.path.join(
            self.bridges_apps_root, self.namesnip, 'first_comp2pkg.json')
        self.pkg2aug = {}
        self.pkg2aug_path = os.path.join(
            self.bridges_apps_root, self.namesnip, 'pkg2aug.json')

        self.libs = set()
        self.lib2pkg = {}
        self.all_libs = None

        self.sbs_paths = set()

        self.system_deps = []
        self.lib2systemdeps = {}

        utils.create_dir(os.path.join(
            self.bridges_apps_root, self.namesnip))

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
        ret, out, err = utils.run_cmd(cmd)
        log.info(out)
        log.info(err)
        if ret != 0:
            raise PyXrayError(
                f"analyze_candidates failed for {pkg} (exit {ret}): {err[:300]}")

    def find_bridges(self):
        log.info(f"Generating bridges for {self.package} and its deps")
        bridges_dir = os.path.join(self.bridges_apps_root, self.namesnip)
        utils.create_dir(bridges_dir)
        candidates_path = os.path.join(bridges_dir, 'candidates.json')
        bridges_path = os.path.join(bridges_dir, 'bridges.json')

        # Use source_dir (debug-built .so) for GDB bridge analysis.
        # Fall back to full_dir (wheels) when --wheel-only or source
        # build was skipped.
        source_d = self.installer.source_dir(self.name, self.version)
        if not os.path.isdir(source_d):
            source_d = self.installer.full_dir(self.name, self.version)
            log.info(f"No source install found; using wheel install "
                     f"at {source_d} for bridge detection")

        if not (os.path.exists(candidates_path) and not self.installer.always):
            self.do_find_candidates_single(
                self.pkg2pcg[self.package], candidates_path,
                only_external=False)
            log.info(f"Candidates written to {candidates_path}")
        else:
            log.info(f"Candidates file {candidates_path} exists — skipping")

        if not (os.path.exists(bridges_path) and not self.installer.always):
            self.do_analyze_candidates_single(
                candidates_path, source_d, bridges_path, self.name)
            log.info(f"Bridges written to {bridges_path}")
        else:
            log.info(f"Bridges file {bridges_path} exists — skipping")

        for dep in self.deps:
            pkg, ver = utils.pkg_name_to_tuple(dep)
            log.info(f"Generating bridges for {pkg}:{ver}...")
            snip = namesnip(pkg, ver)
            bridges_dir = os.path.join(self.bridges_root, snip)
            candidates_path = os.path.join(bridges_dir, 'candidates.json')
            bridges_path = os.path.join(bridges_dir, 'bridges.json')
            utils.create_dir(bridges_dir)

            if not (os.path.exists(candidates_path)
                    and not self.installer.always):
                self.do_find_candidates_single(
                    self.pkg2pcg[dep], candidates_path, only_external=False)
                log.info(f"Candidates written to {candidates_path}")
            else:
                log.info(f"Candidates file {candidates_path} exists — skipping")

            if not (os.path.exists(bridges_path)
                    and not self.installer.always):
                log.info(f"Analyzing candidates for {pkg}:{ver}")
                self.do_analyze_candidates_single(
                    candidates_path, source_d, bridges_path, pkg)
                log.info(f"Bridges written to {bridges_path}")
            else:
                log.info(f"Bridges file {bridges_path} exists — skipping")

    def augment_partial_cg_single(self, bridges_path, current_package):
        augmentor = augment_partial_cg.Augmentor(
            self.tl2pkg_path, self.pkg2pcg_path, bridges_path,
            self.pkg2aug_path, current_package)
        augmentor.augment()

    def augment_partial_cgs(self):
        if os.path.exists(self.augstitched_cg_path) \
           and not self.installer.always:
            log.info(f"Augstitched CG exists at {self.augstitched_cg_path} "
                     f"— skipping")
            return
        log.info(f"Augmenting partial callgraphs for {self.namesnip}")
        all_packages = [self.package] + self.deps
        for dep in all_packages:
            pkg, ver = utils.pkg_name_to_tuple(dep)
            uuid = f"{normalize_name(pkg)}___{ver}"
            self.pkg2aug[dep] = os.path.join(
                self.augmented_cg_dir, uuid + '.json')

        utils.create_dir(self.augmented_cg_dir)

        for p in self.pkg2pcg:
            shutil.copyfile(self.pkg2pcg[p], self.pkg2aug[p])

        with open(self.pkg2aug_path, 'w') as outfile:
            outfile.write(json.dumps(self.pkg2aug, indent=2))

        bridges_dir = os.path.join(self.bridges_apps_root, self.namesnip)
        bridges_path = os.path.join(bridges_dir, 'bridges.json')

        self.augment_partial_cg_single(bridges_path, self.package)

        for dep in self.deps:
            pkg, ver = utils.pkg_name_to_tuple(dep)
            log.info(f"Augmenting bridges based on {pkg}:{ver}...")
            snip = namesnip(pkg, ver)
            bridges_dir = os.path.join(self.bridges_root, snip)
            bridges_path = os.path.join(bridges_dir, 'bridges.json')
            self.augment_partial_cg_single(bridges_path, dep)

        log.info(f"Done augmenting callgraphs for {self.package}")

    def stitch_augmented_cgs(self):
        log.info(f"Stitching augmented callgraphs for {self.package}")

        if os.path.exists(self.augstitched_cg_path) \
           and not self.installer.always:
            log.info(f"Augstitched CG exists at {self.augstitched_cg_path} "
                     f"— skipping")
            return

        utils.create_dir(self.augstitched_cg_dir)

        cgs = [os.path.join(self.augmented_cg_dir, f)
               for f in os.listdir(self.augmented_cg_dir)]

        full_d = self.installer.full_dir(self.name, self.version)
        cmd = [
            sys.executable, '-m', 'pyxray.stitch',
            '-o', self.augstitched_cg_path,
            '-t', self.tl2pkg_path,
            '-s', full_d,
            '-f', self.stitching_stats_path,
        ] + cgs

        log.info(cmd)
        utils.run_cmd_checked(cmd)
        log.info(f"Saved augstitched callgraph to {self.augstitched_cg_path}")

    def do_bincg_single(self, lib, binary_path):
        log.info(f"Generating bincg for library: {lib}")

        output_path = self.lib2bcg.get(lib)
        if output_path is None:
            raise PyXrayError(f"No output path for lib {lib}")

        if os.path.exists(output_path) and not self.binary_always:
            utils.bincg_add_fun_suffix(lib, output_path)
            pkg_name = self.lib2pkg.get(lib, "SYSTEM")
            log.info(f"Binary CG of {lib} ({pkg_name}) exists — skipping")
            return

        with tempfile.TemporaryDirectory() as temp_dir:
            cmd = [
                sys.executable, '-m', 'ghidra_callgraph',
                "-i", binary_path,
                "-o", output_path,
                "-d", temp_dir,
                "-n", lib,
            ]
            log.info(cmd)
            utils.run_cmd_checked(cmd, timeout=None)

        utils.bincg_add_fun_suffix(lib, output_path)
        log.info(f"Stored binary cg at: {output_path}")

    def find_all_libs(self):
        full_d = self.installer.full_dir(self.name, self.version)
        wheel_d = self.installer.wheel_dir(self.name, self.version)

        root = Path(full_d)
        all_libs_absolute = [
            p.resolve().as_posix().strip() for p in root.glob("**/*")
            if p.suffix == ".so" or ".so." in p.name]
        libs_dir = [os.path.relpath(p, start=full_d)
                    for p in all_libs_absolute]

        libs_wheel_dir = []
        if os.path.exists(wheel_d):
            root_wheel = Path(wheel_d)
            all_libs_wheel_absolute = [
                p.resolve().as_posix().strip()
                for p in root_wheel.glob("**/*")
                if p.suffix == ".so" or ".so." in p.name]
            libs_wheel_dir = [os.path.relpath(p, start=wheel_d)
                              for p in all_libs_wheel_absolute]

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

        self.system_deps = list(unique_deps)
        for d in self.system_deps:
            print(d)

    def prepare_unify(self):
        log.info(f"Preparing binary CG generation for {self.package}")

        full_d = self.installer.full_dir(self.name, self.version)
        wheel_d = self.installer.wheel_dir(self.name, self.version)
        tasks = []

        for lib in self.all_libs:
            try:
                first_comp = lib.split('/')[0]
                if first_comp not in self.first_comp2pkg:
                    log.error(f"'{first_comp}' NOT FOUND in first_comp2pkg")
                    continue

                pkg_and_ver = self.first_comp2pkg[first_comp]
                self.lib2pkg[lib] = pkg_and_ver
                pkg, ver = utils.pkg_name_to_tuple(pkg_and_ver)

                binary_path = os.path.join(full_d, lib)
                if not os.path.exists(binary_path):
                    binary_path = os.path.join(wheel_d, lib)

                snip = namesnip(pkg, ver)
                bcg_dir = os.path.join(self.bcg_root, snip)
                bcg_path = os.path.join(bcg_dir, lib + '.json')

                self.lib2bcg[lib] = bcg_path
                tasks.append((lib, binary_path))
            except Exception as e:
                log.error(f"Error processing library {lib}: {e}")
                continue

        for system_dep in self.system_deps:
            try:
                binary_path = system_dep
                lib = system_dep.split('/')[-1]

                bcg_dir = os.path.join(self.bcg_root, 'SYSTEM')
                bcg_path = os.path.join(bcg_dir, lib + '.json')

                self.lib2bcg[lib] = bcg_path
                tasks.append((lib, binary_path))
            except Exception as e:
                log.error(f"Error processing system dep {system_dep}: {e}")
                continue

        workers = self.installer.jobs or min(32, (os.cpu_count() or 1) * 2)

        failures = []
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=workers) as executor:
            futures = {
                executor.submit(self.do_bincg_single, lib, bin_path): lib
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

    def do_unify(self):
        log.info(f"Unifying callgraphs for {self.package}")

        wheel_d = self.installer.wheel_dir(self.name, self.version)
        bcg_paths = self.lib2bcg.values()
        log.info(f'bcg_paths = {bcg_paths}')

        log.info(f"lib2pkg has {len(self.lib2pkg)} entries")
        for lib, pkg in self.lib2pkg.items():
            log.debug(f"  lib2pkg: {lib} -> {pkg}")
        unifier = unify_cg_all_binary.Unifier(
            self.augstitched_cg_path, bcg_paths, wheel_d,
            lib2pkg=self.lib2pkg)
        unified_cg = unifier.unify()
        utils.create_dir(self.unified_cg_dir)
        with open(self.unified_cg_path, 'w') as outfile:
            outfile.write(json.dumps(unified_cg, indent=2))

        log.info(f"Wrote unified CG to {self.unified_cg_path}")

    def process(self):
        if os.path.exists(self.unified_cg_path) \
           and not self.installer.always:
            log.info(f'Unified CG for {self.package} already exists — skipping')
            return

        log.info(f"=== Unified stitching pipeline: {self.package} ===")
        log.info(f"    Bridges output: data/bridges/ (GDB-based, from PyCG leaf nodes)")
        log.info(f"    NOTE: This is different from data/star_bridges/ "
                 f"(object layout analysis, produced by 'pyxray bridges')")

        with utils.StageTimer(f"[stitch 1/9] Load dependencies"):
            self.load_dependencies()
            log.info(f"    {len(self.deps)} dependencies")

        with utils.StageTimer(f"[stitch 2/9] Discover top-level modules"):
            self.find_toplevels()
            self.save_toplevels()
            log.debug(f"    tl2pkg: {self.tl2pkg}")

        with utils.StageTimer(f"[stitch 3/9] Source-build install (--no-binary)"):
            self.install_packages()

        with utils.StageTimer(f"[stitch 4/9] Wheel install (binary, for ldd/Ghidra)"):
            self.install_wheel_packages()

        with utils.StageTimer(f"[stitch 5/9] System dependency discovery (ldd)"):
            self.find_system_deps()
            self.find_all_libs()
            log.info(f"    {len(self.all_libs)} shared libraries found")

        with utils.StageTimer(f"[stitch 6/9] Locate partial call graphs"):
            self.find_partial_cgs()

        with utils.StageTimer(f"[stitch 7/9] GDB bridge detection"):
            # Run in separate process (GDB can crash)
            p = multiprocessing.Process(target=self.find_bridges, args=())
            p.start()
            p.join()
            if p.exitcode != 0:
                log.warning(f"GDB bridge detection subprocess exited with "
                            f"code {p.exitcode} — bridges may be incomplete")

        with utils.StageTimer(f"[stitch 8/9] Augment + stitch Python CGs"):
            self.augment_partial_cgs()
            self.stitch_augmented_cgs()

        with utils.StageTimer(f"[stitch 9/9] Binary CG (Ghidra) + unify"):
            self.prepare_unify()
            self.do_unify()


def do_single(pkg_spec, git_root, installer, binary_always=False):
    log.info(f"Processing: {pkg_spec}")
    UnifiedStitcher(
        pkg_spec, git_root, installer, binary_always).process()
