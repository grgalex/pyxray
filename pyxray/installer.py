"""Unified package installer for PyXray.

Consolidates all install patterns (full, solo, wheel) and top-level discovery
into a single module used by all pipeline scripts.
"""

import os
import re
import json
import logging
import shutil
import subprocess
from pathlib import Path

from pyxray import utils

from pyxray import paths
from pyxray import elf as elf_reader
from pyxray.utils import PyXrayError, namesnip, normalize_name

log = logging.getLogger(__name__)


class PackageInstaller:
    """Manages package installations and top-level module discovery.

    Canonical layout under git_root/data/:
        install/<n>/<name>/<version>/           full install (wheels, for dep
                                                resolution, stitching, lib discovery)
        install_source/<n>/<name>/<version>/    source build (--no-binary, for
                                                GDB bridge detection)
        install_solo/<n>/<name>/<version>/      solo install (pkg only, no deps)
        install_wheel/<n>/<name>/<version>/     wheel install (binary wheels for ldd)
    (`namesnip`: the first letter, the normalized name, the version, the
    same shape as runs/ and bridges/).
    """

    def __init__(self, git_root, always=False, jobs=None, wheel_only=False,
                 syms_from_source=False, build_options=None, run_label=None):
        self.git_root = git_root
        self.always = always
        self.jobs = jobs
        self.wheel_only = wheel_only
        # --syms-from-source: source-build dependencies at their installed
        # versions with debug flags and use those builds for symbol names
        # (gdb bridge detection, Ghidra) while every label, the library set
        # and the ldd closure still come from the deployed files.
        self.syms_from_source = syms_from_source
        # Names this analysis run inside the data directory (see paths.run_dir).
        # Defaults to what the run analyses, so two modes of one target never
        # collide by accident.
        self.run_label = run_label or ('source-syms' if syms_from_source
                                       else 'wheels')
        # Per-package source-build configuration, so that a build reproduces
        # the configuration the deployed wheel was built with:
        #   {"pydantic": {"pip_args": ["--no-build-isolation"],
        #                 "env": {"SOME_FLAG": "1"}}}
        # Keys are package names (normalized); see --build-options.
        self.build_options = {normalize_name(k): v
                              for k, v in (build_options or {}).items()}
        # PyCG fixpoint iterations for the target (application) package.
        # -1 = iterate to convergence (default); a bound trades precision
        # for time on very large applications.
        self.app_max_iter = 1
        # Wall-clock seconds PyCG's iterative phases may spend on one package,
        # 0 = no limit (default). PyCG used to abandon a package whose pointer
        # fixpoint took over half an hour and produce no cg.json at all; it now
        # stops iterating and writes what it has, marked `incomplete`. The
        # default stays unbounded because numpy legitimately needs well over an
        # hour and a bound below that would silently coarsen every scan.
        self.pycg_time_budget = 0
        if wheel_only and syms_from_source:
            raise PyXrayError("--syms-from-source and -W/--wheel-only are "
                              "mutually exclusive")
        self._install_root = os.path.join(git_root, 'data', 'install')
        self._source_root = os.path.join(git_root, 'data', 'install_source')
        self._solo_root = os.path.join(git_root, 'data', 'install_solo')
        self._wheel_root = os.path.join(git_root, 'data', 'install_wheel')
        # Set by link_local(): the pre-installed site-packages directory
        # being analysed. In this "local mode" nothing is ever installed
        # from PyPI; every artifact comes from local_install_dir.
        self.local_install_dir = None
        # Set by link_local(app_dir=...): a deployed application directory
        # whose top-level packages are the analysis target (the app is
        # "installed" by being on sys.path, not as a distribution).
        self.app_dir = None
        self.app_top_levels = []

    # -- path helpers --------------------------------------------------------

    @staticmethod
    def _uuid(name, version):
        return namesnip(name, version)

    def full_dir(self, name, version):
        return os.path.join(self._install_root, self._uuid(name, version))

    def source_dir(self, name, version):
        return os.path.join(self._source_root, self._uuid(name, version))

    def solo_dir(self, name, version):
        return os.path.join(self._solo_root, self._uuid(name, version))

    def wheel_dir(self, name, version):
        return os.path.join(self._wheel_root, self._uuid(name, version))

    # -- build environment ---------------------------------------------------

    def _set_build_env(self):
        """Set env vars for source builds: debug flags + parallelism.

        Debug flags maximize symbol availability in compiled .so files,
        improving Ghidra binary analysis accuracy. Parallelism flags
        cap build thread count across common native build backends.
        """
        keys = [
            'CFLAGS', 'CXXFLAGS', 'LDFLAGS', 'FFLAGS',
            'CMAKE_BUILD_TYPE',
            'MAKEFLAGS', 'CMAKE_BUILD_PARALLEL_LEVEL', 'MAX_JOBS',
        ]
        prev = {k: os.environ.get(k) for k in keys}

        # Debug flags: keep symbols, disable optimizations that hide them
        debug_c = '-g -O0 -fno-inline -fno-omit-frame-pointer'
        os.environ['CFLAGS'] = debug_c
        os.environ['CXXFLAGS'] = debug_c
        os.environ['FFLAGS'] = '-g -O0'        # Fortran (numpy, scipy)
        os.environ['LDFLAGS'] = '-g'            # preserve debug info at link
        os.environ['CMAKE_BUILD_TYPE'] = 'Debug'

        # Parallelism (only if -j was specified)
        if self.jobs is not None:
            j = str(self.jobs)
            os.environ['MAKEFLAGS'] = f'-j{j}'
            os.environ['CMAKE_BUILD_PARALLEL_LEVEL'] = j
            os.environ['MAX_JOBS'] = j

        return prev

    @staticmethod
    def _restore_build_env(prev):
        """Restore env vars saved by _set_build_env."""
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # -- install methods -----------------------------------------------------

    def install_full(self, name, version):
        """Install package + all deps into full_dir (cached)."""
        d = self.full_dir(name, version)
        if os.path.exists(d) and not self.always:
            log.info(f"Full install for {name}:{version} exists at {d} — skipping")
            return
        utils.create_dir(d)
        cmd = [
            'pip3', 'install', '-t', d,
            '--ignore-installed', '--upgrade', '--force-reinstall',
            f"{name}=={version}",
        ]
        try:
            utils.run_cmd_checked(cmd)
        except PyXrayError:
            shutil.rmtree(d, ignore_errors=True)
            raise

    def install_solo(self, name, version):
        """Install package only (no deps) into solo_dir (cached).

        Solo installs are used for top-level discovery only.
        """
        d = self.solo_dir(name, version)
        if os.path.exists(d) and not self.always:
            log.info(f"Solo install for {name}:{version} exists at {d} — skipping")
            return
        if self.local_install_dir:
            if os.path.exists(d):
                shutil.rmtree(d)
            self._create_solo_from_record(
                self.local_install_dir, name, version, d)
            return
        utils.create_dir(d)
        pkg_spec = f"{name}=={version}"
        cmd = [
            'pip3', 'install', '-t', d, '--no-deps', pkg_spec,
        ]
        try:
            utils.run_cmd_checked(cmd)
        except PyXrayError:
            shutil.rmtree(d, ignore_errors=True)
            raise

    def install_full_from_deps(self, name, version, deps):
        """Source-build pkg + each dep (--no-binary) into source_dir.

        This is a separate directory from full_dir (which holds wheel
        installs used for dep resolution, stitching, and lib discovery).
        Source-built .so files have debug symbols for GDB bridge analysis.

        If --no-binary fails for a package, falls back to a regular pip
        install and records the failure in a .fallbacks.json sidecar.

        If wheel_only is set, skips source builds entirely (source_dir
        won't be created; bridge detection will use full_dir instead).
        """
        if self.wheel_only:
            log.info(f"Wheel-only mode: skipping source build for "
                     f"{name}:{version}")
            return
        if self.local_install_dir and not self.syms_from_source:
            log.info(f"--install-dir: skipping source build for "
                     f"{name}:{version} (deployed binaries are analysed as-is)")
            return

        d = self.source_dir(name, version)
        fallback_marker = d + '.fallbacks.json'

        if os.path.exists(d) and not self.always:
            if os.path.exists(fallback_marker):
                with open(fallback_marker) as f:
                    prev_fallbacks = json.load(f)
                if prev_fallbacks:
                    log.info(f"Source install exists but {len(prev_fallbacks)} "
                             f"package(s) used wheel fallback previously")
                    retry_ok = self._retry_no_binary(d, prev_fallbacks)
                    if retry_ok:
                        remaining = [p for p in prev_fallbacks if p not in retry_ok]
                        with open(fallback_marker, 'w') as f:
                            json.dump(remaining, f)
                        if remaining:
                            log.warning(f"Still {len(remaining)} package(s) "
                                        f"using wheel fallback: {remaining}")
                        else:
                            log.info("All packages now source-built successfully")
                            os.remove(fallback_marker)
                    return
            else:
                log.info(f"Source install for {name}:{version} exists "
                         f"at {d} — skipping")
                return

        utils.create_dir(d)
        all_packages = [f"{name}:{version}"] + list(deps)
        if self.local_install_dir and self.app_dir:
            # The target is an application directory, not a distribution:
            # nothing to build for it; only its dependencies are rebuilt.
            all_packages = list(deps)

        log.info(f"Source-building {len(all_packages)} packages "
                 f"(--no-binary) into {d}")
        prev = self._set_build_env()
        fallbacks = []
        for i, dep in enumerate(all_packages, 1):
            pkg, ver = utils.pkg_name_to_tuple(dep)
            cmd = self._no_binary_cmd(d, pkg, ver)
            if normalize_name(pkg) == 'certvalidator':
                cmd = [
                    'pip3', 'install', '-t', d, '--no-deps',
                    f"{pkg}=={ver}",
                ]
                log.info(f"    [{i}/{len(all_packages)}] {pkg}=={ver} "
                         f"(wheel — known incompatible with --no-binary)")
                utils.run_cmd_checked(cmd)
                continue

            opts = self.package_build_options(pkg)
            extra_env = opts.get('env') or {}
            shown = ([f'{k}={v}' for k, v in extra_env.items()]
                     + list(opts.get('pip_args', [])))
            log.info(f"    [{i}/{len(all_packages)}] {pkg}=={ver} (--no-binary"
                     + (f", build options: {' '.join(shown)}" if shown else "")
                     + ")")
            saved = {k: os.environ.get(k) for k in extra_env}
            os.environ.update({k: str(v) for k, v in extra_env.items()})
            try:
                _out, _err = utils.run_cmd_checked(cmd)
                for line in (_err or '').splitlines():
                    if 'already exists' in line or 'WARNING: Ignoring' in line:
                        log.warning(f"        pip: {line.strip()}")
            except PyXrayError:
                log.warning(f"    --no-binary FAILED for {pkg}=={ver}, "
                            f"falling back to wheel install")
                fallback_cmd = [
                    'pip3', 'install', '-t', d, '--no-deps',
                    f"{pkg}=={ver}",
                ]
                utils.run_cmd_checked(fallback_cmd)
                fallbacks.append(f"{pkg}:{ver}")
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

        if fallbacks:
            with open(fallback_marker, 'w') as f:
                json.dump(fallbacks, f)
            log.warning(f"")
            log.warning(f"{'='*60}")
            log.warning(f"  {len(fallbacks)} package(s) failed --no-binary "
                        f"and used wheel fallback:")
            for fb in fallbacks:
                log.warning(f"    - {fb}")
            log.warning(f"")
            log.warning(f"  Bridge analysis accuracy may be reduced for these.")
            log.warning(f"  To fix: install their build dependencies and re-run")
            log.warning(f"  with -A to force rebuild.")
            log.warning(f"{'='*60}")

        self._restore_build_env(prev)

    # Constraints applied to pip's *isolated build environment* when
    # source-building. setuptools >= 82 dropped pkg_resources, which older
    # sdists (e.g. cbor2 5.4.5) import from setup.py under an unpinned
    # "setuptools >= 61" build requirement.
    BUILD_CONSTRAINTS = ("setuptools<82",)

    def build_constraint_file(self):
        path = os.path.join(self.git_root, 'data', 'build-constraints.txt')
        if not os.path.exists(path):
            Path(os.path.dirname(path)).mkdir(parents=True, exist_ok=True)
            with open(path, 'w') as f:
                f.write("\n".join(self.BUILD_CONSTRAINTS) + "\n")
        return path

    def package_build_options(self, pkg):
        """Per-package source-build configuration (see --build-options)."""
        return self.build_options.get(normalize_name(pkg), {})

    def _no_binary_cmd(self, install_dir, pkg, ver):
        """pip command for a debug source build of one package (shared by
        the first build and the retry of previous fallbacks)."""
        opts = self.package_build_options(pkg)
        cmd = [
            'pip3', 'install', '-t', install_dir,
            # pip caches wheels it builds itself, keyed by the sdist alone:
            # a cached wheel from a different CFLAGS/build configuration
            # would be reinstalled instead of rebuilt. Never use it here.
            '--no-cache-dir',
            '--no-deps', '--no-binary', pkg,
        ]
        if self.always:
            # pip -t only warns and skips when the target already holds the
            # package: --upgrade replaces it, --force-reinstall rebuilds it
            # even at the same version. A forced rebuild (-A, or --only in
            # the pre-flight) needs both.
            cmd += ['--upgrade', '--force-reinstall']
        extra = list(opts.get('pip_args', []))
        if '--no-build-isolation' not in extra:
            # Build constraints only apply to pip's isolated build env.
            cmd += ['--build-constraint', self.build_constraint_file()]
        cmd += extra
        cmd.append(f"{pkg}=={ver}")
        return cmd

    def _retry_no_binary(self, install_dir, fallback_specs):
        """Retry --no-binary for packages that previously fell back.

        Returns list of specs that succeeded on retry.
        """
        if not self.syms_from_source:
            self._assert_not_local('retry --no-binary builds')
        succeeded = []
        for spec in fallback_specs:
            pkg, ver = utils.pkg_name_to_tuple(spec)
            cmd = self._no_binary_cmd(install_dir, pkg, ver) + ['--force-reinstall']
            log.info(f"    Retrying --no-binary for {pkg}=={ver}...")
            try:
                utils.run_cmd_checked(cmd)
                log.info(f"    {pkg}=={ver} now builds from source")
                succeeded.append(spec)
            except PyXrayError:
                log.info(f"    {pkg}=={ver} still fails --no-binary")
        return succeeded

    def install_wheel_deps(self, name, version, deps):
        """Install deps as binary wheels into wheel_dir (for ldd + Ghidra analysis).

        Binary wheels include vendored native libraries (e.g. libssl in
        cryptography) that are stripped from source builds.
        """
        d = self.wheel_dir(name, version)
        if self.local_install_dir:
            log.info(f"Local mode: wheel dir is the local install "
                     f"({self.local_install_dir}) — nothing to install")
            return
        if os.path.exists(d) and not self.always:
            log.info(f"Wheel install for {name}:{version} exists at {d} — skipping")
            return
        if not deps:
            return
        utils.create_dir(d)
        specs = []
        for dep in deps:
            pkg, ver = utils.pkg_name_to_tuple(dep)
            specs.append(f"{pkg}=={ver}")
        log.info(f"Wheel-installing {len(specs)} deps (binary) into {d}")
        cmd = ['pip3', 'install', '-t', d, '--no-deps'] + specs
        try:
            utils.run_cmd_checked(cmd)
        except PyXrayError:
            shutil.rmtree(d, ignore_errors=True)
            raise

    # -- top-level discovery -------------------------------------------------

    @staticmethod
    def _find_dist_info(install_dir, pkg_name):
        """Find the .dist-info directory for a package, with normalization."""
        norm = normalize_name(pkg_name)
        for entry in os.listdir(install_dir):
            if entry.endswith('.dist-info'):
                # dist-info format: {name}-{version}.dist-info
                # name can contain hyphens, version is the last segment
                stem = entry[:-len('.dist-info')]
                parts = stem.split('-')
                if len(parts) >= 2:
                    # Join all but last part (version) to reconstruct name
                    di_name = normalize_name('-'.join(parts[:-1]))
                    if di_name == norm:
                        return os.path.join(install_dir, entry)
        return None

    @staticmethod
    def _scan_extra_dirs(install_dir, known_names):
        """Find additional package directories not in top_level.txt.

        Returns dirs like 'pillow.libs' that contain .so files but aren't
        listed in top_level.txt. These are needed for binary CG and stitching.
        """
        skip_suffixes = ('.dist-info', '.egg-info', '__pycache__', 'bin',
                         '.data')
        known_set = set(known_names)
        extras = []
        for entry in os.listdir(install_dir):
            if entry in known_set:
                continue
            if any(entry.lower().endswith(s) for s in skip_suffixes):
                continue
            full = os.path.join(install_dir, entry)
            if not os.path.isdir(full):
                continue
            # Include dirs that contain .so files (like pillow.libs)
            has_so = any(
                f.endswith('.so') or '.so.' in f
                for f in os.listdir(full)
            )
            if has_so:
                extras.append(entry)
                log.info(f"Extra package dir with .so files: {entry}")
        return extras

    @staticmethod
    def find_top_levels(install_dir, pkg_name):
        """Discover top-level import names for a package in install_dir.

        Strategy:
        1. Read top_level.txt from .dist-info
        2. Also scan for additional dirs with .so files (e.g. pillow.libs)
        3. Fallback (no top_level.txt): scan dirs, pick by .py count
        4. Fallback: find closest-matching single file
        """
        dist_info = PackageInstaller._find_dist_info(install_dir, pkg_name)
        if dist_info:
            tl_file = os.path.join(dist_info, 'top_level.txt')
            if os.path.exists(tl_file):
                with open(tl_file) as f:
                    names = [line.strip() for line in f if line.strip()]
                if names:
                    # Also pick up dirs with .so files not in top_level.txt
                    extras = PackageInstaller._scan_extra_dirs(
                        install_dir, names)
                    all_names = names + extras
                    log.info(f"top_level.txt for {pkg_name}: {names}"
                             + (f" + extra dirs: {extras}" if extras else ""))
                    return all_names

        # Strategy 2: scan directories
        items = list(Path(install_dir).iterdir())
        skip_suffixes = ('dist-info', 'egg-info', '__pycache__', 'bin')
        dirs = []
        singles = []
        for it in items:
            if any(it.name.lower().endswith(s) for s in skip_suffixes):
                continue
            if it.is_dir():
                dirs.append(it.name)
            else:
                singles.append(it.name)

        if len(dirs) == 1:
            log.info(f"Single directory found for {pkg_name}: {dirs[0]}")
            return dirs
        elif len(dirs) > 1:
            def _count_py(d):
                count = 0
                for _, _, files in os.walk(os.path.join(install_dir, d)):
                    count += sum(1 for f in files if f.endswith('.py'))
                return count
            dirs.sort(key=_count_py, reverse=True)
            log.info(f"Multiple dirs for {pkg_name}, chose {dirs[0]} by .py count")
            return [dirs[0]]

        # Strategy 3: single files — find closest match
        if singles:
            base_names = [s.split('.')[0] for s in singles]
            norm = normalize_name(pkg_name)
            closest = utils.find_closest_match(norm, [n.lower() for n in base_names])
            for bn in base_names:
                if bn.lower() == closest:
                    log.info(f"Closest match for {pkg_name}: {bn}")
                    return [bn]

        log.warning(f"No top-level modules found for {pkg_name} in {install_dir}")
        return []

    @staticmethod
    def find_naked_sos(install_dir, pkg_name):
        """Find bare .so files (not inside a package dir) for a package."""
        naked = []
        for item in os.listdir(install_dir):
            if item.endswith('.so') or '.so.' in item:
                naked.append(item)
        return naked

    def build_tl2pkg(self, name, version, deps):
        """Build toplevel->pkg:ver and first_comp->pkg:ver mappings.

        Uses solo installs of each package to discover their top-level names.
        Package specs in the returned mappings use normalized names.
        """
        tl2pkg = {}
        first_comp2pkg = {}
        all_packages = [f"{name}:{version}"] + list(deps)

        for dep in all_packages:
            pkg, ver = utils.pkg_name_to_tuple(dep)
            norm_spec = f"{normalize_name(pkg)}:{ver}"
            self.install_solo(pkg, ver)

            solo_d = self.solo_dir(pkg, ver)
            top_levels = self.find_top_levels(solo_d, pkg)
            for tl in top_levels:
                tl2pkg[tl] = norm_spec

            for entry in os.listdir(solo_d):
                first_comp2pkg[entry] = norm_spec

            naked = self.find_naked_sos(solo_d, pkg)
            for n in naked:
                base = n.split('.')[0]
                tl2pkg[base] = norm_spec

        return tl2pkg, first_comp2pkg

    # -- dependency resolution -----------------------------------------------

    def resolve_deps(self, name, version):
        """Resolve dependencies using pipdeptree on full_dir.

        Returns (deps_all, deps_direct) and saves to data/dependencies/.
        """
        deps_dir = os.path.join(self.run_dir(name, version), 'dependencies')
        deps_path = os.path.join(deps_dir, 'deps.json')
        direct_path = os.path.join(deps_dir, 'direct.json')

        if os.path.exists(deps_path) and os.path.exists(direct_path) and not self.always:
            log.info(f"Dependencies already resolved at {deps_path}")
            with open(deps_path) as f:
                deps_all = json.load(f)
            with open(direct_path) as f:
                deps_direct = json.load(f)
            return deps_all, deps_direct

        d = self.full_dir(name, version)
        out, _ = utils.run_cmd_checked(['pipdeptree', '--path', d, '--json'])

        deps_raw = json.loads(out)
        deps_direct = []
        deps_all = set()
        name_norm = normalize_name(name)

        for entry in deps_raw:
            p = entry['package']
            if normalize_name(p['package_name']) == name_norm:
                deps_direct = [
                    {'name': d['package_name'], 'required_version': d['required_version']}
                    for d in entry.get('dependencies', [])
                ]

        for entry in deps_raw:
            p = entry['package']
            pname = p['package_name']
            if normalize_name(pname) == name_norm:
                continue
            deps_all.add(f"{pname}:{p['installed_version']}")

        deps_all = list(deps_all)
        utils.create_dir(deps_dir)
        with open(deps_path, 'w') as f:
            json.dump(deps_all, f, indent=2)
        with open(direct_path, 'w') as f:
            json.dump(deps_direct, f, indent=2)

        log.info(f"Resolved {len(deps_all)} dependencies for {name}:{version}")
        return deps_all, deps_direct

    # -- local/source support ------------------------------------------------

    def link_local(self, local_dir, name, version, app_dir=None,
                   app_excludes=()):
        """Analyse a pre-installed environment as it is (--install-dir).

        local_dir is a site-packages directory. Both full_dir and wheel_dir
        are symlinked to it, so dependency resolution, ldd, bridge detection
        and Ghidra all operate on the deployed files. Nothing is fetched or
        built: every dependency's files come from its dist-info RECORD in
        local_dir (see install_solo), and pip is never invoked.

        app_dir (optional) is the deployed application directory when the
        target is not itself a distribution in local_dir (e.g. a Django
        project at /srv/app run with that directory on sys.path). Its
        top-level packages become the target's code.
        """
        local_abs = os.path.abspath(local_dir)
        if not os.path.isdir(local_abs):
            raise PyXrayError(f"--install-dir {local_abs} is not a directory")
        self.local_install_dir = local_abs
        if app_dir:
            self.app_dir = os.path.abspath(app_dir)
            if not os.path.isdir(self.app_dir):
                raise PyXrayError(f"--app-dir {self.app_dir} is not a directory")
            self.app_top_levels = self.find_app_top_levels(
                self.app_dir, app_excludes)
            if not self.app_top_levels:
                raise PyXrayError(
                    f"--app-dir {self.app_dir} contains no top-level "
                    f"packages or modules with Python code")
            log.info(f"Application top-level packages: {self.app_top_levels}")
        if self.syms_from_source:
            log.info("--install-dir --syms-from-source: dependencies are "
                     "source-built at their installed versions for symbol "
                     "names only; labels, library set and linkage stay deployed")
        elif not self.wheel_only:
            log.info("--install-dir: deployed binaries are analysed as they "
                     "are; source builds are disabled (wheel-only mode)")
            self.wheel_only = True

        for d in (self.full_dir(name, version), self.wheel_dir(name, version)):
            if os.path.lexists(d):
                if os.path.islink(d) and os.readlink(d) == local_abs:
                    log.info(f"Already linked: {d} -> {local_abs}")
                    continue
                raise PyXrayError(
                    f"{d} exists and is not a link to {local_abs}; "
                    f"use a fresh data directory for this scan")
            Path(os.path.dirname(d)).mkdir(parents=True, exist_ok=True)
            os.symlink(local_abs, d)
            log.info(f"Linked: {d} -> {local_abs}")

        # Also create a solo dir with only the target package's files
        solo_d = self.solo_dir(name, version)
        if not os.path.exists(solo_d):
            if self.app_dir:
                self._create_solo_from_app(name, version, solo_d)
            else:
                self._create_solo_from_record(local_abs, name, version, solo_d)

    def source_fallbacks(self, name, version):
        """Packages (name:version) that failed --no-binary and were wheel-
        installed into source_dir instead; their files there are the
        deployed wheel again, not a debug build."""
        marker = self.source_dir(name, version) + '.fallbacks.json'
        if not os.path.exists(marker):
            return set()
        with open(marker) as f:
            return {f"{normalize_name(p.split(':')[0])}:{p.split(':', 1)[1]}"
                    for p in json.load(f)}

    # -- --syms-from-source: choosing a debug build for a deployed module ---

    @staticmethod
    def lib_stem(soname):
        """'libjpeg-8296d2fa.so.62.4.0' -> 'libjpeg', 'libjpeg.so.62' -> 'libjpeg'.

        Auditwheel renames vendored libraries with a hash; the stem lets a
        debug build's system dependency be matched with the wheel's
        vendored copy of the same library.
        """
        base = os.path.basename(soname)
        stem = base.split('.so', 1)[0]
        return re.sub(r'-[0-9a-f]{8}$', '', stem)

    # Symbols the linker synthesises; their presence says nothing about the
    # code in the module, so they must not disqualify a debug build.
    LINKER_SYMBOLS = frozenset({
        '_init', '_fini', '__bss_start', '_edata', '_end', '__data_start',
        'data_start', '__dso_handle', '_IO_stdin_used', '__TMC_END__',
        '_DYNAMIC', '_GLOBAL_OFFSET_TABLE_', '__gmon_start__',
    })

    # The C/C++ runtime. A *system* library of this set that the deployed
    # module links and the debug build does not is a build-environment
    # difference, not lost code: glibc 2.34+ folded libpthread, librt, libdl
    # and libanl into libc, -static-libgcc / -static-libstdc++ move the
    # compiler runtime into the module itself, and --as-needed drops any of
    # them when the translation units happen to call nothing in it. None of
    # them carries third-party code a deployment scan is about. A library the
    # *wheel vendors* is never excused, whatever it is called.
    BUILD_RUNTIME_STEMS = frozenset({
        'libc', 'libm', 'libdl', 'libpthread', 'librt', 'libanl', 'libutil',
        'libnsl', 'libcrypt', 'libgcc_s', 'libstdc++', 'libatomic',
    })

    @staticmethod
    def _build_runtime_only(stem):
        """True for a stem whose absence is a build-environment difference."""
        return (stem in PackageInstaller.BUILD_RUNTIME_STEMS
                or stem.startswith('ld-linux') or stem.startswith('ld64'))

    @staticmethod
    def debug_build_acceptable(debug_needed, deployed_needed, allowed_stems,
                               deployed_exports, debug_exports,
                               vendored_stems=()):
        """Decide whether a debug build may stand in for a deployed module.

        debug_needed / deployed_needed: DT_NEEDED sonames of each file.
        allowed_stems: stems of libraries that ARE part of the analysis
        (the package's vendored libs and the deployment's system closure).
        deployed_exports / debug_exports: defined dynamic symbols.
        vendored_stems: stems of the libraries the deployed distribution
        ships itself (a subset of allowed_stems).

        Returns (True, None) or (False, reason). Three things disqualify a
        debug build: its linkage *adds* a library with no counterpart in the
        analysed set (the wheel embedded that code statically, so the debug
        graph would lose it), its linkage *loses* a library the deployed
        module links (same loss, from the other end: the debug build imports
        no symbol of it, so nothing in the scan ever reaches it), or it no
        longer exports a symbol the wheel exports.

        The linkage rule is therefore: the debug build's DT_NEEDED set, by
        lib_stem, must be a superset of the deployed module's, modulo system
        libraries of BUILD_RUNTIME_STEMS. A vendored library is never
        excused -- losing opencv's libavcodec, libQt5Core or libcrypto is
        exactly the reachability the scan exists to report.
        """
        deployed_stems = {PackageInstaller.lib_stem(s) for s in deployed_needed}
        debug_stems = {PackageInstaller.lib_stem(s) for s in debug_needed}
        allowed = set(allowed_stems) | deployed_stems
        extra = sorted(debug_stems - allowed)
        if extra:
            return False, (f"debug build links {extra}, which the deployed "
                           f"module embeds statically (not in its linkage)")
        vendored = set(vendored_stems)
        lost = sorted(s for s in deployed_stems - debug_stems
                      if s in vendored or not PackageInstaller._build_runtime_only(s))
        if lost:
            return False, ("debug build lacks deployed linkage: "
                           + ", ".join(lost))
        def norm(syms):
            return {s.split('@', 1)[0] for s in syms} - PackageInstaller.LINKER_SYMBOLS
        missing = sorted(norm(deployed_exports) - norm(debug_exports))
        if missing:
            return False, (f"debug build lacks {len(missing)} exported symbols "
                           f"of the deployed module, e.g. {missing[:4]}")
        return True, None

    # ------------------------------------------------------------------
    # ELF facts
    #
    # `pyxray.elf` reads them in process; binutils is only a fallback for a
    # file that reader cannot parse, and is usually not installed at all.
    # An analysis image is built FROM the deployment image, which ships an
    # interpreter and its wheels -- not a toolchain -- so `readelf`/`nm` are
    # absent exactly where these functions matter most. They used to return
    # None there, which `LinkGraph` read as "links nothing, exports nothing":
    # every cross-library call went unresolved and every scan in such an
    # image reported zero cross-library edges without a word of warning.
    # ------------------------------------------------------------------

    _warned_unreadable = set()

    @classmethod
    def _elf(cls, path):
        """Parsed ELF, or None after one warning per file."""
        elf = elf_reader.read_or_none(path)
        if elf is None and path not in cls._warned_unreadable:
            cls._warned_unreadable.add(path)
            log.warning("cannot read ELF %s: linkage and symbols unknown", path)
        return elf

    @staticmethod
    def elf_needed(path):
        """DT_NEEDED sonames, or None if the file is not a readable ELF."""
        elf = PackageInstaller._elf(path)
        if elf is not None:
            return list(elf.needed)
        if not shutil.which('readelf'):
            return None
        out = subprocess.run(['readelf', '-d', path], capture_output=True,
                             text=True)
        return re.findall(r'\(NEEDED\)\s+Shared library: \[([^\]]+)\]',
                          out.stdout)

    # nm type letters for code: text, weak text, indirect. The rest (D, B,
    # R, V) are data: vtables, typeinfo, constants. Data symbols cannot be
    # call targets, so their absence says nothing about lost code.
    CODE_SYMBOL_KINDS = 'TWi'
    _ALL_SYMBOL_KINDS = 'TWDBRVi'

    @staticmethod
    def elf_exports(path, code_only=False):
        """Defined dynamic symbols, or None if the file is not a readable ELF.

        Names are bare (`png_read_info`, never `png_read_info@PNG16_0`), as
        they are in `.dynsym` itself.
        """
        kinds = (PackageInstaller.CODE_SYMBOL_KINDS if code_only
                 else PackageInstaller._ALL_SYMBOL_KINDS)
        elf = PackageInstaller._elf(path)
        if elf is not None:
            return elf.defined(kinds)
        if not shutil.which('nm'):
            return None
        out = subprocess.run(['nm', '-D', '--defined-only', path],
                             capture_output=True, text=True)
        syms = []
        for line in out.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] in kinds:
                syms.append(parts[2])
        return syms

    @staticmethod
    def elf_undefined(path):
        """Undefined dynamic symbols, or None if not a readable ELF.

        These are the calls that leave the library: the dynamic linker resolves
        each one in the objects the binary links (see native_link.py). Node
        degree cannot stand in for this -- a leaf function the library defines
        itself also has no outgoing edges.
        """
        elf = PackageInstaller._elf(path)
        if elf is not None:
            return elf.undefined()
        if not shutil.which('nm'):
            return None
        out = subprocess.run(['nm', '-D', '--undefined-only', path],
                             capture_output=True, text=True)
        syms = []
        for line in out.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-2] in ('U', 'w', 'v'):
                syms.append(parts[-1])
        return syms

    _EXT_TAG = re.compile(r'\.(cpython-\d+[^.]*|abi3|pypy[^.]*)\.so$')

    @classmethod
    def is_extension_module(cls, path):
        """True for a CPython extension module (exports PyInit_*), False
        for any other shared library shipped in a wheel. Falls back to the
        ABI tag in the file name when the file cannot be read at all."""
        elf = cls._elf(path)
        if elf is not None:
            return elf.exports_pyinit()
        exports = cls.elf_exports(path)
        if exports is not None:
            return any(s.startswith('PyInit_') for s in exports)
        return bool(cls._EXT_TAG.search(os.path.basename(path)))

    def vendored_stems(self, owner):
        """Stems of the .so files the owning distribution ships in the
        deployed environment (its vendored third-party libraries)."""
        if not (self.local_install_dir and owner):
            return set()
        di = self._find_dist_info(self.local_install_dir, owner.split(':')[0])
        if not di:
            return set()
        record = os.path.join(di, 'RECORD')
        if not os.path.exists(record):
            return set()
        stems = set()
        with open(record, encoding='utf-8') as f:
            for line in f:
                rel = line.split(',', 1)[0]
                if rel.endswith('.so') or '.so.' in rel:
                    stems.add(self.lib_stem(rel))
        return stems

    def debug_binary_for(self, name, version, rel_path, owner=None,
                         system_stems=()):
        """Source-built counterpart of a deployed extension module.

        Returns (path, None) when a debug build may stand in for the
        deployed module at rel_path (relative to site-packages), or
        (None, reason) when the deployed file must be analysed instead:
        no --syms-from-source, a vendored ``<pkg>.libs`` library, a
        package whose source build fell back to the wheel, no candidate,
        or a candidate rejected by debug_build_acceptable().
        """
        if not self.syms_from_source:
            return None, None
        first = rel_path.split('/', 1)[0]
        if first.endswith('.libs'):
            return None, 'vendored third-party library'
        deployed = os.path.join(self.full_dir(name, version), rel_path)
        if os.path.exists(deployed) and not self.is_extension_module(deployed):
            # e.g. pymupdf/libmupdf.so.29.0: a library the wheel ships next
            # to its modules. A source build may produce a different
            # version of it; the deployed one is analysed as shipped.
            return None, 'vendored library (not a Python extension module)'
        if owner:
            o_name, o_ver = owner.split(':', 1)
            if f"{normalize_name(o_name)}:{o_ver}" in self.source_fallbacks(name, version):
                return None, 'source build fell back to the wheel'
        src_root = self.source_dir(name, version)
        cand = os.path.join(src_root, rel_path)
        if not os.path.isfile(cand):
            cand = None
            # same directory, same module stem, different ABI/platform tag
            d = os.path.join(src_root, os.path.dirname(rel_path))
            stem = os.path.basename(rel_path).split('.', 1)[0]
            if os.path.isdir(d):
                for entry in sorted(os.listdir(d)):
                    if entry.split('.', 1)[0] == stem and (
                            entry.endswith('.so') or '.so.' in entry):
                        cand = os.path.join(d, entry)
                        break
        if cand is None:
            return None, 'no source-built counterpart'

        if not os.path.exists(deployed):
            return cand, None
        needed_dbg, needed_dep = self.elf_needed(cand), self.elf_needed(deployed)
        # Code symbols only: a missing vtable or typeinfo entry means a
        # different C++ toolchain, not lost code (opencv's debug build lacks
        # three std:: RTTI symbols that GCC 10 emitted and GCC 12 does not).
        exp_dbg = self.elf_exports(cand, code_only=True)
        exp_dep = self.elf_exports(deployed, code_only=True)
        if None in (needed_dbg, needed_dep, exp_dbg, exp_dep):
            return None, 'unreadable ELF: cannot verify linkage'
        vendored = self.vendored_stems(owner)
        allowed = set(system_stems) | vendored
        ok, reason = self.debug_build_acceptable(
            needed_dbg, needed_dep, allowed, exp_dep, exp_dbg,
            vendored_stems=vendored)
        return (cand, None) if ok else (None, reason)

    def run_dir(self, name, version):
        """Directory holding every artifact of this analysis run."""
        return paths.run_dir(self.git_root, name, version, self.run_label)

    def analysis_tree(self, name, version):
        """The exact set of binaries this run analyses.

        A symlink farm over the install dir in which each extension module
        accepted by debug_build_acceptable() points at its debug build and
        everything else points at the deployed file. Bridge detection and
        Ghidra both read this tree, so the symbols recorded in a bridge always
        belong to the binary that was disassembled.
        """
        return os.path.join(self.run_dir(name, version), 'analysis-tree')

    def target_info_path(self, name, version):
        return os.path.join(self.run_dir(name, version), 'target.json')

    def save_target_info(self, name, version):
        """Record how the target was provided (for later subcommands such
        as bloat, which run in a fresh process) and in which analysis mode.

        Each run has its own directory (see paths.run_dir), so two modes of
        one target coexist; this file records which run this directory holds.
        """
        path = self.target_info_path(name, version)
        mode = 'syms-from-source' if self.syms_from_source else 'deployed-wheels'
        existing = self.load_target_info(name, version)
        if existing and existing.get('mode') and existing['mode'] != mode \
                and not self.always:
            raise PyXrayError(
                f"run directory {os.path.dirname(path)} holds a "
                f"{existing['mode']} analysis of {name}:{version}; pass a "
                f"different --run-label (or -A to discard it)")
        Path(os.path.dirname(path)).mkdir(parents=True, exist_ok=True)
        with open(path, 'w') as f:
            json.dump({
                'package': f"{name}:{version}",
                'run_label': self.run_label,
                'install_dir': self.local_install_dir,
                'app_dir': self.app_dir,
                'app_top_levels': self.app_top_levels,
                'mode': mode,
            }, f, indent=2)

    def load_target_info(self, name, version):
        path = self.target_info_path(name, version)
        if os.path.exists(path):
            with open(path) as f:
                return json.load(f)
        return None

    def _assert_not_local(self, what):
        if self.local_install_dir:
            raise PyXrayError(
                f"Cannot {what} with --install-dir "
                f"({self.local_install_dir}): the deployed environment is "
                f"analysed as it is and nothing is installed or built")

    APP_DEFAULT_EXCLUDES = ('__pycache__', 'docs', 'doc', 'static',
                            'templates', 'node_modules')

    @staticmethod
    def find_app_top_levels(app_dir, excludes=()):
        """Top-level packages (dirs containing .py files) and single-file
        modules of a deployed application directory.

        Directories are included whether or not they have __init__.py:
        deployed apps commonly rely on implicit namespace packages.
        Hidden entries, *.dist-info/egg-info, setup.py and the default
        excludes are skipped.
        """
        excl = set(PackageInstaller.APP_DEFAULT_EXCLUDES) | set(excludes)
        tops = []
        for entry in sorted(os.listdir(app_dir)):
            if entry in excl or entry.startswith('.'):
                continue
            if entry.endswith(('.dist-info', '.egg-info')):
                continue
            full = os.path.join(app_dir, entry)
            if os.path.isdir(full):
                has_py = any(f.endswith('.py')
                             for _, _dirs, files in os.walk(full)
                             for f in files)
                if has_py:
                    tops.append(entry)
            elif entry.endswith('.py') and entry != 'setup.py':
                tops.append(entry)
        return tops

    def _create_solo_from_app(self, name, version, solo_d):
        """Target solo dir for an application directory.

        Symlinks each top-level package/module of app_dir into solo_d and
        writes a minimal ``<name>-<version>.dist-info`` (METADATA,
        top_level.txt) *inside pyxray's data dir only*, so that the
        top-level discovery helpers treat the app like any other target.
        The deployed environment is not touched.
        """
        Path(solo_d).mkdir(parents=True, exist_ok=True)
        for tl in self.app_top_levels:
            src = os.path.join(self.app_dir, tl)
            dst = os.path.join(solo_d, tl)
            if not os.path.lexists(dst):
                os.symlink(src, dst)
        di = os.path.join(solo_d, f"{normalize_name(name)}-{version}.dist-info")
        Path(di).mkdir(exist_ok=True)
        with open(os.path.join(di, 'METADATA'), 'w') as f:
            f.write(f"Metadata-Version: 2.1\nName: {name}\n"
                    f"Version: {version}\nSummary: application directory "
                    f"{self.app_dir} (pyxray --app-dir)\n")
        with open(os.path.join(di, 'top_level.txt'), 'w') as f:
            f.write("\n".join(
                tl[:-3] if tl.endswith('.py') else tl
                for tl in self.app_top_levels) + "\n")
        log.info(f"Solo dir for application {name}:{version}: "
                 f"{len(self.app_top_levels)} top-level entries from {self.app_dir}")

    @staticmethod
    def record_top_entries(dist_info):
        """First path components of the files listed in dist-info/RECORD.

        Returns a sorted list of site-packages entries (package dirs,
        ``<pkg>.libs`` dirs, single-file modules, naked ``.so`` files and
        the dist-info itself). Script entries (``../../bin/x``),
        ``__pycache__`` and ``.pth`` files are skipped. Returns None when
        RECORD is missing or empty.
        """
        record = os.path.join(dist_info, 'RECORD')
        if not os.path.exists(record):
            return None
        entries = set()
        with open(record, encoding='utf-8') as f:
            for line in f:
                rel = line.split(',', 1)[0].strip()
                if not rel or rel.startswith('..') or os.path.isabs(rel):
                    continue
                first = rel.split('/', 1)[0]
                if first == '__pycache__' or first.endswith('.pth'):
                    continue
                entries.add(first)
        entries.add(os.path.basename(dist_info))
        return sorted(entries) if entries else None

    def _create_solo_from_record(self, install_dir, name, version, solo_d):
        """Create a solo dir from a local install without touching PyPI.

        Symlinks the RECORD-listed top entries of the package into solo_d.
        Falls back to top_level.txt when RECORD is unusable. Raises when
        the package has no dist-info: in local mode there is no other
        source of truth.
        """
        dist_info = self._find_dist_info(install_dir, name)
        if not dist_info:
            raise PyXrayError(
                f"No dist-info for {name} in {install_dir}; cannot build "
                f"solo dir in local mode (register the package first)")
        entries = self.record_top_entries(dist_info)
        if entries is None:
            log.warning(f"RECORD unusable for {name}; using top_level.txt")
            self._create_solo_from_local(install_dir, name, version, solo_d)
            return
        Path(solo_d).mkdir(parents=True, exist_ok=True)
        linked = 0
        for entry in entries:
            src = os.path.join(install_dir, entry)
            dst = os.path.join(solo_d, entry)
            if os.path.lexists(dst):
                continue
            if not os.path.lexists(src):
                log.debug(f"RECORD entry missing on disk: {src}")
                continue
            os.symlink(src, dst)
            linked += 1
        log.info(f"Solo dir for {name}:{version} from RECORD: "
                 f"{linked} entries linked")

    def _create_solo_from_local(self, install_dir, name, version, solo_d):
        """Create a solo dir by symlinking only target package files from install_dir."""
        Path(solo_d).mkdir(parents=True, exist_ok=True)

        dist_info = self._find_dist_info(install_dir, name)
        if dist_info:
            tl_file = os.path.join(dist_info, 'top_level.txt')
            if os.path.exists(tl_file):
                with open(tl_file) as f:
                    top_levels = [line.strip() for line in f if line.strip()]
                for tl in top_levels:
                    src = os.path.join(install_dir, tl)
                    dst = os.path.join(solo_d, tl)
                    if os.path.exists(src) and not os.path.exists(dst):
                        os.symlink(src, dst)
                # Also link dist-info
                di_dst = os.path.join(solo_d, os.path.basename(dist_info))
                if not os.path.exists(di_dst):
                    os.symlink(dist_info, di_dst)
                log.info(f"Solo dir created with {len(top_levels)} top-level module(s)")
                return

        # Fallback: link everything
        log.warning(f"Could not determine top-level modules for {name}; linking entire directory")
        for entry in os.listdir(install_dir):
            src = os.path.join(install_dir, entry)
            dst = os.path.join(solo_d, entry)
            if not os.path.exists(dst):
                os.symlink(src, dst)

    def install_from_source(self, source_dir, name, version):
        """Install from a source directory into full_dir."""
        self._assert_not_local('install from source')
        d = self.full_dir(name, version)
        if os.path.exists(d) and not self.always:
            log.info(f"Source install for {name}:{version} exists at {d} — skipping")
            return
        utils.create_dir(d)
        cmd = [
            'pip3', 'install', '-t', d,
            source_dir,
        ]
        log.info(f"Installing from source {source_dir} into {d}")
        try:
            utils.run_cmd_checked(cmd, timeout=None)
        except PyXrayError:
            shutil.rmtree(d, ignore_errors=True)
            raise
