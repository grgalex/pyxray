"""Unified package installer for PyXray.

Consolidates all install patterns (full, solo, wheel) and top-level discovery
into a single module used by all pipeline scripts.
"""

import os
import json
import logging
import shutil
from pathlib import Path

from pyxray import utils
from pyxray.utils import PyXrayError, normalize_name

log = logging.getLogger(__name__)


class PackageInstaller:
    """Manages package installations and top-level module discovery.

    Canonical layout under git_root/data/:
        install/{norm_name___version}/          full install (wheels, for dep
                                                resolution, stitching, lib discovery)
        install_source/{norm_name___version}/   source build (--no-binary, for
                                                GDB bridge detection)
        install_solo/{norm_name___version}/     solo install (pkg only, no deps)
        install_wheel/{norm_name___version}/    wheel install (binary wheels for ldd)
    """

    def __init__(self, git_root, always=False, jobs=None, wheel_only=False):
        self.git_root = git_root
        self.always = always
        self.jobs = jobs
        self.wheel_only = wheel_only
        self._install_root = os.path.join(git_root, 'data', 'install')
        self._source_root = os.path.join(git_root, 'data', 'install_source')
        self._solo_root = os.path.join(git_root, 'data', 'install_solo')
        self._wheel_root = os.path.join(git_root, 'data', 'install_wheel')

    # -- path helpers --------------------------------------------------------

    @staticmethod
    def _uuid(name, version):
        return f"{normalize_name(name)}___{version}"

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

        log.info(f"Source-building {len(all_packages)} packages "
                 f"(--no-binary) into {d}")
        prev = self._set_build_env()
        fallbacks = []
        for i, dep in enumerate(all_packages, 1):
            pkg, ver = utils.pkg_name_to_tuple(dep)
            cmd = [
                'pip3', 'install', '-t', d,
                '--no-deps', '--no-binary', pkg,
                f"{pkg}=={ver}",
            ]
            # Special cases for packages that need different flags
            if normalize_name(pkg) == 'cbor2':
                cmd.append('--no-build-isolation')
            if normalize_name(pkg) == 'certvalidator':
                cmd = [
                    'pip3', 'install', '-t', d, '--no-deps',
                    f"{pkg}=={ver}",
                ]
                log.info(f"    [{i}/{len(all_packages)}] {pkg}=={ver} "
                         f"(wheel — known incompatible with --no-binary)")
                utils.run_cmd_checked(cmd)
                continue

            log.info(f"    [{i}/{len(all_packages)}] {pkg}=={ver} (--no-binary)")
            try:
                utils.run_cmd_checked(cmd)
            except PyXrayError:
                log.warning(f"    --no-binary FAILED for {pkg}=={ver}, "
                            f"falling back to wheel install")
                fallback_cmd = [
                    'pip3', 'install', '-t', d, '--no-deps',
                    f"{pkg}=={ver}",
                ]
                utils.run_cmd_checked(fallback_cmd)
                fallbacks.append(f"{pkg}:{ver}")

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

    def _retry_no_binary(self, install_dir, fallback_specs):
        """Retry --no-binary for packages that previously fell back.

        Returns list of specs that succeeded on retry.
        """
        succeeded = []
        for spec in fallback_specs:
            pkg, ver = utils.pkg_name_to_tuple(spec)
            cmd = [
                'pip3', 'install', '-t', install_dir,
                '--no-deps', '--no-binary', pkg, '--force-reinstall',
                f"{pkg}=={ver}",
            ]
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
        snip = utils.namesnip(name, version)
        deps_dir = os.path.join(self.git_root, 'data', 'dependencies', snip)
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

    def link_local(self, local_dir, name, version):
        """Symlink a pre-installed directory as the full install dir."""
        local_abs = os.path.abspath(local_dir)
        d = self.full_dir(name, version)
        if os.path.exists(d):
            if os.path.islink(d) and os.readlink(d) == local_abs:
                log.info(f"Already linked: {d} -> {local_abs}")
            else:
                log.info(f"Reusing existing: {d}")
            return
        parent = os.path.dirname(d)
        Path(parent).mkdir(parents=True, exist_ok=True)
        os.symlink(local_abs, d)
        log.info(f"Linked: {d} -> {local_abs}")

        # Also create a solo dir with only the target package's files
        solo_d = self.solo_dir(name, version)
        if not os.path.exists(solo_d):
            self._create_solo_from_local(local_abs, name, version, solo_d)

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
