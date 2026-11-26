import os
import sys
import json
import shutil
import logging
from pathlib import Path

from pyxray import utils

from pyxray import paths
from pyxray.utils import PyXrayError, namesnip
from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)


class BridgeDetector:
    def __init__(self, package, version, git_root, installer,
                 analysis_tree=None, static_scan=True, gc_heap=True):
        self.package = package
        self.version = version
        self.git_root = git_root
        self.installer = installer
        # Also read the binding tables out of the extension modules and add
        # what the walk did not reach (static_bridges.union). The default;
        # --no-static-scan keeps the walk's rows alone.
        self.static_scan = static_scan
        # Also enumerate every object the garbage collector tracks after
        # each module's walk (object_layout's GC heap scan). The default;
        # --no-gc-heap skips it, and the readers of the file then leave
        # out the rows only it found (`gc: true`).
        self.gc_heap = gc_heap
        # The run's analysis tree, when one is known: the exact binaries the
        # run's binary call graphs describe. Detecting bridges anywhere else
        # means resolving addresses and symbols in one build and looking them
        # up in the graph of another, which drops every bridge whose symbol
        # names (or addresses) differ between the two.
        self.analysis_tree = analysis_tree if (
            analysis_tree and os.path.isdir(analysis_tree)) else None
        self.namesnip = namesnip(package, version)

        # The package's bridges: data/bridges/<snip>/bridges.json, or the
        # file a scan wrote before the rename when only that exists.
        self.bridges_path = paths.package_bridges_path(
            git_root, package, version)
        self.bridges_dir = os.path.dirname(self.bridges_path)
        self.legacy_bridges_path = paths.legacy_package_bridges_path(
            git_root, package, version)

        self.top_levels = None
        self.naked = None
        self.first_comps = None

    def find_toplevels(self):
        """Discover top-level names from solo install, resolve against full install dir."""
        log.info(f"Finding top_level import names for {self.package}:{self.version}")

        self.installer.install_solo(self.package, self.version)

        solo_d = self.installer.solo_dir(self.package, self.version)
        self._top_level_names = PackageInstaller.find_top_levels(solo_d, self.package)
        log.debug(f"top_level names (from solo install): {self._top_level_names}")

        root_path = Path(solo_d)
        self.first_comps = [os.path.basename(str(subdir))
                            for subdir in root_path.iterdir()]
        log.debug(f'FIRST_COMPS = {self.first_comps}')

        self._naked_names = PackageInstaller.find_naked_sos(solo_d, self.package)
        log.debug(f"naked .so files (from solo install): {self._naked_names}")

    def _base_dir(self):
        """Where this target's own code lives.

        A run's analysis tree wins when one was given: it holds the very
        files Ghidra disassembled. For an application target (--app-dir) that
        is the application directory: its packages are on sys.path but are not
        installed into site-packages, so resolving them against the install
        dir finds nothing. Otherwise prefer the debug-built tree, falling back
        to the install dir.
        """
        if self.analysis_tree:
            return self.analysis_tree
        if self.installer.app_dir:
            return self.installer.app_dir
        source_d = self.installer.source_dir(self.package, self.version)
        if os.path.isdir(source_d):
            return source_d
        return self.installer.full_dir(self.package, self.version)

    def resolve_toplevels(self):
        """Resolve discovered top-level names against the install dir.

        Prefers source_dir (debug-built .so), falls back to full_dir (wheels).
        Must be called after install_package().
        """
        base_d = self._base_dir()
        if self._top_level_names:
            resolved_dirs = []
            skipped = []
            for tl in self._top_level_names:
                tl_path = os.path.join(base_d, tl)
                if os.path.isdir(tl_path):
                    resolved_dirs.append(tl_path)
                else:
                    skipped.append(tl)
            self.top_levels = resolved_dirs or None
            if skipped:
                log.info(f"top_level names skipped (not directories): "
                         f"{skipped}")

        if self._naked_names:
            self.naked = [os.path.join(base_d, n) for n in self._naked_names]

        log.debug(f"resolved top_levels (-p): {self.top_levels}")
        log.debug(f"resolved naked modules (-n): {self.naked}")

    def install_package(self):
        if self.installer.local_install_dir:
            # Nothing to install: the environment is the input.
            return
        # Wheels into full_dir (fallback + keeps it clean for pipdeptree)
        self.installer.install_full(self.package, self.version)
        # Source build into source_dir (better symbols for bridge detection)
        self.installer.install_full_from_deps(
            self.package, self.version, deps=[])

    def existing_bridges_path(self):
        """The bridges file to read: the new path, or the old one."""
        return paths.existing_or_legacy(
            self.bridges_path, self.legacy_bridges_path,
            f"bridges of {self.package}:{self.version}")

    def generate_bridges(self, force=False):
        log.info(f"Generating bridges for {self.package}:{self.version}")
        existing = self.existing_bridges_path()
        if os.path.exists(existing) and not self.installer.always \
                and not force:
            if self.gc_heap and not made_with_gc_heap(existing):
                log.info(f"Bridges file at {existing} was made without the "
                         f"GC heap scan — walking again")
            else:
                log.info(f"Bridges file already exists at {existing} — "
                         f"skipping")
                if self.static_scan:
                    self.add_static_scan(only_if_missing=True)
                return

        utils.create_dir(self.bridges_dir)

        # A package with no package dirs and no naked modules (e.g. a
        # single-file pure-Python module like six) has nothing to analyze
        # and cannot contain bridges: emit an empty result.
        if self.top_levels is None and self.naked is None:
            log.info("No package dirs or naked modules — writing empty "
                     "bridges (pure-Python single-module package)")
            empty = {
                "objects_examined": 0,
                "callable_objects": 0,
                "foreign_callable_objects": 0,
                "duration_sec": 0,
                "count": 0,
                "modules": [],
                "jump_libs": [],
                "lib_shas": {},
                "bridges": [],
                "gc_heap": self.gc_heap,
            }
            if self.static_scan:
                empty['static'] = {'added': 0, 'agreed': 0, 'complete': True,
                                   'failed': {}, 'other_binary': [],
                                   'modules': [], 'rejected': {}}
            with open(self.bridges_path, 'w') as f:
                json.dump(empty, f, indent=2)
            return

        base_d = self._base_dir()
        cmd = [
            sys.executable, '-m', 'pyxray.object_layout',
            '-o', self.bridges_path,
            '-s', base_d,
            '-u', f"{utils.normalize_name(self.package)}___{self.version}",
            '-l', 'debug'
        ]
        if not self.gc_heap:
            cmd.append('--no-gc-heap')

        if self.top_levels is not None:
            cmd.append('-p')
            cmd.extend(self.top_levels)
            log.info(f"Package dirs (-p): {len(self.top_levels)} entries")
            for p in self.top_levels:
                log.debug(f"    -p {p}")
        else:
            log.info("No package dirs (-p) to analyze")

        if self.naked is not None:
            cmd.append('-n')
            cmd.extend(self.naked)
            log.info(f"Naked modules (-n): {len(self.naked)} entries")
            for n in self.naked:
                log.debug(f"    -n {n}")
        else:
            log.info("No naked modules (-n) to analyze")

        utils.run_cmd_checked(cmd, timeout=None)
        if self.static_scan:
            self.add_static_scan()

    def _pkg_uuid(self):
        return f"{utils.normalize_name(self.package)}___{self.version}"

    def _module_files(self):
        """The extension modules under the package's dirs and its naked
        modules: the files the walk was pointed at."""
        from pyxray import static_bridges
        files = []
        for p in list(self.top_levels or []) + list(self.naked or []):
            files += static_bridges.find_modules(p)
        return sorted(set(files))

    def add_static_scan(self, only_if_missing=False):
        """Read the binding tables of the package's extension modules and
        add what the walk did not reach to its bridges file. Needs the
        top-level paths resolved. `only_if_missing`: leave a file that
        already carries a `static` section alone."""
        from pyxray import static_bridges
        path = self.existing_bridges_path()
        if not os.path.exists(path):
            return
        with open(path) as f:
            data = json.load(f)
        if only_if_missing and data.get('static', {}).get('complete'):
            return
        if self.top_levels is None and self.naked is None \
                and (self._top_level_names or self._naked_names):
            log.warning(f"Static scan of {self.package}:{self.version} "
                        f"skipped: its top-level names did not resolve "
                        f"under {self._base_dir()}")
            return
        base_d = self._base_dir()
        uuid = self._pkg_uuid()
        files = self._module_files()
        log.info(f"Static scan of {len(files)} extension module(s) of "
                 f"{self.package}:{self.version}")
        st = static_bridges.scan(files, root=base_d, pkg_uuid=uuid)
        import_names = {}
        for m in data.get('modules', []):
            rel = os.path.relpath(m['path'], start=base_d)
            import_names[os.path.join(uuid, rel)] = m['import_name']
        summary = static_bridges.union(data, st, import_names)
        with open(path, 'w') as f:
            json.dump(data, f, indent=2)
        log.info(f"Static scan: {summary['agreed']} rows the walk had, "
                 f"{summary['added']} added"
                 + (f", {len(summary['failed'])} file(s) not read"
                    if summary['failed'] else '')
                 + f" -> {path}")

    def ensure_static_scan(self):
        """Add the static scan to an existing bridges file that lacks it
        (a file the walk wrote with --no-static-scan)."""
        path = self.existing_bridges_path()
        if not os.path.exists(path):
            return
        with open(path) as f:
            if json.load(f).get('static', {}).get('complete'):
                return
        self.find_toplevels()
        self.resolve_toplevels()
        self.add_static_scan()

    def process(self, force=False, install=True):
        """`force`: walk even when a bridges file exists (the caller found
        it stale). `install=False`: the tree is given (a run's analysis
        tree), install nothing."""
        log.info(f"=== Bridge detection: {self.package}:{self.version} ===")
        log.info(f"    Output: {self.bridges_path} (object layout analysis)")
        with utils.StageTimer(f"[1/4] Top-level discovery for {self.package}"):
            self.find_toplevels()
        with utils.StageTimer(f"[2/4] Install {self.package}:{self.version}"):
            if install:
                self.install_package()
        with utils.StageTimer(f"[3/4] Resolve top-level paths"):
            self.resolve_toplevels()
            if self.top_levels is None and self.naked is None \
               and (self._top_level_names or self._naked_names):
                base_d = self._base_dir()
                if self.analysis_tree or self.installer.local_install_dir \
                        or self.installer.app_dir:
                    # The tree was supplied by the caller (a deployed
                    # environment, an application directory, or debug builds
                    # made for this run). Deleting it would destroy inputs
                    # this run does not own — it once wiped a 795 MB source
                    # tree between two stages of the same scan.
                    raise PyXrayError(
                        f"top-level names {self._top_level_names} of "
                        f"{self.package}:{self.version} are not in {base_d}; "
                        f"refusing to reinstall over a directory PyXray did "
                        f"not create")
                log.warning(
                    f"Stale install at {base_d} — "
                    f"top-level names from solo install could not be "
                    f"resolved. Reinstalling.")
                shutil.rmtree(base_d, ignore_errors=True)
                self.install_package()
                self.resolve_toplevels()
        with utils.StageTimer(f"[4/4] Object layout bridge detection"):
            self.generate_bridges(force=force)


def made_with_gc_heap(path):
    """True when the bridges file at `path` says its walk ran the GC heap
    scan, or lists no extension module at all (a pure-Python package: the
    scan has nothing to add). A file written before the scan was
    recorded, or with --no-gc-heap, says nothing or False: a run wanting
    the scan's rows walks it again."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return False
    if not data.get('modules') and not data.get('lib_shas'):
        return True
    return bool(data.get('gc_heap'))


def do_single(pkg_spec, git_root, installer, analysis_tree=None,
              static_scan=True, gc_heap=True):
    name, version = utils.pkg_name_to_tuple(pkg_spec)
    BridgeDetector(name, version, git_root, installer,
                   analysis_tree=analysis_tree,
                   static_scan=static_scan, gc_heap=gc_heap).process()
