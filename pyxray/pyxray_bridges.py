import os
import sys
import json
import shutil
import logging
from pathlib import Path

from pyxray import utils
from pyxray.utils import PyXrayError, namesnip
from pyxray.installer import PackageInstaller

log = logging.getLogger(__name__)


class BridgeDetector:
    def __init__(self, package, version, git_root, installer):
        self.package = package
        self.version = version
        self.git_root = git_root
        self.installer = installer
        self.namesnip = namesnip(package, version)

        self.sb_root = os.path.join(git_root, 'data/star_bridges')
        self.sb_dir = os.path.join(self.sb_root, self.namesnip)
        self.sb_path = os.path.join(self.sb_dir, 'starbridges.json')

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
        """Return source_dir if it exists, otherwise full_dir."""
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
        # Wheels into full_dir (fallback + keeps it clean for pipdeptree)
        self.installer.install_full(self.package, self.version)
        # Source build into source_dir (better symbols for bridge detection)
        self.installer.install_full_from_deps(
            self.package, self.version, deps=[])

    def generate_starbridges(self):
        log.info(f"Generating starbridges for {self.package}:{self.version}")
        if os.path.exists(self.sb_path) and not self.installer.always:
            log.info(f"Bridges file already exists at {self.sb_path} — skipping")
            return

        utils.create_dir(self.sb_dir)

        # A package with no package dirs and no naked modules (e.g. a
        # single-file pure-Python module like six) has nothing to analyze
        # and cannot contain bridges: emit an empty result.
        if self.top_levels is None and self.naked is None:
            log.info("No package dirs or naked modules — writing empty "
                     "starbridges (pure-Python single-module package)")
            empty = {
                "objects_examined": 0,
                "callable_objects": 0,
                "foreign_callable_objects": 0,
                "duration_sec": 0,
                "count": 0,
                "modules": [],
                "jump_libs": [],
                "bridges": [],
            }
            with open(self.sb_path, 'w') as f:
                json.dump(empty, f, indent=2)
            return

        base_d = self._base_dir()
        cmd = [
            sys.executable, '-m', 'pyxray.analyze_separate_so',
            '-o', self.sb_path,
            '-s', base_d,
            '-l', 'debug'
        ]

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

    def process(self):
        log.info(f"=== Star-bridge detection: {self.package}:{self.version} ===")
        log.info(f"    Output: data/star_bridges/ (object layout analysis)")
        with utils.StageTimer(f"[1/4] Top-level discovery for {self.package}"):
            self.find_toplevels()
        with utils.StageTimer(f"[2/4] Install {self.package}:{self.version}"):
            self.install_package()
        with utils.StageTimer(f"[3/4] Resolve top-level paths"):
            self.resolve_toplevels()
            if self.top_levels is None and self.naked is None \
               and (self._top_level_names or self._naked_names):
                base_d = self._base_dir()
                log.warning(
                    f"Stale install at {base_d} — "
                    f"top-level names from solo install could not be "
                    f"resolved. Reinstalling.")
                shutil.rmtree(base_d, ignore_errors=True)
                self.install_package()
                self.resolve_toplevels()
        with utils.StageTimer(f"[4/4] Object layout bridge detection"):
            self.generate_starbridges()


def do_single(pkg_spec, git_root, installer):
    name, version = utils.pkg_name_to_tuple(pkg_spec)
    BridgeDetector(name, version, git_root, installer).process()
