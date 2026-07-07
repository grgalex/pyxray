import os
import logging
from pathlib import Path

from pyxray import utils
from pyxray.utils import namesnip
from pyxray import reach_sane

log = logging.getLogger(__name__)


class ReachabilityAnalyzer:
    """Run reachability analysis on unified call graphs.

    If target_package is given (name:version), only process that package.
    Otherwise, process all unified CGs found.
    """
    def __init__(self, git_root, always=False, target_package=None):
        self.always = always
        self.git_root = git_root
        self.target_package = target_package
        self.unified_cg_root = os.path.join(
            git_root, 'data/unified_cg/pypi')
        self.reached_cg_root = os.path.join(
            git_root, 'data/reached_cg/pypi')
        self.cg_paths = []
        self.cg2out = {}
        self.cg2pkg = {}

    def find_callgraphs(self):
        if self.target_package:
            name, version = utils.pkg_name_to_tuple(self.target_package)
            snip = namesnip(name, version)
            inpath = os.path.join(
                self.unified_cg_root, snip, 'unified.json')
            if os.path.exists(inpath):
                self.cg_paths = [inpath]
                outpath = os.path.join(
                    self.reached_cg_root, snip, 'reached.json')
                self.cg2out[inpath] = outpath
                self.cg2pkg[inpath] = self.target_package
            else:
                log.warning(f"No unified CG found at {inpath}")
            return

        # Process all
        self.cg_paths = [
            str(path) for path in Path(self.unified_cg_root).rglob("*")
            if path.is_file()
            and path.name == 'unified.json'
            and '/apps/' not in str(path)]

        for inpath in self.cg_paths:
            rel = os.path.relpath(
                os.path.dirname(inpath), start=self.unified_cg_root)
            outpath = os.path.join(
                self.reached_cg_root, rel, 'reached.json')
            self.cg2out[inpath] = outpath
            parts = rel.split('/')
            name = parts[1]
            version = parts[2]
            self.cg2pkg[inpath] = f"{name}:{version}"

    def process(self):
        self.find_callgraphs()
        log.info(f'Found {len(self.cg_paths)} unified CG(s) to process')

        for cg in self.cg_paths:
            outpath = self.cg2out[cg]
            pkg = self.cg2pkg[cg]
            if os.path.exists(outpath) and not self.always:
                log.info(f'Reached CG for {pkg} exists at {outpath} — '
                         f'skipping')
                continue
            utils.create_dir(os.path.dirname(outpath))
            log.info(f'Running reachability for {pkg}')
            reacher = reach_sane.ReachabilityDetector(
                pkg, cg, outpath, False)
            reacher.reach()
