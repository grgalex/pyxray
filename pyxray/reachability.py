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
    def __init__(self, git_root, always=False, target_package=None,
                 run_label='wheels'):
        self.run_label = run_label
        self.always = always
        self.git_root = git_root
        self.target_package = target_package
        self.runs_root = os.path.join(git_root, 'data', 'runs')
        self.cg_paths = []
        self.cg2out = {}
        self.cg2pkg = {}

    def find_callgraphs(self):
        if self.target_package:
            name, version = utils.pkg_name_to_tuple(self.target_package)
            rd = utils.run_dir(self.git_root, name, version, self.run_label)
            inpath = utils.xlcg_path(rd)
            if os.path.exists(inpath):
                self.cg_paths = [inpath]
                self.cg2out[inpath] = os.path.join(
                    rd, 'reached_cg', 'reached.json')
                self.cg2pkg[inpath] = self.target_package
            else:
                log.warning(f"No unified CG found at {inpath}")
            return

        # Every run in this data directory: data/runs/<c>/<name>/<ver>/<label>/
        for path in list(Path(self.runs_root).rglob('xlcg/xlcg.json')) + list(Path(self.runs_root).rglob('unified_cg/unified.json')):
            inpath = str(path)
            rd = os.path.dirname(os.path.dirname(inpath))
            rel = os.path.relpath(rd, start=self.runs_root).split('/')
            if len(rel) != 4:
                log.warning(f"Unexpected run path {rd}; skipping")
                continue
            self.cg_paths.append(inpath)
            self.cg2out[inpath] = os.path.join(rd, 'reached_cg', 'reached.json')
            self.cg2pkg[inpath] = f"{rel[1]}:{rel[2]}"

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
