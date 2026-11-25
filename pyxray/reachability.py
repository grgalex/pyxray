import os
import re
import json
import logging
from pathlib import Path

import networkx as nx

from pyxray import utils

from pyxray import paths
from pyxray.utils import namesnip

log = logging.getLogger(__name__)


class ReachabilityDetector:
    def __init__(self, package, unified_cg_path, output, fasten):
        self.package = package
        self.fasten = fasten
        if ':' in self.package:
            self.pypi = True
        elif '/' in self.package:
            self.pypi = False
            self.package = package + ':1'
        else:
            log.error(f'Unrecognized package naming format: {self.package}')
            raise ValueError(f'Unrecognized package naming format: {self.package}')

        self.unified_cg_path = unified_cg_path
        if not os.path.exists(unified_cg_path):
            raise ValueError(f'No file exists at {self.unified_cg_path}. Aborting...')

        self.output = output

        self.graph = None
        self.entrypoints = None
        self.reachable_idxs = set()

        self.final_callgraph = {'nodes': {}, 'edges': []}
        self.n2idx = {}
        self.idx2n = {}
        self.n2pkg = {}


    def generate_final_callgraph(self):
        for idx, v in self.callgraph['nodes'].items():
            if int(idx) in self.reachable_idxs:
                self.final_callgraph['nodes'][idx] = self.callgraph['nodes'][idx]
        for e in self.callgraph['edges']:
            src = e[0]
            dst = e[1]
            if src in self.reachable_idxs and dst in self.reachable_idxs:
                self.final_callgraph['edges'].append(e)
            elif (src in self.reachable_idxs and not dst in self.reachable_idxs):
                log.warning(f'dst of edge {e} is not in reachable nodes while src is')


    def load_callgraph(self):
        with open(self.unified_cg_path, 'r') as infile:
            self.callgraph = json.loads(infile.read())

    def calculate_reachable(self):
        for idx in self.entrypoints:
            idxs = nx.descendants(self.graph, idx)
            self.reachable_idxs.update(idxs)
            self.reachable_idxs.add(idx)

    def find_entrypoints(self):
        entrypoints=set()
        pkg_name = self.package.split(':')[0]

        for n, p in self.n2pkg.items():
            if p == self.package:
                entrypoints.add(self.n2idx[n])
            elif p.split(':')[0] == pkg_name:
                entrypoints.add(self.n2idx[n])

        self.entrypoints = entrypoints


    def uri2package_fasten(self, text):
        match = re.search(r'!(.+?)\$([^/]+)/', text)
        if match:
            name = match.group(1)
            version = match.group(2)
        else:
            log.error(f"Could not parse URI {uri}")
            return -1

        return(name,version)

    def create_graph(self):
        graph = nx.DiGraph()
        for idxstr, v in self.callgraph["nodes"].items():
            idx = int(idxstr)
            name = v["name"]
            library = v.get('library', None)
            uri = (name, library)

            if library is None:
                if 'package' not in v.keys():
                    log.error(f'node with idx {idx} and value {v} has neither library nor package')
                    raise RuntimeError
                pkg = v["package"]
                self.n2pkg[name] = pkg

            self.idx2n[idx] = name
            self.n2idx[name] = idx
            graph.add_node(idx)

        self.graph = graph

        for edge in self.callgraph["edges"]:
            graph.add_edge(edge[0], edge[1])

    def reach(self):
        self.load_callgraph()
        self.create_graph()
        self.find_entrypoints()
        log.info(f'Entrypoints for {self.package}: {len(self.entrypoints)}')
        self.calculate_reachable()
        self.generate_final_callgraph()

        if self.output is not None:
            with open(self.output, 'w') as outfile:
                outfile.write(json.dumps(self.final_callgraph, indent=2))
            log.info(f'Wrote reached callgraph to {self.output}')
        else:
            log.info(json.dumps(self.final_callgraph, indent=2))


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
            rd = paths.run_dir(self.git_root, name, version, self.run_label)
            inpath = paths.xlcg_path(rd)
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
            reacher = ReachabilityDetector(
                pkg, cg, outpath, False)
            reacher.reach()
