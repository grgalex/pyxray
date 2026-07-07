"""Bridge reachability analysis for PyXray.

Computes which native functions are reachable from ALL Python-to-native
bridges detected via object layout analysis. Unlike xlcg (which only
captures bridges invoked in the Python call graph), bridge-reach starts
from every detected bridge, giving a complete picture of the native
reachability surface.

Pipeline:
  [1/5] Star bridge detection   (BridgeDetector.process() -- cached)
  [2/5] Load bridges            (parse starbridges.json)
  [3/5] Library discovery        (glob .so in full_dir -- main pkg only)
  [4/5] Binary CG generation    (Ghidra via ghidra_callgraph -- cached)
  [5/5] Stitch + reachability    (NetworkX DiGraph -- DFS from bridge entries)

Output: data/bridge_reach/<snip>/bridge_reach.json
"""

import os
import sys
import json
import signal
import logging
import tempfile
import threading
import subprocess
import concurrent.futures
from pathlib import Path

import networkx as nx

from pyxray import utils
from pyxray.utils import PyXrayError, namesnip
from pyxray.pyxray_bridges import BridgeDetector

log = logging.getLogger(__name__)


class BridgeReachAnalyzer:
    def __init__(self, name, version, git_root, installer,
                 binary_always=False, jobs=1):
        self.name = name
        self.version = version
        self.git_root = git_root
        self.installer = installer
        self.binary_always = binary_always
        self.jobs = jobs
        self.snip = namesnip(name, version)

        # Star bridges (shared cache with 'pyxray bridges')
        self.sb_path = os.path.join(
            git_root, 'data', 'star_bridges', self.snip,
            'starbridges.json')

        # Binary call graphs (shared cache with 'pyxray xlcg')
        self.bcg_root = os.path.join(git_root, 'data', 'binary_callgraphs')

        # Output
        self.output_dir = os.path.join(
            git_root, 'data', 'bridge_reach', self.snip)
        self.output_path = os.path.join(
            self.output_dir, 'bridge_reach.json')

        self.bridges = []
        self.libs = []
        self.lib2bcg = {}

        # Track active subprocesses for cleanup on interrupt
        self._active_procs = []
        self._proc_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Stage 1: Star bridge detection
    # ------------------------------------------------------------------

    def detect_bridges(self):
        """Run star bridge detection if starbridges.json doesn't exist."""
        if os.path.exists(self.sb_path) and not self.installer.always:
            log.info(f"Star bridges exist at {self.sb_path} -- reusing")
            return
        sbs = BridgeDetector(self.name, self.version, self.git_root, self.installer)
        sbs.process()

    # ------------------------------------------------------------------
    # Stage 2: Load bridges
    # ------------------------------------------------------------------

    def load_bridges(self):
        """Parse starbridges.json into self.bridges."""
        if not os.path.exists(self.sb_path):
            raise PyXrayError(
                f"Star bridges not found at {self.sb_path}. "
                f"Run 'pyxray bridges {self.name}:{self.version}' first.")
        with open(self.sb_path) as f:
            data = json.load(f)
        self.bridges = data.get('bridges', [])
        log.info(f"Loaded {len(self.bridges)} bridges")

    # ------------------------------------------------------------------
    # Stage 3: Library discovery
    # ------------------------------------------------------------------

    def _base_dir(self):
        """Return source_dir if it exists, otherwise full_dir."""
        source_d = self.installer.source_dir(self.name, self.version)
        if os.path.isdir(source_d):
            return source_d
        return self.installer.full_dir(self.name, self.version)

    def find_all_libs(self):
        """Glob **/*.so in source_dir or full_dir (main package only)."""
        base_d = self._base_dir()
        if not os.path.exists(base_d):
            raise PyXrayError(
                f"Install directory not found at {base_d}. "
                f"Run 'pyxray bridges {self.name}:{self.version}' first.")
        root = Path(base_d)
        all_abs = [
            p.resolve().as_posix().strip() for p in root.glob("**/*")
            if p.suffix == ".so" or ".so." in p.name]
        self.libs = [os.path.relpath(p, start=base_d) for p in all_abs]
        log.info(f"Discovered {len(self.libs)} shared libraries")

    # ------------------------------------------------------------------
    # Stage 4: Binary CG generation (Ghidra)
    # ------------------------------------------------------------------

    def _kill_active_procs(self):
        """Kill all tracked child processes and their process groups."""
        with self._proc_lock:
            for proc in self._active_procs:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except (OSError, ProcessLookupError):
                    pass
            self._active_procs.clear()

    def _do_bincg_single(self, lib, binary_path, output_path):
        """Generate binary CG for a single .so via Ghidra."""
        if os.path.exists(output_path) and not self.binary_always:
            utils.bincg_add_fun_suffix(lib, output_path)
            log.info(f"Binary CG for {lib} exists -- skipping")
            return

        with tempfile.TemporaryDirectory() as temp_dir:
            cmd = [
                sys.executable, '-m', 'ghidra_callgraph',
                "-i", binary_path,
                "-o", output_path,
                "-d", temp_dir,
                "-n", lib,
            ]
            log.debug(cmd)
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, start_new_session=True)
            with self._proc_lock:
                self._active_procs.append(proc)
            try:
                out, err = proc.communicate()
                ret = proc.returncode
                log.debug(out)
                log.debug(err)
                if ret != 0:
                    cmd_str = ' '.join(str(o) for o in cmd[:4])
                    raise PyXrayError(
                        f"Command failed (exit {ret}): "
                        f"{cmd_str}\n{err[:500]}")
            finally:
                with self._proc_lock:
                    if proc in self._active_procs:
                        self._active_procs.remove(proc)

        utils.bincg_add_fun_suffix(lib, output_path)
        log.info(f"Generated binary CG for {lib}")

    def generate_binary_cgs(self):
        """Run Ghidra on each .so (ThreadPoolExecutor, cached)."""
        base_d = self._base_dir()
        tasks = []

        for lib in self.libs:
            binary_path = os.path.join(base_d, lib)
            bcg_path = os.path.join(
                self.bcg_root, self.snip, lib + '.json')
            self.lib2bcg[lib] = bcg_path
            tasks.append((lib, binary_path, bcg_path))

        # Pre-create all output directories before spawning threads
        # to avoid race conditions in concurrent mkdir calls
        for _, _, bcg_path in tasks:
            utils.create_dir(os.path.dirname(bcg_path))

        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.jobs)
        futures = {
            executor.submit(
                self._do_bincg_single, lib, bp, op): lib
            for lib, bp, op in tasks
        }
        try:
            for future in concurrent.futures.as_completed(futures):
                lib = futures[future]
                try:
                    future.result()
                except Exception as e:
                    log.error(f"Binary CG failed for {lib}: {e}")
        except KeyboardInterrupt:
            log.warning("Interrupted -- terminating Ghidra processes")
            self._kill_active_procs()
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        else:
            executor.shutdown(wait=True)

    # ------------------------------------------------------------------
    # Stage 5: Stitch + reachability
    # ------------------------------------------------------------------

    def stitch_and_reach(self):
        """Build graph from binary CGs, connect bridges, DFS, write output."""
        graph = nx.DiGraph()
        node_to_id = {}
        id_to_attrs = {}
        next_id = 0

        def get_or_add(key, attrs):
            nonlocal next_id
            if key in node_to_id:
                return node_to_id[key]
            nid = next_id
            next_id += 1
            node_to_id[key] = nid
            id_to_attrs[nid] = attrs
            graph.add_node(nid)
            return nid

        # Load all binary CGs into the graph
        for lib, bcg_path in self.lib2bcg.items():
            if not os.path.exists(bcg_path):
                log.warning(f"Binary CG missing for {lib}: {bcg_path}")
                continue
            with open(bcg_path) as f:
                bcg = json.load(f)

            old2name = {}
            for k, v in bcg['nodes'].items():
                name = v['name']
                old2name[int(k)] = name
                get_or_add((name, lib), {'name': name, 'library': lib})

            for edge in bcg['edges']:
                src_name = old2name[edge[0]]
                dst_name = old2name[edge[1]]
                src_id = node_to_id.get((src_name, lib))
                dst_id = node_to_id.get((dst_name, lib))
                if src_id is not None and dst_id is not None:
                    graph.add_edge(src_id, dst_id)

        # Create bridge entry nodes and connect to binary targets
        entry_ids = set()
        pkg_prefix = (
            f"{utils.normalize_name(self.name)}___{self.version}/")

        for bridge in self.bridges:
            pyname = bridge['pyname']
            cfunc = bridge['cfunc']
            lib_raw = bridge['library']

            # Strip pkg___ver/ prefix to get relative lib path
            if lib_raw.startswith(pkg_prefix):
                lib_rel = lib_raw[len(pkg_prefix):]
            else:
                lib_rel = '/'.join(lib_raw.split('/')[1:])

            # Create entry node
            entry_id = get_or_add(
                ("entry", pyname),
                {'name': pyname, 'type': 'bridge_entry'})
            entry_ids.add(entry_id)

            # Connect to matching binary node
            target_key = (cfunc, lib_rel)
            if target_key in node_to_id:
                graph.add_edge(entry_id, node_to_id[target_key])
            else:
                # Fallback: search across all libraries
                matched = False
                for lib in self.libs:
                    alt_key = (cfunc, lib)
                    if alt_key in node_to_id:
                        graph.add_edge(entry_id, node_to_id[alt_key])
                        matched = True
                        break
                if not matched:
                    log.debug(
                        f"No binary node for bridge "
                        f"{pyname} -> {cfunc} in {lib_rel}")

        # DFS reachability from all bridge entries
        reachable = set()
        for eid in entry_ids:
            reachable.add(eid)
            reachable.update(nx.descendants(graph, eid))

        # Build output
        out_nodes = {}
        out_edges = []
        for nid in sorted(reachable):
            out_nodes[str(nid)] = id_to_attrs[nid]
        for u, v in graph.edges():
            if u in reachable and v in reachable:
                out_edges.append([u, v])

        result = {
            'package': f"{self.name}:{self.version}",
            'bridge_count': len(self.bridges),
            'reachable_node_count': len(out_nodes),
            'reachable_edge_count': len(out_edges),
            'nodes': out_nodes,
            'edges': out_edges,
        }

        utils.create_dir(self.output_dir)
        with open(self.output_path, 'w') as f:
            json.dump(result, f, indent=2)

        log.info(f"Bridge reachability: {len(self.bridges)} bridges, "
                 f"{len(out_nodes)} reachable nodes, "
                 f"{len(out_edges)} reachable edges")

    # ------------------------------------------------------------------
    # Orchestrator
    # ------------------------------------------------------------------

    def process(self):
        """Run the full bridge reachability pipeline."""
        if os.path.exists(self.output_path) and not self.installer.always:
            log.info(
                f"Bridge reachability exists at "
                f"{self.output_path} -- skipping")
            return

        log.info(f"=== Bridge reachability: {self.name}:{self.version} ===")

        with utils.StageTimer(
                f"[1/5] Star bridge detection for {self.name}"):
            self.detect_bridges()

        with utils.StageTimer(f"[2/5] Load bridges"):
            self.load_bridges()

        if not self.bridges:
            log.info("No bridges found -- nothing to analyze")
            utils.create_dir(self.output_dir)
            with open(self.output_path, 'w') as f:
                json.dump({
                    'package': f"{self.name}:{self.version}",
                    'bridge_count': 0,
                    'reachable_node_count': 0,
                    'reachable_edge_count': 0,
                    'nodes': {},
                    'edges': [],
                }, f, indent=2)
            return

        with utils.StageTimer(f"[3/5] Library discovery"):
            self.find_all_libs()

        with utils.StageTimer(f"[4/5] Binary CG generation (Ghidra)"):
            self.generate_binary_cgs()

        with utils.StageTimer(f"[5/5] Stitch + reachability"):
            self.stitch_and_reach()

        log.info(
            f"=== Bridge reachability complete: {self.output_path} ===")
