"""Bridge reachability analysis for PyXray.

Computes which native functions are reachable from ALL Python-to-native
bridges detected via object layout analysis. Unlike xlcg (which only
captures bridges invoked in the Python call graph), bridge-reach starts
from every detected bridge, giving a complete picture of the native
reachability surface.

Pipeline:
  [1/5] Bridge detection        (BridgeDetector.process() -- cached)
  [2/5] Load bridges            (parse the package's bridges.json)
  [3/5] Library discovery        (glob .so in full_dir -- main pkg only)
  [4/5] Binary CG generation    (Ghidra via ghidra_callgraph -- cached)
  [5/5] Stitch + reachability    (NetworkX DiGraph -- DFS from bridge entries,
                                 native-to-native calls resolved across
                                 libraries by DT_NEEDED, see native_link.py)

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
from collections import deque
from pathlib import Path

import networkx as nx

from pyxray import utils

from pyxray import paths

from pyxray import ghidra
from pyxray import native_link
from pyxray.utils import PyXrayError, namesnip
from pyxray.bridges import BridgeDetector, made_with_gc_heap

log = logging.getLogger(__name__)


class BridgeReachAnalyzer:
    def __init__(self, name, version, git_root, installer,
                 binary_always=False, jobs=1, analysis_of=None,
                 static_scan=True, gc_heap=True):
        self.name = name
        self.version = version
        self.git_root = git_root
        self.installer = installer
        self.binary_always = binary_always
        self.jobs = jobs
        # Entry points include the rows the static scan added to the
        # package's bridges; --no-static-scan leaves them out
        self.static_scan = static_scan
        # and the rows only the GC heap scan found; --no-gc-heap skips the
        # scan and leaves them out
        self.gc_heap = gc_heap
        self.snip = namesnip(name, version)

        # The package's bridges (shared with 'pyxray bridges' and xlcg)
        self.bridges_path = paths.package_bridges_path(
            git_root, name, version)
        self.legacy_bridges_path = paths.legacy_package_bridges_path(
            git_root, name, version)

        # Binary call graphs: the same cache as 'pyxray xlcg', keyed by
        # origin (from-wheel / from-source), owning package and the sha256 of
        # the exact file analysed (paths.binary_cg_path). A run that already
        # produced the XLCG therefore costs bridge-reach no Ghidra at all.
        #
        # analysis_of = "<name>:<version>" of a completed run whose analysis
        # tree (deployed files, with --syms-from-source substitutions) and
        # package map decide which binaries are this package's and which file
        # each one really is. Without it the deployed files under the install
        # dir are analysed as they are.
        self.analysis_of = analysis_of
        self.analysis_tree = None
        self.run_d = None
        self.first_comp2pkg = {}
        if analysis_of:
            tname, tver = analysis_of.split(':', 1)
            run_d = self.run_d = paths.run_dir(
                git_root, tname, tver, installer.run_label)
            tree = paths.analysis_tree_path(git_root, analysis_of,
                                            installer.run_label)
            fc = os.path.join(run_d, 'first_comp2pkg.json')
            if not os.path.isdir(tree):
                raise PyXrayError(
                    f"--analysis-of {analysis_of}: no analysis tree at {tree} "
                    f"(run 'pyxray xlcg' for it first, same --run-label)")
            self.analysis_tree = tree
            if os.path.exists(fc):
                with open(fc) as f:
                    self.first_comp2pkg = json.load(f)

        # Output
        self.output_dir = os.path.join(
            git_root, 'data', 'bridge_reach', self.snip)
        self.output_path = os.path.join(
            self.output_dir, 'bridge_reach.json')

        self.bridges = []
        self.bridge_lib_shas = {}
        self.libs = []
        self.lib2bcg = {}
        self.lib2sha = {}

        # Track active subprocesses for cleanup on interrupt
        self._active_procs = []
        self._proc_lock = threading.Lock()

    # ------------------------------------------------------------------
    # Stage 1: Bridge detection
    # ------------------------------------------------------------------

    def detect_bridges(self):
        """Run bridge detection if the package has no bridges file."""
        path = self.existing_bridges_path()
        if os.path.exists(path) and not self.installer.always \
                and (made_with_gc_heap(path) or not self.gc_heap):
            log.info(f"Bridges exist at {path} -- reusing")
            if self.static_scan:
                BridgeDetector(self.name, self.version, self.git_root,
                               self.installer,
                               analysis_tree=self.analysis_tree,
                               static_scan=True).ensure_static_scan()
            return
        # no file, or one made without the GC heap scan this run wants:
        # the detector walks again
        detector = BridgeDetector(self.name, self.version, self.git_root,
                                  self.installer,
                                  analysis_tree=self.analysis_tree,
                                  static_scan=self.static_scan,
                                  gc_heap=self.gc_heap)
        detector.process()

    def existing_bridges_path(self):
        return paths.existing_or_legacy(
            self.bridges_path, self.legacy_bridges_path,
            f"bridges of {self.name}:{self.version}")

    # ------------------------------------------------------------------
    # Stage 2: Load bridges
    # ------------------------------------------------------------------

    def load_bridges(self):
        """Parse the package's bridges.json into self.bridges."""
        path = self.existing_bridges_path()
        if not os.path.exists(path):
            raise PyXrayError(
                f"Bridges not found at {path}. "
                f"Run 'pyxray bridges {self.name}:{self.version}' first.")
        with open(path) as f:
            data = json.load(f)
        rows = data.get('bridges', [])
        static_scan = getattr(self, 'static_scan', False)
        gc_heap = getattr(self, 'gc_heap', False)
        self.bridges = [b for b in rows
                        if (static_scan or not b.get('static'))
                        and (gc_heap or not b.get('gc'))]
        self.bridge_lib_shas = data.get('lib_shas', {}) or {}
        left_out = len(rows) - len(self.bridges)
        log.info(f"Loaded {len(self.bridges)} bridges"
                 + (f" ({left_out} rows left out: --no-static-scan, "
                    f"--no-gc-heap)" if left_out else ''))

    # ------------------------------------------------------------------
    # Stage 3: Library discovery
    # ------------------------------------------------------------------

    def _base_dir(self):
        """The tree whose binaries are analysed: the run's analysis tree when
        --analysis-of names one, else source_dir if it exists, else full_dir."""
        if self.analysis_tree:
            return self.analysis_tree
        source_d = self.installer.source_dir(self.name, self.version)
        if os.path.isdir(source_d):
            return source_d
        return self.installer.full_dir(self.name, self.version)

    def _owns(self, lib):
        """Is this library the package's own (by the run's package map)?"""
        if not self.first_comp2pkg:
            return True
        owner = self.first_comp2pkg.get(lib.split('/')[0])
        if not owner:
            return False
        oname = owner.split(':', 1)[0]
        return utils.normalize_pkg_name(oname) == utils.normalize_pkg_name(self.name) \
            if hasattr(utils, 'normalize_pkg_name') else \
            oname.lower().replace('_', '-') == self.name.lower().replace('_', '-')

    def find_all_libs(self):
        """Glob **/*.so in source_dir or full_dir (main package only)."""
        base_d = self._base_dir()
        if not os.path.exists(base_d):
            raise PyXrayError(
                f"Install directory not found at {base_d}. "
                f"Run 'pyxray bridges {self.name}:{self.version}' first.")
        libs = []
        for dirpath, _dirs, files in os.walk(base_d, followlinks=True):
            for fn in files:
                if fn.endswith('.so') or '.so.' in fn:
                    libs.append(os.path.relpath(os.path.join(dirpath, fn), base_d))
        libs = sorted(set(libs))
        if self.first_comp2pkg:
            own = [l for l in libs if self._owns(l)]
            log.info(f"Discovered {len(libs)} shared libraries in the analysis "
                     f"tree, {len(own)} belong to {self.name}")
            libs = own
        else:
            log.info(f"Discovered {len(libs)} shared libraries")
        self.libs = libs

    def plan_binary_cgs(self):
        """(lib, binary_path, cache_path) for every library, with the same
        cache key the XLCG stage uses: origin from-source when the analysis
        tree grafted a debug build in place of the deployed file, else
        from-wheel; the owning package from the run's package map (this
        package when there is none); the sha256 prefix of the file itself."""
        base_d = self._base_dir()
        install_root = os.path.realpath(
            self.installer.full_dir(self.name, self.version))
        tasks = []
        for lib in self.libs:
            binary_path = os.path.join(base_d, lib)
            real = os.path.realpath(binary_path)
            origin = 'from-wheel'
            if self.analysis_tree and not (real + '/').startswith(install_root + '/') \
                    and real != os.path.realpath(os.path.join(install_root, lib)):
                origin = 'from-source'
            owner = self.first_comp2pkg.get(lib.split('/')[0]) if self.first_comp2pkg else None
            if owner and ':' in owner:
                pkg, ver = owner.split(':', 1)
            else:
                pkg, ver = self.name, self.version
            digest = utils.sha256_file(binary_path)
            self.lib2sha[lib] = digest
            bcg_path = paths.binary_cg_path(self.git_root, origin, pkg, ver,
                                            lib, digest[:12])
            tasks.append((lib, binary_path, bcg_path))
        return tasks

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
            ghidra.add_fun_suffix(lib, output_path)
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

        ghidra.add_fun_suffix(lib, output_path)
        log.info(f"Generated binary CG for {lib}")

    def generate_binary_cgs(self):
        """Run Ghidra on each .so (ThreadPoolExecutor, cached)."""
        tasks = self.plan_binary_cgs()
        for lib, _bp, bcg_path in tasks:
            self.lib2bcg[lib] = bcg_path
        cached = sum(1 for _l, _b, op in tasks if os.path.exists(op))
        log.info(f"Binary CGs: {cached} of {len(tasks)} already in the cache")
        ghidra.warm_up(
            len(tasks) if self.binary_always else len(tasks) - cached,
            self.jobs)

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

    def _package_of(self, lib):
        """The distribution a library belongs to, per the run's package map;
        this package when the run has none."""
        owner = (getattr(self, 'first_comp2pkg', None) or {}).get(
            lib.split('/')[0])
        return owner or f"{self.name}:{self.version}"

    def _lib_files(self, lib):
        """(analysed file, deployed counterpart) of one package library.

        The deployed file supplies the linkage (DT_NEEDED), the analysed file
        the symbols -- see native_link.py. Both are best-effort: a unit test may
        drive the analyzer without an installer at all.
        """
        analysed = deployed = None
        try:
            analysed = os.path.join(self._base_dir(), lib)
        except (AttributeError, TypeError, PyXrayError):
            pass
        try:
            deployed = os.path.join(
                self.installer.full_dir(self.name, self.version), lib)
        except (AttributeError, TypeError):
            pass
        if analysed and not os.path.exists(analysed):
            analysed = None
        if deployed and (not os.path.exists(deployed) or deployed == analysed):
            deployed = None
        return analysed, deployed

    def system_lib_cgs(self):
        """{basename: (file, cached binary CG)} for the system libraries of the
        run's ldd closure whose call graph the cache already holds.

        The XLCG stage analysed exactly these files, keyed by basename and
        content (`paths.binary_cg_path`, 'from-system'), so a call that leaves
        the package into libc or libGL lands in a graph that is already there
        and costs no Ghidra. A system library Ghidra never ran on is left
        unresolved rather than resolved into some other library exporting the
        same name.
        """
        run_d = getattr(self, 'run_d', None)
        if not run_d:
            return {}
        path = os.path.join(run_d, 'system_deps', 'system_deps.json')
        if not os.path.exists(path):
            log.info(f"No system dependency closure at {path}: calls leaving "
                     f"the package into system libraries stay unresolved")
            return {}
        with open(path) as f:
            deps = json.load(f).get('system_deps', []) or []
        found, missing = {}, []
        for dep in deps:
            if not os.path.exists(dep):
                missing.append(dep)
                continue
            cg = paths.binary_cg_path(self.git_root, 'from-system', None, None,
                                      dep, utils.sha256_file(dep)[:12])
            if os.path.exists(cg):
                found[os.path.basename(dep)] = (dep, cg)
            else:
                missing.append(dep)
        log.info(f"System libraries with a cached call graph: {len(found)} of "
                 f"{len(deps)}")
        for dep in missing:
            log.debug(f"No cached call graph for system library {dep}")
        return found

    def link_graph(self):
        """The link graph cross-library stitching resolves through. A seam for
        tests, whose synthetic call graphs have no ELF file to read DT_NEEDED
        and the dynamic symbol table from."""
        return native_link.LinkGraph()

    def stitch_cross_library(self, graph, node_to_id, loaded, linker, syscgs,
                             load_cg):
        """Join the loaded call graphs where the dynamic linker joins them.

        Every library's graph stops at its own undefined symbols: the call from
        `cv2/cv2.abi3.so` into `opencv_python.libs/libpng16-*.so` is a node with
        no outgoing edges in cv2's graph and an exported function in libpng's,
        and nothing connected the two -- so bridge-reach reported reach into
        exactly one library of a package that ships 36, missing every vendored
        FFmpeg, Qt and OpenSSL function, which is where the CVEs are.

        Resolution is the library's own link graph and nothing else
        (`native_link.LinkGraph`): DT_NEEDED breadth-first, the package's
        libraries before the system's. A library pulled in this way is loaded
        on demand, so system libraries cost only the graphs the calls actually
        reach.
        """
        stats = {'edges': 0, 'libraries_linked': 0}
        pending = deque(sorted(loaded))
        while pending:
            lib = pending.popleft()
            for sym in linker.imported_here(lib, loaded[lib]):
                provider = linker.provider(lib, sym)
                if provider is None:
                    continue
                if provider not in loaded:
                    sysinfo = syscgs.get(provider)
                    if not sysinfo or not load_cg(provider, sysinfo[1],
                                                  'system'):
                        linker.unresolved_sonames[lib].add(provider)
                        continue
                    stats['libraries_linked'] += 1
                    pending.append(provider)
                dst = node_to_id.get((sym, provider))
                if dst is None:
                    # The library exports the symbol but its call graph has no
                    # node for it (an alias, or a data symbol): no edge to draw.
                    linker.unresolved_symbols[lib].add(sym)
                    continue
                graph.add_edge(node_to_id[(sym, lib)], dst)
                stats['edges'] += 1

        stats.update(linker.unresolved_summary())
        self.cross_stats = stats
        log.info(f"Cross-library edges: {stats['edges']} into "
                 f"{len(loaded)} libraries "
                 f"({stats['libraries_linked']} pulled in through DT_NEEDED); "
                 f"unresolved: {stats['unresolved_soname_count']} sonames, "
                 f"{stats['unresolved_symbol_count']} symbols")
        return stats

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

        linker = self.link_graph()
        loaded = {}          # library -> set of its call graph's node names

        def load_cg(lib, bcg_path, package):
            """Merge one library's call graph, keeping its nodes in their own
            (name, library) namespace so two libraries exporting one name stay
            two nodes."""
            if lib in loaded:
                return True
            if not bcg_path or not os.path.exists(bcg_path):
                log.warning(f"Binary CG missing for {lib}: {bcg_path}")
                return False
            with open(bcg_path) as f:
                bcg = json.load(f)

            old2name = {}
            names = set()
            defined = set()
            for k, v in bcg['nodes'].items():
                name = v['name']
                old2name[int(k)] = name
                names.add(name)
                get_or_add((name, lib), {'name': name, 'library': lib,
                                         'package': package})

            for edge in bcg['edges']:
                src_name = old2name[edge[0]]
                dst_name = old2name[edge[1]]
                defined.add(src_name)
                src_id = node_to_id.get((src_name, lib))
                dst_id = node_to_id.get((dst_name, lib))
                if src_id is not None and dst_id is not None:
                    graph.add_edge(src_id, dst_id)

            loaded[lib] = names
            linker.set_cg_symbols(lib, defined, names - defined)
            return True

        # The package's own libraries, and the linkage that decides where a
        # call leaving one of them lands.
        for lib in self.lib2bcg:
            analysed, deployed = self._lib_files(lib)
            linker.add_library(lib, path=analysed, deployed_path=deployed,
                               kind=native_link.PACKAGE)
        for lib, bcg_path in self.lib2bcg.items():
            load_cg(lib, bcg_path, self._package_of(lib))

        syscgs = self.system_lib_cgs()
        for base, (dep_path, _cg) in syscgs.items():
            linker.add_library(base, path=dep_path, kind=native_link.SYSTEM)

        self.stitch_cross_library(graph, node_to_id, loaded, linker, syscgs,
                                  load_cg)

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

            # An address-named target (FUN_<address>) only means anything
            # for the very file whose addresses were read. Believing one that
            # came from another build of the library would invent an edge into
            # an unrelated function, so check the file identity first.
            if ghidra.is_address_derived_target(cfunc):
                detected_sha = self.bridge_lib_shas.get(lib_raw)
                analysed_sha = self.lib2sha.get(lib_rel)
                if detected_sha and analysed_sha and detected_sha != analysed_sha:
                    log.warning(
                        f"Address-named bridge {pyname} -> {cfunc} was "
                        f"detected in a different build of {lib_rel} than the "
                        f"one analysed; ignoring it")
                    continue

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
        by_library = {}
        for nid in sorted(reachable):
            attrs = id_to_attrs[nid]
            out_nodes[str(nid)] = attrs
            lib = attrs.get('library')
            if lib:
                by_library[lib] = by_library.get(lib, 0) + 1
        for u, v in graph.edges():
            if u in reachable and v in reachable:
                out_edges.append([u, v])

        result = {
            'package': f"{self.name}:{self.version}",
            'static_scan': getattr(self, 'static_scan', False),
            'gc_heap': getattr(self, 'gc_heap', False),
            'bridge_count': len(self.bridges),
            'reachable_node_count': len(out_nodes),
            'reachable_edge_count': len(out_edges),
            'reachable_by_library': dict(sorted(
                by_library.items(), key=lambda kv: -kv[1])),
            'cross_library': self.cross_stats,
            'nodes': out_nodes,
            'edges': out_edges,
        }

        utils.create_dir(self.output_dir)
        with open(self.output_path, 'w') as f:
            json.dump(result, f, indent=2)

        log.info(f"Bridge reachability: {len(self.bridges)} bridges, "
                 f"{len(out_nodes)} reachable nodes, "
                 f"{len(out_edges)} reachable edges, "
                 f"{len(by_library)} libraries reached")

    # ------------------------------------------------------------------
    # Orchestrator
    # ------------------------------------------------------------------

    def _output_current(self):
        """An existing output this run may reuse: made with the same
        bridge set (with or without the static scan's rows, with or
        without the GC heap scan's)."""
        try:
            with open(self.output_path) as f:
                made = json.load(f)
        except (OSError, ValueError):
            return False
        return bool(made.get('static_scan')) == getattr(self, 'static_scan', False) \
            and bool(made.get('gc_heap')) == getattr(self, 'gc_heap', False)

    def process(self):
        """Run the full bridge reachability pipeline."""
        if os.path.exists(self.output_path) and not self.installer.always:
            if self._output_current():
                log.info(
                    f"Bridge reachability exists at "
                    f"{self.output_path} -- skipping")
                return
            log.info(f"Bridge reachability at {self.output_path} was made "
                     f"from another bridge set (static scan or GC heap "
                     f"scan rows in or out) -- redoing")

        log.info(f"=== Bridge reachability: {self.name}:{self.version} ===")

        with utils.StageTimer(
                f"[1/5] Bridge detection for {self.name}"):
            self.detect_bridges()

        with utils.StageTimer(f"[2/5] Load bridges"):
            self.load_bridges()

        if not self.bridges:
            log.info("No bridges found -- nothing to analyze")
            utils.create_dir(self.output_dir)
            with open(self.output_path, 'w') as f:
                json.dump({
                    'package': f"{self.name}:{self.version}",
                    'static_scan': getattr(self, 'static_scan', False),
                    'gc_heap': getattr(self, 'gc_heap', False),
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
