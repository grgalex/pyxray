import sys
import json
import argparse
import logging
import csv
from pathlib import Path
from collections import defaultdict

log = logging.getLogger(__name__)

def setup_logging(args):
    levels = {
        "critical": logging.CRITICAL,
        "error": logging.ERROR,
        "warn": logging.WARNING,
        "warning": logging.WARNING,
        "info": logging.INFO,
        "debug": logging.DEBUG,
    }
    level = levels.get(args.log.lower())
    if level is None:
        raise ValueError(
            f"log level given: {args.log}"
            f" -- must be one of: {' | '.join(levels.keys())}"
        )

    fmt = "%(asctime)s "
    fmt += "%(module)s:%(lineno)s [%(levelname)s] "
    fmt += "%(message)s"
    datefmt='%Y-%m-%dT%H:%M:%S'

    logging.basicConfig(level=level, format=fmt, datefmt=datefmt)


def parse_args():
    p = argparse.ArgumentParser(description='Stitch Python and shared library call graphs based on bridges')
    p.add_argument("socg_files", nargs="*", help="Shared object Call graphs to process")
    p.add_argument(
        "-l",
        "--log",
        default="info",
        help=("Provide logging level. Example --log debug"),
    )
    p.add_argument(
        "-i",
        "--input",
        default=None,
        help=("Provide path to input PyCG stitched callgraph."),
    )
    p.add_argument(
        "-o",
        "--output",
        default=None,
        help=("Output file."),
    )
    p.add_argument(
        "-d",
        "--dir",
        default=None,
        help=("Installation directory of the packages to parse RECORD files."),
    )
    return p.parse_args()


class Unifier():
    def __init__(self, pycg_file, socg_files, install_dir, lib2pkg=None):
        self.pycg_file = pycg_file
        self.socg_files = socg_files
        self.install_dir = install_dir
        self.external_lib2pkg = lib2pkg or {}
        
        self.pycg_nodes = {}
        self.pycg_edges = []
        
        self.lib_to_pkg = {}
        
        # Key: (name, package) -> dict: library -> egress_count
        # This breaks the global uniqueness of 'name' and scopes it to the package.
        self.bin_egress = defaultdict(lambda: defaultdict(int))
        self.raw_bin_edges = [] # List of (src_name, dst_name, file_pkg)
        
        self.final_nodes = {}
        self.final_edges = []
        self.next_index = 0
        
        self.uri2idx = {}
        self.bin2idx = {}
        self.is_impl = {}
        self.pkg2spec = {}  # normalized_name -> "name:version"

    def get_and_bump_idx(self):
        ret = self.next_index
        self.next_index += 1
        return ret

    def map_libs_to_packages(self):
        # 1. Merge external lib2pkg (from UnifiedStitcher's first_comp2pkg)
        #    Format: lib_relpath -> "pkg:ver"; we normalize to just pkg name
        for lib_path, pkg_spec in self.external_lib2pkg.items():
            pkg_name = pkg_spec.split(':')[0].lower().replace('-', '_')
            self.lib_to_pkg[lib_path] = pkg_name
            if pkg_name not in self.pkg2spec and ':' in pkg_spec:
                self.pkg2spec[pkg_name] = pkg_spec
            log.debug(f"lib2pkg (external): {lib_path} -> {pkg_name}")

        # 2. Read RECORD files from wheel install dir (for dependencies)
        if not self.install_dir:
            return
        base_path = Path(self.install_dir)
        for record_path in base_path.rglob("*.dist-info/RECORD"):
            di_parts = record_path.parent.name.replace('.dist-info', '').split('-')
            pkg_name = di_parts[0].lower()
            if len(di_parts) >= 2 and pkg_name not in self.pkg2spec:
                self.pkg2spec[pkg_name] = f"{pkg_name}:{di_parts[1]}"
            with open(record_path, 'r', encoding='utf-8') as f:
                reader = csv.reader(f)
                for row in reader:
                    if not row:
                        continue
                    filepath = row[0]
                    if filepath.endswith('.so') or '.so.' in filepath:
                        if filepath not in self.lib_to_pkg:
                            self.lib_to_pkg[filepath] = pkg_name
                            log.debug(f"lib2pkg (RECORD): {filepath} -> {pkg_name}")

    def get_pkg_for_lib(self, lib_path):
        for record_path, pkg in self.lib_to_pkg.items():
            if lib_path.endswith(record_path) or record_path.endswith(lib_path):
                log.debug(f"lib->pkg: {lib_path} -> {pkg}")
                return pkg
        log.warning(f"lib->pkg: {lib_path} -> system (no match in {len(self.lib_to_pkg)} entries)")
        return "system"

    def load_pycg(self):
        with open(self.pycg_file, 'r') as infile:
            cg = json.loads(infile.read())
        self.pycg_edges = cg['edges']
        self.pycg_nodes = cg['nodes']

    def load_socgs(self):
        for f in self.socg_files:
            log.info(f"Loading binary call graph from: {f}")
            with open(f, 'r') as infile:
                socg_raw = json.loads(infile.read())
            
            nodes = socg_raw['nodes']
            file_library = socg_raw.get('library', 'unknown')
            file_pkg = self.get_pkg_for_lib(file_library)
            
            old2name = {}

            for k, v in nodes.items():
                name = v['name']
                old2name[int(k)] = name
                # Initialize egress tracking for this symbol inside its specific package scope
                if file_library not in self.bin_egress[(name, file_pkg)]:
                    self.bin_egress[(name, file_pkg)][file_library] = 0

            for e in socg_raw['edges']:
                src_name = old2name[e[0]]
                dst_name = old2name[e[1]]
                
                # Increment egress for the caller
                self.bin_egress[(src_name, file_pkg)][file_library] += 1
                
                # Ensure the dst is registered in the package (even if it's just an import with 0 egress)
                if file_library not in self.bin_egress[(dst_name, file_pkg)]:
                    self.bin_egress[(dst_name, file_pkg)][file_library] = 0
                
                # Save the raw edge for strict package-aware resolution later
                self.raw_bin_edges.append((src_name, dst_name, file_pkg))

    def apply_bridge_priorities(self):
        for py_idx, node in self.pycg_nodes.items():
            bridges = node['metadata'].get('bridges')
            if bridges:
                for b in bridges:
                    hop_name = b['symbol']
                    lib = b['library']
                    hop_pkg = self.get_pkg_for_lib(lib)
                    # Bridge priority is absolute (-1)
                    self.bin_egress[(hop_name, hop_pkg)][lib] = -1

    def decide_final_libs(self):
        # We process Python nodes first to assign them final indices
        for py_idx, node in self.pycg_nodes.items():
            name = node['URI']
            pkg_raw = node['metadata'].get('package', '')
            pkg = pkg_raw.split(':')[0].lower() if pkg_raw else "unknown"
            if pkg_raw and ':' in pkg_raw and pkg not in self.pkg2spec:
                self.pkg2spec[pkg] = pkg_raw.lower()

            pkg_spec = self.pkg2spec.get(pkg, pkg)
            new_node = {'name': name, 'package': pkg_spec}
            new_idx = self.get_and_bump_idx()
            self.final_nodes[str(new_idx)] = new_node
            self.uri2idx[name] = new_idx
            
        # Decide the winning library for binary nodes
        for (name, pkg), candidates in self.bin_egress.items():
            best_lib = None
            # Score structure: (is_bridge, egress_count)
            best_score = (-1, -1)
            
            for lib, egress in candidates.items():
                bridge_prio = 1 if egress == -1 else 0
                score = (bridge_prio, egress)
                
                if score > best_score:
                    best_score = score
                    best_lib = lib
            
            # Determine if this node actually implements the function, or is just importing it
            is_implementation = best_score[0] == 1 or best_score[1] > 0
            self.is_impl[(name, pkg)] = is_implementation
            
            # ** USER LOGGING REQUIREMENT: PROVE PRIORITIZATION **
            if len(candidates) > 1:
                log.info(f"[PRIORITIZATION] Symbol '{name}' in package '{pkg}' has multiple candidate libraries: {list(candidates.keys())}")
                for lib, egress in candidates.items():
                    log.info(f"  - Candidate: {lib} | egress: {egress} | is_bridge: {egress == -1}")
                log.info(f"  => WINNER: {best_lib}")

            pkg_spec = self.pkg2spec.get(pkg, pkg)
            new_node = {'name': name, 'library': best_lib, 'package': pkg_spec}
            new_idx = self.get_and_bump_idx()
            self.final_nodes[str(new_idx)] = new_node
            self.bin2idx[(name, pkg)] = new_idx

    def build_edges(self):
        # 1. PyCG intra-python edges (permitted across packages)
        for e in self.pycg_edges:
            src_uri = self.pycg_nodes[str(e[0])]['URI']
            dst_uri = self.pycg_nodes[str(e[1])]['URI']
            
            src_idx = self.uri2idx.get(src_uri)
            dst_idx = self.uri2idx.get(dst_uri)
            
            if src_idx is not None and dst_idx is not None:
                self.final_edges.append([src_idx, dst_idx])

        # 2. PyCG Bridge edges (Python -> Binary) (permitted across packages)
        for py_idx, node in self.pycg_nodes.items():
            src_uri = node['URI']
            src_idx = self.uri2idx.get(src_uri)
            if src_idx is None:
                continue
                
            bridges = node['metadata'].get('bridges')
            if bridges:
                for b in bridges:
                    hop_name = b['symbol']
                    lib = b['library']
                    hop_pkg = self.get_pkg_for_lib(lib)
                    
                    dst_idx = self.bin2idx.get((hop_name, hop_pkg))
                    if dst_idx is not None:
                        self.final_edges.append([src_idx, dst_idx])
                    else:
                        log.warning(f"Bridge target {(hop_name, hop_pkg)} not found in binary nodes.")

        # 3. Binary edges (Binary -> Binary)
        # STRICT RULE: Originating from 'file_pkg', can only target 'file_pkg' or 'system'
        for src_name, dst_name, file_pkg in self.raw_bin_edges:
            src_idx = self.bin2idx.get((src_name, file_pkg))
            if src_idx is None:
                continue
                
            dst_idx = None
            
            # RESOLUTION 1: Prioritize Same-Package Implementation
            if self.is_impl.get((dst_name, file_pkg), False):
                dst_idx = self.bin2idx[(dst_name, file_pkg)]
                log.debug(f"Edge Resolution [{file_pkg}]: {src_name} -> {dst_name} resolved locally.")
            
            # RESOLUTION 2: Fallback to System Implementation
            elif (dst_name, "system") in self.bin2idx:
                dst_idx = self.bin2idx[(dst_name, "system")]
                log.debug(f"Edge Resolution [{file_pkg}]: {src_name} -> {dst_name} resolved to SYSTEM.")
                
            # RESOLUTION 3: Last resort, link to local unresolved import 
            elif (dst_name, file_pkg) in self.bin2idx:
                dst_idx = self.bin2idx[(dst_name, file_pkg)]
                log.debug(f"Edge Resolution [{file_pkg}]: {src_name} -> {dst_name} unresolved local import.")
                
            if dst_idx is not None:
                self.final_edges.append([src_idx, dst_idx])

    def unify(self):
        self.map_libs_to_packages()
        log.info(f"lib_to_pkg mapping: {len(self.lib_to_pkg)} entries "
                 f"({len(self.external_lib2pkg)} external, "
                 f"{len(self.lib_to_pkg) - len(self.external_lib2pkg)} from RECORD)")
        for lib, pkg in self.lib_to_pkg.items():
            log.info(f"  {lib} -> {pkg}")
        
        self.load_pycg()
        self.load_socgs()
        self.apply_bridge_priorities()
        self.decide_final_libs()
        self.build_edges()
        
        result = {'nodes': self.final_nodes, 'edges': self.final_edges}
        return result

def main():
    args = parse_args()
    setup_logging(args)
    output_file = args.output

    if args.input is None:
        log.error("Must provide input cg path")
        sys.exit(1)

    unifier = Unifier(args.input, args.socg_files, args.dir)
    result = unifier.unify()

    if output_file is None:
        log.info(json.dumps(result, indent=2))
    else:
        with open(output_file, 'w') as outfile:
            outfile.write(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
